// Mihomo（Clash Meta）核心运行时管理器。
// 设计红线：
//   - 仅监听 127.0.0.1（allow-lan: false，tun.enable: false），绝不改系统代理、绝不开 TUN
//   - external-controller 使用每进程随机 secret，防止本机其他网页或程序越权操控
//   - 自动从插件目录、数据目录、同工作区 FlowGate 资源或 PATH 发现/解压 mihomo 二进制

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, statSync } from "node:fs";
import { chmod, readFile, rename, rm, writeFile } from "node:fs/promises";
import { createServer, connect as connectPort } from "node:net";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { resolveOutboundInterface } from "./network.mjs";
import { binDir, magpieConfigDir, PLUGIN_ROOT, runtimeDir, writeAtomic } from "./paths.mjs";
import { buildExitIpGroups } from "./probe.mjs";
import { loadSubscriptionProxies } from "./subscription.mjs";
import { stringifyYaml } from "./yaml.mjs";

const IS_WIN = process.platform === "win32";
const BIN_NAME = IS_WIN ? "mihomo.exe" : "mihomo";

/**
 * 探测可用的 mihomo 可执行文件（必要时从 .gz 自动解压到插件数据目录 bin/）。
 */
export async function locateMihomoBinary(customPath = "", configDir = magpieConfigDir()) {
  const custom = String(customPath || "").trim();
  if (custom) {
    const abs = resolve(custom);
    if (existsSync(abs) && statSync(abs).isFile()) {
      if (abs.toLowerCase().endsWith(".gz")) {
        return { path: await extractGzBinary(abs, configDir), source: "custom-gz" };
      }
      return { path: abs, source: "custom" };
    }
    return { path: null, source: "missing-custom", error: `找不到指定的 mihomo 文件：${abs}` };
  }

  // 1. 插件目录 bin/mihomo(.exe)
  const inPlugin = join(PLUGIN_ROOT, "bin", BIN_NAME);
  if (existsSync(inPlugin) && statSync(inPlugin).isFile()) {
    return { path: inPlugin, source: "plugin-bin" };
  }

  // 2. 已解压到插件数据目录 bin/mihomo(.exe)
  const extracted = join(binDir(configDir), BIN_NAME);
  if (existsSync(extracted) && statSync(extracted).isFile() && statSync(extracted).size > 1_000_000) {
    return { path: extracted, source: "data-bin" };
  }

  // 3. 插件目录 assets/mihomo.exe.gz 或同工作区 FlowGate 内置的 mihomo.exe.gz
  const gzCandidates = [
    join(PLUGIN_ROOT, "assets", `${BIN_NAME}.gz`),
    join(PLUGIN_ROOT, "..", "FlowGate", "src-tauri", "assets", `${BIN_NAME}.gz`),
  ];
  for (const gz of gzCandidates) {
    if (existsSync(gz) && statSync(gz).isFile()) {
      return { path: await extractGzBinary(gz, configDir), source: gz.includes("FlowGate") ? "workspace-flowgate" : "plugin-gz" };
    }
  }

  // 4. 从 PATH 查找
  const pathDirs = String(process.env.PATH || "").split(IS_WIN ? ";" : ":").filter(Boolean);
  const names = IS_WIN ? ["mihomo.exe", "clash-meta.exe"] : ["mihomo", "clash-meta"];
  for (const dir of pathDirs) {
    for (const name of names) {
      const candidate = join(dir, name);
      if (existsSync(candidate) && statSync(candidate).isFile()) {
        return { path: candidate, source: "path" };
      }
    }
  }

  return { path: null, source: "not-found" };
}

async function extractGzBinary(gzPath, configDir) {
  const target = join(binDir(configDir), BIN_NAME);
  if (existsSync(target) && statSync(target).isFile() && statSync(target).size > 1_000_000) {
    return target;
  }
  const gzBuf = await readFile(gzPath);
  const raw = gunzipSync(gzBuf);
  const tmp = `${target}.${process.pid}.tmp`;
  try {
    await writeFile(tmp, raw);
    if (!IS_WIN) await chmod(tmp, 0o755);
    await rename(tmp, target);
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => {});
    if (existsSync(target) && statSync(target).size > 1_000_000) return target;
    throw new Error(`解压 mihomo 二进制失败：${err.message}`);
  }
  return target;
}

export function findFreePort(startPort = 0) {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(startPort, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolvePort(port));
    });
  });
}

export function targetKey(target) {
  if (!target || target.kind === "direct") return "direct";
  if (target.kind === "external") return `ext:${target.id}`;
  if (target.kind === "node") return `node:${target.subId}\0${target.nodeName}`;
  if (target.kind === "ip-group") return `ipgrp:${target.subId}\0${target.ip}`;
  return "direct";
}

/**
 * 为当前插件配置生成 mihomo 运行时配置对象（供测试与实际启动共用）。
 */
const SCOPE_LABELS = { api: "模型与 API 请求", plugin: "插件与内核下载", update: "Magpie 自动更新", sync: "配置同步与备份" };

export async function validateRuntimeConfig(config, opts = {}) {
  const configDir = opts.configDir || magpieConfigDir();
  const externalIds = new Set((config.externalProxies || []).map((item) => item.id));
  const nodesBySub = new Map();
  for (const sub of config.subscriptions || []) {
    const names = new Set();
    for (const raw of await loadSubscriptionProxies(sub.id, configDir)) {
      if (!raw || typeof raw !== "object" || !raw.type || !raw.server) continue;
      const name = String(raw.name || "").trim();
      if (name) names.add(name);
    }
    nodesBySub.set(sub.id, names);
  }
  const missing = (target, context) => {
    if (target?.kind === "external" && externalIds.has(target.id)) return;
    if (target?.kind === "node" && nodesBySub.get(target.subId)?.has(target.nodeName)) return;
    if (target?.kind === "ip-group") {
      if (!opts.exitChecks) return;
      const { groupByKey } = buildExitIpGroups(config, opts.exitChecks);
      if (groupByKey.has(targetKey(target))) return;
      throw new Error(`${context}引用的同 IP 多协议组「${target.ip}」已失效。请重新测速并验 IP 或更换出口。`);
    }
    const label = target?.kind === "node" ? `订阅节点「${target.nodeName || ""}」` : `外部代理「${target?.id || ""}」`;
    throw new Error(`${context}引用的${label}已失效。请重新选择出口或移除对应引用。`);
  };
  if (config.mainTarget?.kind !== "direct") missing(config.mainTarget, "主出口");
  for (const rule of config.rules || []) {
    if (rule.enabled && rule.action === "target") missing(rule.target, `启用规则「${rule.name || rule.pattern}」`);
  }
  for (const [key, label] of Object.entries(SCOPE_LABELS)) {
    const scope = config.scopes?.[key];
    if (scope?.mode === "target") missing(scope.target, `用途「${label}」`);
  }
  if (config.syncNamedProxies !== false) {
    for (const pinned of config.pinnedNodes || []) {
      missing({ kind: "node", subId: pinned.subId, nodeName: pinned.nodeName }, `星标节点「${pinned.nodeName}」`);
    }
  }
}

export async function buildMihomoRuntimePlan(config, opts = {}) {
  const configDir = opts.configDir || magpieConfigDir();
  await validateRuntimeConfig(config, { configDir });
  const apiPort = opts.apiPort || (await findFreePort(0));
  const secret = opts.secret || randomBytes(16).toString("hex");
  const mainPort = config.proxyPort;

  const proxies = [];
  const internalNames = new Map(); // targetKey -> internal proxy name
  const targetsByInternal = new Map(); // internal proxy name -> persisted target

  // 1. 载入所有外部 HTTP/SOCKS5 代理（mihomo 原生支持 http / socks5 代理节点）
  for (const ext of config.externalProxies || []) {
    const internalName = `mp_ext_${ext.id}`;
    const node = {
      name: internalName,
      type: ext.protocol === "socks5" ? "socks5" : "http",
      server: ext.host,
      port: ext.port,
    };
    if (ext.protocol === "https") node.tls = true;
    if (ext.protocol === "socks5") node.udp = true;
    if (ext.username) node.username = ext.username;
    if (ext.password) node.password = ext.password;
    proxies.push(node);
    internalNames.set(targetKey({ kind: "external", id: ext.id }), internalName);
    targetsByInternal.set(internalName, { kind: "external", id: ext.id });
  }

  // 2. 载入所有订阅节点
  const subs = config.subscriptions || [];
  for (let sIdx = 0; sIdx < subs.length; sIdx++) {
    const sub = subs[sIdx];
    const items = await loadSubscriptionProxies(sub.id, configDir);
    for (let nIdx = 0; nIdx < items.length; nIdx++) {
      const raw = items[nIdx];
      if (!raw || typeof raw !== "object" || !raw.type || !raw.server) continue;
      const origName = String(raw.name || "").trim();
      if (!origName) continue;
      const internalName = `mp_s${sIdx}_n${nIdx}`;
      const clone = { ...raw, name: internalName };
      // 防止订阅节点自带 interface-name 覆盖本插件的物理网卡出站隔离策略
      delete clone["interface-name"];
      proxies.push(clone);
      const target = { kind: "node", subId: sub.id, nodeName: origName };
      internalNames.set(targetKey(target), internalName);
      targetsByInternal.set(internalName, target);
    }
  }

  // 2.5 构建同出口 IP 多协议合并组（url-test）
  const exitChecks = opts.exitChecks || {};
  const { groups: exitIpGroups } = buildExitIpGroups(config, exitChecks);
  const ipProxyGroups = [];
  for (const grp of exitIpGroups) {
    const memberInternalNames = grp.members
      .map((name) => internalNames.get(targetKey({ kind: "node", subId: grp.subId, nodeName: name })))
      .filter(Boolean);
    if (memberInternalNames.length < 2) continue;
    ipProxyGroups.push({
      name: grp.internalName,
      type: "url-test",
      url: config.testUrl || "http://www.gstatic.com/generate_204",
      interval: 300,
      tolerance: 50,
      proxies: memberInternalNames,
    });
    const grpTarget = { kind: "ip-group", subId: grp.subId, ip: grp.ip };
    internalNames.set(grp.key, grp.internalName);
    targetsByInternal.set(grp.internalName, grpTarget);
  }

  // 解析目标对应的 mihomo 出站名
  const resolveOutbound = (target) => {
    if (!target || target.kind === "direct") return "DIRECT";
    const resolved = internalNames.get(targetKey(target));
    if (!resolved) throw new Error(`运行时配置中找不到分流目标：${target?.nodeName || target?.ip || target?.id || target?.kind || "未知"}。请重新选择出口。`);
    return resolved;
  };

  const mainOutbound = resolveOutbound(config.mainTarget);
  const allNames = [...proxies.map((p) => p.name), ...ipProxyGroups.map((g) => g.name)];
  const groupProxies = mainOutbound !== "DIRECT"
    ? [mainOutbound, ...allNames.filter((n) => n !== mainOutbound), "DIRECT"]
    : ["DIRECT", ...allNames];

  // 3. 收集需要独立 loopback mixed 监听端口的目标（按用途指定节点 + 勾选同步到 Magpie 命名代理的订阅节点）
  const dedicatedTargets = new Map(); // targetKey -> internalName
  for (const scopeKey of ["api", "plugin", "update", "sync"]) {
    const scope = config.scopes?.[scopeKey];
    if (scope?.mode === "target" && scope.target?.kind === "node") {
      const key = targetKey(scope.target);
      const internalName = internalNames.get(key);
      if (internalName) dedicatedTargets.set(key, internalName);
    }
  }
  if (config.syncNamedProxies !== false) {
    for (const pinned of config.pinnedNodes || []) {
      const key = targetKey({ kind: "node", subId: pinned.subId, nodeName: pinned.nodeName });
      const internalName = internalNames.get(key);
      if (internalName) dedicatedTargets.set(key, internalName);
    }
  }

  const listeners = [
    {
      name: "mp_main_mixed",
      type: "mixed",
      port: mainPort,
      listen: "127.0.0.1",
      udp: true,
    },
  ];

  const dedicatedPorts = new Map(); // targetKey -> port
  const reservedPorts = new Set([mainPort, apiPort]);
  const preferredPorts = opts.fixedDedicatedPorts;
  const preferredPort = (key) => preferredPorts instanceof Map ? preferredPorts.get(key) : preferredPorts?.[key];
  let listenerIdx = 0;
  for (const [key, internalName] of dedicatedTargets.entries()) {
    let port = Number(preferredPort(key));
    if (!Number.isInteger(port) || port < 1024 || port > 65535 || reservedPorts.has(port)) port = 0;
    if (port) {
      try { port = await findFreePort(port); } catch { port = 0; }
    }
    while (!port || reservedPorts.has(port)) port = await findFreePort(0);
    reservedPorts.add(port);
    dedicatedPorts.set(key, port);
    listeners.push({
      name: `mp_ded_${listenerIdx++}`,
      type: "mixed",
      port,
      listen: "127.0.0.1",
      udp: true,
      proxy: internalName,
    });
  }

  // 3.5 为内部并发出口 IP / 业务探测分配独立的带鉴权 loopback listener，不干扰主出口
  let probePort = 0;
  let probePassword = "";
  const probeUsers = [];
  const probeRules = [];
  if (proxies.length > 0) {
    probePort = opts.probePort || 0;
    if (!probePort || reservedPorts.has(probePort)) {
      do {
        probePort = await findFreePort(0);
      } while (reservedPorts.has(probePort));
    }
    reservedPorts.add(probePort);
    probePassword = opts.probePassword || randomBytes(12).toString("hex");
    for (const p of proxies) {
      const uname = `p_${p.name}`;
      probeUsers.push({ username: uname, password: probePassword });
      probeRules.push(`IN-USER,${uname},${p.name}`);
    }
    listeners.push({
      name: "mp_probe_mixed",
      type: "mixed",
      port: probePort,
      listen: "127.0.0.1",
      users: probeUsers,
    });
  }

  // 4. 构造分流规则：先匹配内部探测 IN-USER，再保本地回环与局域网直连，最后走用户规则与 MAGPIE_MAIN
  const rules = [
    ...probeRules,
    "DOMAIN,localhost,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
  ];

  for (const rule of config.rules || []) {
    if (!rule.enabled) continue;
    const typeMap = {
      "domain-suffix": "DOMAIN-SUFFIX",
      domain: "DOMAIN",
      "domain-keyword": "DOMAIN-KEYWORD",
      "ip-cidr": "IP-CIDR",
    };
    const clashType = typeMap[rule.type];
    if (!clashType) continue;
    const pattern = String(rule.pattern || "").trim().replace(/,/g, "");
    if (!pattern) continue;

    let outbound = "MAGPIE_MAIN";
    if (rule.action === "direct") outbound = "DIRECT";
    else if (rule.action === "reject") outbound = "REJECT";
    else if (rule.action === "target") outbound = resolveOutbound(rule.target);

    if (clashType === "IP-CIDR") {
      rules.push(`${clashType},${pattern},${outbound},no-resolve`);
    } else {
      rules.push(`${clashType},${pattern},${outbound}`);
    }
  }
  rules.push("MATCH,MAGPIE_MAIN");

  const nic = opts.interfaceName !== undefined
    ? String(opts.interfaceName || "").trim()
    : resolveOutboundInterface(config).name;

  const doc = {
    mode: "rule",
    "log-level": "warning",
    "allow-lan": false,
    "bind-address": "127.0.0.1",
    ipv6: false,
    "external-controller": `127.0.0.1:${apiPort}`,
    profile: { "store-selected": false },
    secret,
    dns: {
      enable: true,
      ipv6: false,
      "enhanced-mode": "redir-host",
      nameserver: ["223.5.5.5", "119.29.29.29", "8.8.8.8"],
    },
    ...(nic ? { "interface-name": nic } : {}),
    tun: { enable: false },
    proxies,
    "proxy-groups": [
      {
        name: "MAGPIE_MAIN",
        type: "select",
        proxies: groupProxies,
      },
      ...ipProxyGroups,
    ],
    listeners,
    rules,
  };

  return {
    doc,
    yaml: stringifyYaml(doc) + "\n",
    apiPort,
    secret,
    mainPort,
    probePort,
    probePassword,
    interfaceName: nic,
    exitIpGroups,
    internalNames,
    targetsByInternal,
    dedicatedPorts,
  };
}

export class MihomoRunner {
  constructor(configDir = magpieConfigDir()) {
    this.configDir = configDir;
    this.child = null;
    this.plan = null;
    this.binaryInfo = null;
    this.logs = [];
    this.lastError = "";
    this.onUnexpectedExit = null;
    this.intentionalStops = new WeakSet();
  }

  get running() {
    return Boolean(this.child && this.child.exitCode === null && !this.child.killed);
  }

  get pid() {
    return this.running ? this.child.pid : null;
  }

  pushLog(line) {
    const text = String(line || "").trim();
    if (!text) return;
    this.logs.push({ ts: Date.now(), text });
    if (this.logs.length > 80) this.logs.shift();
  }

  async stop() {
    const child = this.child;
    this.child = null;
    this.plan = null;
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    this.intentionalStops.add(child);
    await new Promise((done) => {
      let settled = false;
      const finish = () => { if (settled) return; settled = true; done(); };
      child.once("exit", finish);
      child.once("close", finish);
      child.once("error", finish);
      try { child.kill("SIGTERM"); } catch { finish(); return; }
      setTimeout(() => {
        if (!settled) { try { child.kill("SIGKILL"); } catch {} finish(); }
      }, 2000).unref?.();
    });
  }

  async request(path, init = {}) {
    if (!this.running || !this.plan) throw new Error("Mihomo 核心未运行");
    return fetch(`http://127.0.0.1:${this.plan.apiPort}${path}`, {
      redirect: "error",
      ...init,
      headers: { ...(init.body ? { "content-type": "application/json" } : {}), authorization: `Bearer ${this.plan.secret}`, ...(init.headers || {}) },
      signal: AbortSignal.timeout(2500),
    });
  }

  async start(config, options = {}) {
    this.lastError = "";
    const binary = await locateMihomoBinary(config.mihomoPath, this.configDir);
    this.binaryInfo = binary;
    if (!binary.path) throw new Error(binary.error || "未找到 mihomo 核心可执行文件");
    const plan = await buildMihomoRuntimePlan(config, {
      configDir: this.configDir,
      fixedDedicatedPorts: options.preferredPorts,
      exitChecks: options.exitChecks,
      interfaceName: options.interfaceName,
    });
    const rtDir = runtimeDir(this.configDir);
    const yamlPath = join(rtDir, "mihomo-runtime.yaml");
    await writeAtomic(yamlPath, plan.yaml);
    await this.stop();
    const logStart = this.logs.length;

    const child = spawn(binary.path, ["-d", rtDir, "-f", yamlPath], {
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: cleanProxyEnv(process.env),
    });
    this.child = child;
    this.plan = plan;
    let spawnError = null;
    child.on("error", (err) => { spawnError = err; this.lastError = err?.message || String(err); });
    child.stdout?.on("data", (buf) => {
      for (const line of buf.toString("utf8").split(/\r?\n/)) this.pushLog(line);
    });
    child.stderr?.on("data", (buf) => {
      for (const line of buf.toString("utf8").split(/\r?\n/)) this.pushLog(line);
    });
    child.once("exit", (code, sig) => {
      if (this.child !== child) return;
      this.child = null;
      this.plan = null;
      const intentional = this.intentionalStops.has(child);
      if (!intentional) {
        const err = new Error(`mihomo 意外退出（code=${code}, sig=${sig || ""}）`);
        this.lastError = err.message;
        this.onUnexpectedExit?.(err);
      }
    });

    try {
      const deadline = Date.now() + 6000;
      let ready = false;
      while (Date.now() < deadline) {
        if (spawnError) throw new Error(`mihomo 启动失败：${spawnError.message || spawnError}`);
        if (child.exitCode !== null || child.signalCode !== null) {
          const tail = this.logs.slice(-4).map((l) => l.text).join(" | ");
          throw new Error(`mihomo 启动失败（退出码 ${child.exitCode}）${tail ? `：${tail}` : ""}`);
        }
        try {
          const resp = await this.request("/version");
          if (resp.ok) { ready = true; break; }
        } catch {}
        await new Promise((r) => setTimeout(r, 100));
      }
      if (!ready) throw new Error("mihomo 启动超时（6 秒内未响应本地控制端口）");
      const actual = await this.currentMainTarget();
      if (!actual || targetKey(actual) !== targetKey(config.mainTarget)) {
        if (!(await this.selectMainOutbound(config.mainTarget))) throw new Error("Mihomo 未选中配置的主出口");
      }
      const ports = [...new Set((plan.doc.listeners || []).map((listener) => listener.port))];
      for (const port of ports) {
        if (!(await waitForLoopbackPort(port, port === plan.mainPort ? 3000 : 2000))) {
          throw new Error(`Mihomo 监听端口 ${port} 尚未就绪`);
        }
      }
      await new Promise((resolve) => setTimeout(resolve, 80));
      const listenerError = this.logs.slice(logStart).find((entry) => /Listener\s+\S+\s+listen err:/i.test(entry.text));
      if (listenerError) throw new Error(`Mihomo 监听器绑定失败：${listenerError.text.replace(/^.*?msg=/, "")}`);
      return plan;
    } catch (err) {
      this.intentionalStops.add(child);
      await this.stop();
      throw err;
    }
  }

  async currentMainTarget() {
    if (!this.running || !this.plan) return null;
    const resp = await this.request("/proxies/MAGPIE_MAIN");
    if (!resp.ok) throw new Error(`无法读取 Mihomo 当前出口（HTTP ${resp.status}）`);
    const data = await resp.json();
    if (data?.now === "DIRECT") return { kind: "direct" };
    const target = this.plan.targetsByInternal?.get(data?.now);
    if (!target) throw new Error("Mihomo 当前出口不在本次配置中，无法确认实际出口");
    return { ...target };
  }

  async selectMainOutbound(target) {
    if (!this.running || !this.plan) return false;
    const outbound = target?.kind === "direct" ? "DIRECT" : this.plan.internalNames.get(targetKey(target));
    if (!outbound) throw new Error("当前配置未包含要切换的主出口，请刷新配置后重试");
    const resp = await this.request("/proxies/MAGPIE_MAIN", { method: "PUT", body: JSON.stringify({ name: outbound }) });
    if (!resp.ok) return false;
    const actual = await this.currentMainTarget();
    return actual !== null && targetKey(actual) === targetKey(target);
  }

  async testDelay(target, testUrl = "http://www.gstatic.com/generate_204", timeoutMs = 5000) {
    if (!this.running || !this.plan) throw new Error("Mihomo 核心未运行");
    const internalName = this.plan.internalNames.get(targetKey(target));
    if (!internalName) throw new Error("当前运行配置中未包含该节点，请先刷新订阅或应用配置");
    const url = `http://127.0.0.1:${this.plan.apiPort}/proxies/${encodeURIComponent(internalName)}/delay` +
      `?timeout=${Math.min(10000, Math.max(1000, timeoutMs))}&url=${encodeURIComponent(testUrl)}`;
    try {
      const resp = await fetch(url, { headers: { authorization: `Bearer ${this.plan.secret}` }, signal: AbortSignal.timeout(timeoutMs + 2000) });
      const data = await resp.json().catch(() => ({}));
      if (typeof data.delay === "number" && data.delay > 0) return { ok: true, delay: data.delay };
      return { ok: false, error: data.message || `HTTP ${resp.status}` };
    } catch (err) {
      return { ok: false, error: err?.name === "TimeoutError" || err?.name === "AbortError" ? "测速超时" : err?.message || String(err) };
    }
  }
}

async function waitForLoopbackPort(port, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const connected = await new Promise((resolve) => {
      const sock = connectPort({ host: "127.0.0.1", port });
      let done = false;
      const finish = (value) => { if (done) return; done = true; sock.destroy(); resolve(value); };
      sock.setTimeout(300, () => finish(false));
      sock.once("connect", () => finish(true));
      sock.once("error", () => finish(false));
    });
    if (connected) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return false;
}

function cleanProxyEnv(env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (/^(http|https|all|no)_proxy$/i.test(k)) continue;
    if (/^magpie_.*_proxy$/i.test(k)) continue;
    out[k] = v;
  }
  return out;
}
