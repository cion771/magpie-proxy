// 插件配置模型与持久化管理。
// 管理：总开关、默认出口、按用途分流（API/插件下载/更新/同步）、订阅、外部 HTTP/SOCKS5 代理、
// 域名/供应商分流规则、同步到 Magpie 命名代理的节点列表，以及还原 Magpie 原代理设置的快照。

import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { magpieConfigDir, pluginDataDir, readJsonFile, writeJsonAtomic } from "./paths.mjs";

export const DEFAULT_PROXY_PORT = 17890;
export const DEFAULT_UI_PORT = 13488;
export const RULE_TYPES = ["domain-suffix", "domain", "domain-keyword", "ip-cidr"];

export const DEFAULT_PROBE_TARGETS = [
  {
    id: "chatgpt",
    name: "ChatGPT / Codex",
    url: "https://chatgpt.com/cdn-cgi/trace",
    enabled: true,
    providers: ["codex", "openai"],
  },
  {
    id: "claude",
    name: "Claude",
    url: "https://api.anthropic.com/",
    enabled: true,
    providers: ["claude", "anthropic"],
  },
  {
    id: "gemini",
    name: "Gemini / Antigravity",
    url: "https://generativelanguage.googleapis.com/",
    enabled: true,
    providers: ["gemini", "agy", "antigravity"],
  },
];

export const DEFAULT_RISK_EXCLUDE_RULES = [
  "香港", "HK", "Hong Kong",
  "0.01倍", "0.1倍", "0.2倍", "0.5倍",
  "FDC", "Aiyun", "1GSERVERS", "Black Mesa",
  "印度", "India",
  "土耳其", "Turkey",
  "韩国", "Korea",
];

function cloneDefaultProbeTargets() {
  return DEFAULT_PROBE_TARGETS.map((t) => ({ ...t, providers: [...t.providers] }));
}

export function normalizeRiskRules(input) {
  if (input == null) return [...DEFAULT_RISK_EXCLUDE_RULES];
  const rawList = Array.isArray(input) ? input : String(input).split(/[\r\n,，]+/);
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    const s = String(item || "").trim();
    if (!s || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

export function matchNodeRisk(nodeName, exitCheck = null, rules = DEFAULT_RISK_EXCLUDE_RULES) {
  const activeRules = Array.isArray(rules) ? rules : DEFAULT_RISK_EXCLUDE_RULES;
  if (activeRules.length === 0) return { risky: false, reason: "" };
  const fields = [
    nodeName,
    exitCheck?.country,
    exitCheck?.countryCode,
    exitCheck?.region,
    exitCheck?.city,
    exitCheck?.isp,
    exitCheck?.ip,
  ]
    .filter((v) => v !== undefined && v !== null && String(v).trim() !== "")
    .map((v) => String(v).toLowerCase());
  if (fields.length === 0) return { risky: false, reason: "" };
  for (const rule of activeRules) {
    const token = String(rule || "").trim();
    if (!token) continue;
    const needle = token.toLowerCase();
    if (fields.some((f) => f.includes(needle))) {
      return { risky: true, reason: token };
    }
  }
  return { risky: false, reason: "" };
}

function normalizeProbeTargets(list) {
  if (!Array.isArray(list) || list.length === 0) return cloneDefaultProbeTargets();
  const out = [];
  const seen = new Set();
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const url = String(item.url || "").trim();
    let u;
    try {
      u = new URL(url);
    } catch {
      continue;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") continue;
    const id = String(item.id || "").trim() || `p_${randomBytes(4).toString("hex")}`;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({
      id,
      name: String(item.name || "").trim() || u.hostname,
      url,
      enabled: item.enabled !== false,
      providers: Array.isArray(item.providers) ? item.providers.map((x) => String(x).toLowerCase()) : [],
    });
  }
  return out.length ? out : cloneDefaultProbeTargets();
}

/**
 * 常用 AI 供应商与 Magpie 生态域名预设，方便用户一键添加分流规则。
 */
export const PROVIDER_RULE_PRESETS = [
  {
    id: "preset-anthropic",
    label: "Anthropic (Claude)",
    category: "海外模型",
    type: "domain-suffix",
    pattern: "anthropic.com",
    recommendedAction: "proxy",
  },
  {
    id: "preset-claude",
    label: "Claude Web / OAuth",
    category: "海外模型",
    type: "domain-suffix",
    pattern: "claude.ai",
    recommendedAction: "proxy",
  },
  {
    id: "preset-openai",
    label: "OpenAI (API)",
    category: "海外模型",
    type: "domain-suffix",
    pattern: "openai.com",
    recommendedAction: "proxy",
  },
  {
    id: "preset-chatgpt",
    label: "ChatGPT / Codex",
    category: "海外模型",
    type: "domain-suffix",
    pattern: "chatgpt.com",
    recommendedAction: "proxy",
  },
  {
    id: "preset-gemini",
    label: "Google Gemini / Vertex",
    category: "海外模型",
    type: "domain-suffix",
    pattern: "googleapis.com",
    recommendedAction: "proxy",
  },
  {
    id: "preset-github",
    label: "GitHub / Copilot",
    category: "海外生态",
    type: "domain-suffix",
    pattern: "github.com",
    recommendedAction: "proxy",
  },
  {
    id: "preset-githubcopilot",
    label: "GitHub Copilot API",
    category: "海外生态",
    type: "domain-suffix",
    pattern: "githubcopilot.com",
    recommendedAction: "proxy",
  },
  {
    id: "preset-deepseek",
    label: "DeepSeek（国内直连）",
    category: "国内模型",
    type: "domain-suffix",
    pattern: "deepseek.com",
    recommendedAction: "direct",
  },
  {
    id: "preset-moonshot",
    label: "Moonshot / Kimi（国内直连）",
    category: "国内模型",
    type: "domain-suffix",
    pattern: "moonshot.cn",
    recommendedAction: "direct",
  },
  {
    id: "preset-bigmodel",
    label: "智谱 BigModel（国内直连）",
    category: "国内模型",
    type: "domain-suffix",
    pattern: "bigmodel.cn",
    recommendedAction: "direct",
  },
  {
    id: "preset-dashscope",
    label: "阿里云百炼 DashScope（国内直连）",
    category: "国内模型",
    type: "domain-suffix",
    pattern: "aliyuncs.com",
    recommendedAction: "direct",
  },
  {
    id: "preset-volces",
    label: "火山方舟 Volcengine（国内直连）",
    category: "国内模型",
    type: "domain-suffix",
    pattern: "volces.com",
    recommendedAction: "direct",
  },
  {
    id: "preset-minimax",
    label: "MiniMax（国内直连）",
    category: "国内模型",
    type: "domain-suffix",
    pattern: "minimaxi.com",
    recommendedAction: "direct",
  },
];

export function defaultRules() {
  return [
    {
      id: "rule-deepseek-direct",
      name: "DeepSeek 直连",
      type: "domain-suffix",
      pattern: "deepseek.com",
      action: "direct",
      target: null,
      enabled: true,
    },
    {
      id: "rule-moonshot-direct",
      name: "Moonshot / Kimi 直连",
      type: "domain-suffix",
      pattern: "moonshot.cn",
      action: "direct",
      target: null,
      enabled: true,
    },
    {
      id: "rule-bigmodel-direct",
      name: "智谱 BigModel 直连",
      type: "domain-suffix",
      pattern: "bigmodel.cn",
      action: "direct",
      target: null,
      enabled: true,
    },
    {
      id: "rule-dashscope-direct",
      name: "阿里云百炼直连",
      type: "domain-suffix",
      pattern: "aliyuncs.com",
      action: "direct",
      target: null,
      enabled: true,
    },
  ];
}

export function defaultConfig() {
  return {
    version: 1,
    enabled: false,
    // 主代理端口（仅监听 127.0.0.1，支持 HTTP + SOCKS5 mixed）
    proxyPort: DEFAULT_PROXY_PORT,
    // 默认出口：direct | { kind: "external", id } | { kind: "node", subId, nodeName }
    mainTarget: { kind: "direct" },
    // 按用途分流（写入 Magpie settings.json 对应字段）
    // mode: "follow"（走主分流入口）| "direct"（直连）| "keep"（保留 Magpie 原设置不接管）| "target"（指定出口）
    scopes: {
      api: { mode: "follow", target: null },
      plugin: { mode: "follow", target: null },
      update: { mode: "follow", target: null },
      sync: { mode: "keep", target: null },
    },
    // 域名 / 供应商分流规则（按顺序匹配，未命中走 mainTarget）
    rules: defaultRules(),
    // 外部 HTTP / HTTPS / SOCKS5 代理列表
    externalProxies: [],
    // 订阅列表（节点详情存放在 subscriptions/<id>.json）
    subscriptions: [],
    // 同步到 Magpie 命名代理（settings.json 的 proxies）
    syncNamedProxies: true,
    // 用户勾选要同步为 Magpie 命名代理的订阅节点（[{ subId, nodeName }]）
    pinnedNodes: [],
    // 业务探测与单端口 IN-USER 网关认证密码（持久化保持命名代理配置稳定）
    gatewayPassword: randomBytes(10).toString("hex"),
    // mihomo 配置
    mihomoPath: "",
    testUrl: "http://www.gstatic.com/generate_204",
    // 防本机 TUN 回环：出站网卡绑定模式（auto | manual | none）
    interfaceMode: "auto",
    interfaceName: "",
    // 同出口 IP 多协议合并为 url-test 组
    mergeByExitIp: true,
    // 高风险节点过滤规则与业务探测目标
    excludeRiskyNodes: true,
    riskExcludeRules: [...DEFAULT_RISK_EXCLUDE_RULES],
    probeTargets: cloneDefaultProbeTargets(),
    // 自动故障转移模式（off | same-region | any），默认 off 避免意外切换
    autoFailoverMode: "off",
    // 首次接管前保存的 Magpie 原代理设置快照，关闭总开关时用于精准还原
    magpieBackup: null,
  };
}

export function newId(prefix = "id") {
  return `${prefix}_${randomBytes(5).toString("hex")}`;
}

export function configFilePath(configDir = magpieConfigDir()) {
  return join(pluginDataDir(configDir), "config.json");
}

export function normalizeTarget(raw, required = false) {
  if (raw == null) {
    if (required) throw new Error("缺少有效的出口目标，请重新选择出口。");
    return { kind: "direct" };
  }
  if (typeof raw !== "object") throw new Error("无效的出口目标，请重新选择出口。");
  if (raw.kind === "direct") return { kind: "direct" };
  if (raw.kind === "external" && typeof raw.id === "string" && raw.id.trim()) {
    return { kind: "external", id: raw.id.trim() };
  }
  if (
    raw.kind === "node" &&
    typeof raw.subId === "string" &&
    raw.subId.trim() &&
    typeof raw.nodeName === "string" &&
    raw.nodeName.trim()
  ) {
    return { kind: "node", subId: raw.subId.trim(), nodeName: raw.nodeName.trim() };
  }
  if (
    raw.kind === "ip-group" &&
    typeof raw.subId === "string" &&
    raw.subId.trim() &&
    typeof raw.ip === "string" &&
    raw.ip.trim()
  ) {
    return { kind: "ip-group", subId: raw.subId.trim(), ip: raw.ip.trim() };
  }
  throw new Error("无效的出口目标，请重新选择出口。");
}

function normalizeScope(raw, fallbackMode = "follow") {
  const mode = ["follow", "direct", "keep", "target"].includes(raw?.mode) ? raw.mode : fallbackMode;
  return {
    mode,
    target: mode === "target" ? normalizeTarget(raw?.target, true) : null,
  };
}

function normalizeExternalProxy(raw) {
  if (!raw || typeof raw !== "object") return null;
  const protocol = ["http", "https", "socks5"].includes(String(raw.protocol || "").toLowerCase())
    ? String(raw.protocol).toLowerCase()
    : "http";
  const host = String(raw.host || "").trim();
  const port = Number(raw.port);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return {
    id: String(raw.id || newId("ext")).replace(/[^a-z0-9_-]/gi, "_"),
    name: String(raw.name || `${host}:${port}`).trim(),
    protocol,
    host,
    port,
    username: String(raw.username || ""),
    password: String(raw.password || ""),
    syncToMagpie: raw.syncToMagpie !== false,
  };
}

function normalizeRule(raw) {
  if (!raw || typeof raw !== "object") return null;
  const type = RULE_TYPES.includes(raw.type) ? raw.type : "domain-suffix";
  const pattern = String(raw.pattern || "").trim();
  if (!pattern) return null;
  const action = ["proxy", "direct", "reject", "target"].includes(raw.action) ? raw.action : "proxy";
  return {
    id: String(raw.id || newId("rule")),
    name: String(raw.name || pattern).trim(),
    type,
    pattern,
    action,
    target: action === "target" ? normalizeTarget(raw.target, true) : null,
    enabled: raw.enabled !== false,
  };
}

function normalizeSubscription(raw) {
  if (!raw || typeof raw !== "object") return null;
  const id = String(raw.id || newId("sub")).replace(/[^a-z0-9_-]/gi, "_");
  return {
    id,
    name: String(raw.name || "未命名订阅").trim(),
    url: String(raw.url || "").trim(),
    updatedAt: Number(raw.updatedAt) || 0,
    nodeNames: Array.isArray(raw.nodeNames) ? raw.nodeNames.map((n) => String(n)).filter(Boolean) : [],
    userInfo: raw.userInfo && typeof raw.userInfo === "object" ? raw.userInfo : null,
  };
}

function normalizePinnedNode(raw) {
  if (!raw || typeof raw !== "object") return null;
  const subId = String(raw.subId || "").trim();
  const nodeName = String(raw.nodeName || "").trim();
  if (!subId || !nodeName) return null;
  return { subId, nodeName };
}

export function normalizeConfig(raw, optionOverrides = {}) {
  const base = defaultConfig();
  const src = raw && typeof raw === "object" ? raw : {};
  const portCandidate = Number(src.proxyPort || optionOverrides.proxyPort || base.proxyPort);
  const proxyPort =
    Number.isInteger(portCandidate) && portCandidate >= 1024 && portCandidate <= 65500
      ? portCandidate
      : DEFAULT_PROXY_PORT;

  const pinnedRaw = Array.isArray(src.pinnedNodes) ? src.pinnedNodes.map(normalizePinnedNode).filter(Boolean) : [];
  const pinnedSeen = new Set();
  const pinnedNodes = [];
  for (const item of pinnedRaw) {
    const k = `${item.subId}\0${item.nodeName}`;
    if (!pinnedSeen.has(k)) {
      pinnedSeen.add(k);
      pinnedNodes.push(item);
    }
  }

  let magpieBackup = null;
  if (src.magpieBackup && typeof src.magpieBackup === "object") {
    magpieBackup = {
      proxy: String(src.magpieBackup.proxy || ""),
      pluginProxy: String(src.magpieBackup.pluginProxy || ""),
      updateProxy: String(src.magpieBackup.updateProxy || ""),
      syncProxy: String(src.magpieBackup.syncProxy || ""),
      capturedAt: Number(src.magpieBackup.capturedAt) || Date.now(),
      owned: src.magpieBackup.owned && typeof src.magpieBackup.owned === "object" && !Array.isArray(src.magpieBackup.owned)
        ? Object.fromEntries(Object.entries(src.magpieBackup.owned)
          .filter(([key, marker]) => ["proxy", "pluginProxy", "updateProxy", "syncProxy"].includes(key) && marker && typeof marker === "object")
          .map(([key, marker]) => [key, { written: String(marker.written ?? "").trim() }]))
        : null,
    };
  }
  return {
    version: 1,
    enabled: src.enabled === true,
    proxyPort,
    mainTarget: normalizeTarget(src.mainTarget),
    scopes: {
      api: normalizeScope(src.scopes?.api, "follow"),
      plugin: normalizeScope(src.scopes?.plugin, "follow"),
      update: normalizeScope(src.scopes?.update, "follow"),
      sync: normalizeScope(src.scopes?.sync, "keep"),
    },
    rules: Array.isArray(src.rules) ? src.rules.map(normalizeRule).filter(Boolean) : base.rules,
    externalProxies: Array.isArray(src.externalProxies)
      ? src.externalProxies.map(normalizeExternalProxy).filter(Boolean)
      : [],
    subscriptions: Array.isArray(src.subscriptions)
      ? src.subscriptions.map(normalizeSubscription).filter(Boolean)
      : [],
    syncNamedProxies: src.syncNamedProxies !== false,
    pinnedNodes,
    mihomoPath: String(src.mihomoPath ?? optionOverrides.mihomoPath ?? "").trim(),
    testUrl: String(src.testUrl || base.testUrl).trim() || base.testUrl,
    gatewayPassword: typeof src.gatewayPassword === "string" && src.gatewayPassword.trim()
      ? src.gatewayPassword.trim()
      : base.gatewayPassword,
    interfaceMode: src.interfaceMode === "manual" || src.interfaceMode === "none" ? src.interfaceMode : "auto",
    interfaceName: typeof src.interfaceName === "string" ? src.interfaceName.trim() : "",
    mergeByExitIp: src.mergeByExitIp !== false,
    excludeRiskyNodes: src.excludeRiskyNodes !== false,
    riskExcludeRules: src.riskExcludeRules === undefined
      ? [...DEFAULT_RISK_EXCLUDE_RULES]
      : normalizeRiskRules(src.riskExcludeRules),
    probeTargets: normalizeProbeTargets(src.probeTargets),
    autoFailoverMode: src.autoFailoverMode === "same-region" || src.autoFailoverMode === "any"
      ? src.autoFailoverMode
      : "off",
    magpieBackup,
  };
}

export async function loadConfig(configDir = magpieConfigDir(), optionOverrides = {}) {
  const file = configFilePath(configDir);
  let text;
  try {
    text = await readFile(file, "utf8");
  } catch (err) {
    if (err?.code === "ENOENT") return normalizeConfig(null, optionOverrides);
    throw new Error(`读取插件配置失败，已停止修改以保护原配置：${err?.message || err}`);
  }
  let raw;
  try { raw = JSON.parse(text); } catch { throw new Error("插件配置文件不是有效 JSON，已停止写入以保护原配置。"); }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("插件配置文件格式无效，已停止写入以保护原配置。");
  const normalized = normalizeConfig(raw, optionOverrides);
  const hasStoredPassword = typeof raw.gatewayPassword === "string" && raw.gatewayPassword.trim().length > 0;
  if (!hasStoredPassword) {
    await writeJsonAtomic(file, normalized);
  }
  return normalized;
}

export async function saveConfig(config, configDir = magpieConfigDir()) {
  const normalized = normalizeConfig(config);
  await writeJsonAtomic(configFilePath(configDir), normalized);
  return normalized;
}
