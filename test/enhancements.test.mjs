import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { ProxyEngine } from "../lib/engine.mjs";
import { readMagpieSettings } from "../lib/magpie-sync.mjs";
import { buildMihomoRuntimePlan, findFreePort, MAIN_GATEWAY_USER, MihomoRunner, targetKey } from "../lib/mihomo.mjs";
import { resolveOutboundInterface } from "../lib/network.mjs";
import { buildExitIpGroups, isInFailoverCooldown, isPublicIPv4, targetCountryKey } from "../lib/probe.mjs";
import { startServer, TOKEN_HEADER } from "../lib/server.mjs";
import { matchNodeRisk, normalizeConfig } from "../lib/store.mjs";
import { saveSubscriptionProxies } from "../lib/subscription.mjs";
import { createEmptyTrafficState, ingestConnectionsSnapshot } from "../lib/traffic.mjs";

test("防 TUN 回环：resolveOutboundInterface 支持 auto / manual / none 模式", () => {
  const auto = resolveOutboundInterface({ interfaceMode: "auto" }, { detectPhysicalInterface: () => "WLAN" });
  assert.equal(auto.mode, "auto");
  assert.equal(auto.name, "WLAN");

  const manual = resolveOutboundInterface(
    { interfaceMode: "manual", interfaceName: "Ethernet 2" },
    { detectPhysicalInterface: () => "WLAN" },
  );
  assert.equal(manual.mode, "manual");
  assert.equal(manual.name, "Ethernet 2");

  const none = resolveOutboundInterface({ interfaceMode: "none" }, { detectPhysicalInterface: () => "WLAN" });
  assert.equal(none.mode, "none");
  assert.equal(none.name, "");
});

test("Mihomo 运行时配置包含显式 DNS、interface-name，并剥离订阅节点自有 interface-name", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "mp-enh-"));
  try {
    await saveSubscriptionProxies(
      "sub_a",
      [
        { name: "US-1 hy2", type: "ss", server: "1.2.3.4", port: 8388, cipher: "aes-128-gcm", password: "pw", "interface-name": "tun0" },
        { name: "US-1 vless", type: "ss", server: "1.2.3.4", port: 8389, cipher: "aes-128-gcm", password: "pw" },
      ],
      tmpDir,
    );
    const cfg = normalizeConfig({
      enabled: true,
      proxyPort: 18480,
      interfaceMode: "manual",
      interfaceName: "Ethernet",
      subscriptions: [{ id: "sub_a", name: "Test", url: "", nodeNames: ["US-1 hy2", "US-1 vless"] }],
      mainTarget: { kind: "node", subId: "sub_a", nodeName: "US-1 hy2" },
    });
    const exitChecks = {
      [targetKey({ kind: "node", subId: "sub_a", nodeName: "US-1 hy2" })]: { ip: "198.51.100.1" }, // TEST-NET rejected
    };
    const plan = await buildMihomoRuntimePlan(cfg, { configDir: tmpDir, exitChecks });
    assert.equal(plan.doc.dns.enable, true);
    assert.equal(plan.doc.dns["enhanced-mode"], "redir-host");
    assert.equal(plan.doc["interface-name"], "Ethernet");
    assert.equal(plan.doc.proxies[0]["interface-name"], undefined);
    // 198.51.100.1 is non-public so no ip-group should be generated
    assert.equal(plan.exitIpGroups.length, 0);
    // single shared listener hosts both named route users and internal probe users
    assert.equal(plan.doc.listeners.length, 1);
    const mainListener = plan.doc.listeners[0];
    assert.equal(mainListener.name, "mp_main_mixed");
    assert.equal(mainListener.listen, "127.0.0.1");
    assert.ok(mainListener.users.some((u) => u.username === "mp-main"));
    assert.ok(mainListener.users.some((u) => u.username.startsWith("p_")));
    assert.ok(plan.doc.rules.some((r) => r.startsWith("IN-USER,p_")));
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("出口 IP 校验与同 IP 多协议合并：拒绝 fake-ip/内网，>=2 公网同 IP 生成 url-test 组", async () => {
  assert.equal(isPublicIPv4("1.1.1.1"), true);
  assert.equal(isPublicIPv4("8.8.8.8"), true);
  assert.equal(isPublicIPv4("198.18.0.1"), false);
  assert.equal(isPublicIPv4("198.19.255.254"), false);
  assert.equal(isPublicIPv4("10.0.0.1"), false);
  assert.equal(isPublicIPv4("192.168.1.1"), false);
  assert.equal(isPublicIPv4("127.0.0.1"), false);
  assert.equal(isPublicIPv4("100.64.0.1"), false);
  assert.equal(isPublicIPv4("not-an-ip"), false);

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "mp-grp-"));
  try {
    await saveSubscriptionProxies(
      "sub_g",
      [
        { name: "美国 01 hy2", type: "ss", server: "1.2.3.4", port: 8388, cipher: "aes-128-gcm", password: "pw" },
        { name: "美国 01 vless", type: "ss", server: "1.2.3.5", port: 8389, cipher: "aes-128-gcm", password: "pw" },
        { name: "日本 01", type: "ss", server: "1.2.3.6", port: 8390, cipher: "aes-128-gcm", password: "pw" },
      ],
      tmpDir,
    );
    const cfg = normalizeConfig({
      enabled: true,
      proxyPort: 18481,
      mergeByExitIp: true,
      subscriptions: [{ id: "sub_g", name: "SubG", url: "", nodeNames: ["美国 01 hy2", "美国 01 vless", "日本 01"] }],
      mainTarget: { kind: "ip-group", subId: "sub_g", ip: "45.76.10.20" },
    });
    const exitChecks = {
      [targetKey({ kind: "node", subId: "sub_g", nodeName: "美国 01 hy2" })]: { ip: "45.76.10.20", country: "United States" },
      [targetKey({ kind: "node", subId: "sub_g", nodeName: "美国 01 vless" })]: { ip: "45.76.10.20", country: "United States" },
      [targetKey({ kind: "node", subId: "sub_g", nodeName: "日本 01" })]: { ip: "45.76.20.30", country: "Japan" },
    };
    const { groups } = buildExitIpGroups(cfg, exitChecks);
    assert.equal(groups.length, 1);
    assert.equal(groups[0].ip, "45.76.10.20");
    assert.equal(groups[0].members.length, 2);

    const plan = await buildMihomoRuntimePlan(cfg, { configDir: tmpDir, exitChecks, interfaceName: "" });
    const urlTestGrp = plan.doc["proxy-groups"].find((g) => g.type === "url-test");
    assert.ok(urlTestGrp);
    assert.equal(urlTestGrp.proxies.length, 2);
    assert.equal(plan.doc["proxy-groups"][0].proxies[0], urlTestGrp.name);

    // mergeByExitIp: false disables grouping
    const disabledCfg = { ...cfg, mergeByExitIp: false };
    assert.equal(buildExitIpGroups(disabledCfg, exitChecks).groups.length, 0);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("风控规则匹配、地区归一化与故障转移冷却期", () => {
  assert.deepEqual(matchNodeRisk("🇭🇰 香港 01", null), { risky: true, reason: "香港" });
  assert.deepEqual(matchNodeRisk("Node A", { isp: "FDCServers LLC" }), { risky: true, reason: "FDC" });
  assert.deepEqual(matchNodeRisk("🇺🇸 洛杉矶 01", { country: "United States", isp: "Cloudflare" }), { risky: false, reason: "" });

  assert.equal(targetCountryKey("🇺🇸 圣何塞 01", null), "US");
  assert.equal(targetCountryKey("Node X", { countryCode: "jp" }), "JP");
  assert.equal(targetCountryKey("新加坡 BGP", null), "SG");

  const now = Date.now();
  assert.equal(isInFailoverCooldown([], now), false);
  assert.equal(isInFailoverCooldown([{ at: now - 5 * 60 * 1000, auto: true }], now), true); // < 30 min
  assert.equal(isInFailoverCooldown([{ at: now - 60 * 60 * 1000, auto: true }], now), false); // 1 in 24h
  assert.equal(
    isInFailoverCooldown(
      [
        { at: now - 2 * 60 * 60 * 1000, auto: true },
        { at: now - 5 * 60 * 60 * 1000, auto: true },
      ],
      now,
    ),
    true, // >= 2 in 24h
  );
  assert.equal(isInFailoverCooldown([{ at: now - 5 * 60 * 1000, auto: false }], now), false);
});

test("TrafficMonitor 快照聚合：累计流量、实时速率与出站归因", () => {
  const state = createEmptyTrafficState();
  const seen = new Map();
  const labels = new Map([["mp_s0_n0", "美国 01"]]);

  const r1 = ingestConnectionsSnapshot(
    state,
    {
      connections: [
        {
          id: "conn-12345678",
          upload: 1000,
          download: 2000,
          chains: ["mp_s0_n0", "MAGPIE_MAIN"],
          rule: "DomainSuffix",
          rulePayload: "openai.com",
          metadata: { host: "api.openai.com" },
          start: "2026-12-27T10:00:00.000Z",
        },
      ],
    },
    seen,
    labels,
    10000,
  );
  assert.equal(r1.changed, true);
  assert.equal(state.totalUpload, 1000);
  assert.equal(state.totalDownload, 2000);
  assert.equal(state.activeConns, 1);
  assert.equal(state.byOutbound.mp_s0_n0.name, "美国 01");

  const r2 = ingestConnectionsSnapshot(
    state,
    {
      connections: [
        {
          id: "conn-12345678",
          upload: 2000,
          download: 6000,
          chains: ["mp_s0_n0", "MAGPIE_MAIN"],
          rule: "DomainSuffix",
          rulePayload: "openai.com",
          metadata: { host: "api.openai.com" },
          start: "2026-12-27T10:00:00.000Z",
        },
      ],
    },
    seen,
    labels,
    12000,
  );
  assert.equal(r2.changed, true);
  assert.equal(state.totalUpload, 2000);
  assert.equal(state.totalDownload, 6000);
  assert.equal(state.upSpeed, 500);
  assert.equal(state.downSpeed, 2000);

  // connection closed
  const r3 = ingestConnectionsSnapshot(state, { connections: [] }, seen, labels, 13000);
  assert.equal(r3.changed, true);
  assert.equal(state.activeConns, 0);
  assert.equal(state.upSpeed, 0);
  assert.equal(state.recentConnections[0].active, false);
});

test("HTTP API 新增路由鉴权、流量查询清零及新设置字段保存", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "mp-api-"));
  const handle = await startServer({ configDir: tmpDir, port: 0, options: { forceLite: true } });
  try {
    const base = `http://127.0.0.1:${handle.port}`;
    const headers = { [TOKEN_HEADER]: handle.token, "content-type": "application/json" };

    // missing token rejected
    const unauth = await fetch(`${base}/api/traffic`);
    assert.equal(unauth.status, 401);

    const trRes = await fetch(`${base}/api/traffic`, { headers });
    assert.equal(trRes.status, 200);
    const trJson = await trRes.json();
    assert.equal(trJson.traffic.totalUpload, 0);

    const rstRes = await fetch(`${base}/api/traffic/reset`, { method: "POST", headers, body: "{}" });
    assert.equal(rstRes.status, 200);

    const setRes = await fetch(`${base}/api/settings`, {
      method: "PUT",
      headers,
      body: JSON.stringify({
        interfaceMode: "none",
        mergeByExitIp: false,
        excludeRiskyNodes: true,
        riskExcludeRules: "HK, 0.1倍",
        autoFailoverMode: "same-region",
        probeTargets: [{ id: "openai", name: "OpenAI", url: "https://api.openai.com/", enabled: true, providers: [] }],
      }),
    });
    assert.equal(setRes.status, 200);
    const state = await setRes.json();
    assert.equal(state.config.interfaceMode, "none");
    assert.equal(state.config.mergeByExitIp, false);
    assert.deepEqual(state.config.riskExcludeRules, ["HK", "0.1倍"]);
    assert.equal(state.config.autoFailoverMode, "same-region");
    assert.equal(state.config.probeTargets[0].id, "openai");
  } finally {
    await handle.close();
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("真实 Mihomo 单端口 IN-USER 鉴权：未认证返回 407，携带 mp-main 可通过 CONNECT 访问本地直连目标", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "mp-inuser-e2e-"));
  const targetSrv = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok-in-user");
  });
  await new Promise((r) => targetSrv.listen(0, "127.0.0.1", r));
  const targetPort = targetSrv.address().port;
  const proxyPort = await findFreePort();
  const runner = new MihomoRunner(tmpDir);

  try {
    await saveSubscriptionProxies(
      "sub_e2e",
      [{ name: "Dummy", type: "socks5", server: "127.0.0.1", port: 20444 }],
      tmpDir,
    );
    const cfg = normalizeConfig({
      enabled: true,
      proxyPort,
      interfaceMode: "none",
      subscriptions: [{ id: "sub_e2e", name: "E2E", url: "", nodeNames: ["Dummy"] }],
      mainTarget: { kind: "node", subId: "sub_e2e", nodeName: "Dummy" },
    });
    const plan = await runner.start(cfg);
    assert.equal(plan.doc.listeners.length, 1);

    const tryConnect = (authHeader) => new Promise((resolve, reject) => {
      const headers = { Host: `127.0.0.1:${targetPort}` };
      if (authHeader) headers["Proxy-Authorization"] = authHeader;
      const req = http.request({
        host: "127.0.0.1",
        port: proxyPort,
        method: "CONNECT",
        path: `127.0.0.1:${targetPort}`,
        headers,
        timeout: 4000,
      });
      req.on("connect", (res, sock) => {
        sock.destroy();
        resolve(res.statusCode);
      });
      req.on("response", (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on("error", reject);
      req.end();
    });

    const unauthStatus = await tryConnect("");
    assert.equal(unauthStatus, 407);

    const authHeader = `Basic ${Buffer.from(`${MAIN_GATEWAY_USER}:${cfg.gatewayPassword}`).toString("base64")}`;
    const authedStatus = await tryConnect(authHeader);
    assert.equal(authedStatus, 200);
  } finally {
    await runner.stop();
    await new Promise((r) => targetSrv.close(r));
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test("回归：迁移缺少 gatewayPassword 的旧配置时立即持久化且重启不轮换凭据", async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), "mp-migrate-pw-"));
  const proxyPort = await findFreePort();
  const dataDir = path.join(tmpDir, "magpie-proxy");
  await mkdir(dataDir, { recursive: true });
  await saveSubscriptionProxies(
    "sub_mig",
    [{ name: "Node A", type: "socks5", server: "127.0.0.1", port: 20555 }],
    tmpDir,
  );
  // 模拟旧版已启用配置：没有 gatewayPassword，且 magpieBackup.owned 已有 @mp_main
  const legacyConfig = {
    version: 1,
    enabled: true,
    proxyPort,
    interfaceMode: "none",
    mainTarget: { kind: "node", subId: "sub_mig", nodeName: "Node A" },
    scopes: {
      api: { mode: "follow", target: null },
      plugin: { mode: "follow", target: null },
      update: { mode: "follow", target: null },
      sync: { mode: "keep", target: null },
    },
    rules: [],
    externalProxies: [],
    subscriptions: [{ id: "sub_mig", name: "Legacy", url: "", updatedAt: 1, nodeNames: ["Node A"] }],
    syncNamedProxies: true,
    pinnedNodes: [],
    magpieBackup: {
      proxy: "",
      pluginProxy: "",
      updateProxy: "",
      syncProxy: "",
      capturedAt: 1,
      owned: {
        proxy: { written: "@mp_main" },
        pluginProxy: { written: "@mp_main" },
        updateProxy: { written: "@mp_main" },
      },
    },
  };
  await writeFile(path.join(dataDir, "config.json"), JSON.stringify(legacyConfig, null, 2), "utf8");
  await writeFile(
    path.join(tmpDir, "settings.json"),
    JSON.stringify({ proxy: "@mp_main", pluginProxy: "@mp_main", updateProxy: "@mp_main" }, null, 2),
    "utf8",
  );

  const engine1 = new ProxyEngine({ configDir: tmpDir });
  let engine2 = null;
  try {
    await engine1.init();
    const saved1 = JSON.parse(await readFile(path.join(dataDir, "config.json"), "utf8"));
    assert.ok(typeof saved1.gatewayPassword === "string" && saved1.gatewayPassword.length >= 16);
    const settings1 = await readMagpieSettings(tmpDir);
    const mpMain1 = settings1.proxies.find((p) => p.id === "mp_main");
    assert.equal(mpMain1.pass, saved1.gatewayPassword);
    await engine1.shutdown();

    // 模拟宿主重启：再次加载配置并发布到 Magpie，凭据必须保持完全一致
    engine2 = new ProxyEngine({ configDir: tmpDir });
    await engine2.init();
    const saved2 = JSON.parse(await readFile(path.join(dataDir, "config.json"), "utf8"));
    const settings2 = await readMagpieSettings(tmpDir);
    const mpMain2 = settings2.proxies.find((p) => p.id === "mp_main");
    assert.equal(saved2.gatewayPassword, saved1.gatewayPassword);
    assert.equal(mpMain2.pass, mpMain1.pass);
  } finally {
    await engine1.shutdown().catch(() => {});
    if (engine2) await engine2.shutdown().catch(() => {});
    await rm(tmpDir, { recursive: true, force: true });
  }
});
