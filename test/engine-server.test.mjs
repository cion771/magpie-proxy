import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { LiteProxyServer, matchDomainRules } from "../lib/lite-proxy.mjs";
import { readMagpieSettings } from "../lib/magpie-sync.mjs";
import { buildMihomoRuntimePlan, findFreePort, locateMihomoBinary, MihomoRunner } from "../lib/mihomo.mjs";
import { resolveUiToken, startServer, TOKEN_HEADER, UI_TOKEN_FILE } from "../lib/server.mjs";
import { defaultConfig } from "../lib/store.mjs";
import { saveSubscriptionProxies } from "../lib/subscription.mjs";

test("域名分流规则匹配（后缀/精确/关键词/IP-CIDR/局域网直连）", () => {
  const rules = [
    { name: "DeepSeek", type: "domain-suffix", pattern: "deepseek.com", action: "direct", enabled: true },
    { name: "Block Ads", type: "domain-keyword", pattern: "telemetry", action: "reject", enabled: true },
    { name: "Claude", type: "domain", pattern: "api.anthropic.com", action: "target", target: { kind: "external", id: "e1" }, enabled: true },
    { name: "Disabled", type: "domain", pattern: "openai.com", action: "reject", enabled: false },
  ];
  const main = { kind: "external", id: "main" };

  assert.equal(matchDomainRules("127.0.0.1", rules, main).action, "direct");
  assert.equal(matchDomainRules("192.168.1.5", rules, main).action, "direct");
  assert.equal(matchDomainRules("api.deepseek.com", rules, main).action, "direct");
  assert.equal(matchDomainRules("a.telemetry.vendor.com", rules, main).action, "reject");
  assert.equal(matchDomainRules("api.anthropic.com", rules, main).target.id, "e1");
  assert.equal(matchDomainRules("openai.com", rules, main).target.id, "main");
});

test("Mihomo 运行时配置严格仅监听 127.0.0.1 且关闭 allow-lan 与 TUN", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-plan-"));
  try {
    await saveSubscriptionProxies(
      "sub1",
      [{ name: "JP 01", type: "socks5", server: "127.0.0.1", port: 19999, udp: true }],
      dir,
    );
    const cfg = defaultConfig();
    cfg.proxyPort = 17901;
    cfg.subscriptions = [{ id: "sub1", name: "TestSub", url: "", updatedAt: 1, nodeNames: ["JP 01"] }];
    cfg.mainTarget = { kind: "node", subId: "sub1", nodeName: "JP 01" };
    cfg.pinnedNodes = [{ subId: "sub1", nodeName: "JP 01" }];

    const plan = await buildMihomoRuntimePlan(cfg, { configDir: dir });
    assert.equal(plan.doc["allow-lan"], false);
    assert.equal(plan.doc["bind-address"], "127.0.0.1");
    assert.equal(plan.doc.tun.enable, false);
    assert.ok(plan.secret.length >= 16);
    // Single shared gateway listener mp_main_mixed with IN-USER routing & auth
    assert.equal(plan.doc.listeners.length, 1);
    const mainListener = plan.doc.listeners[0];
    assert.equal(mainListener.name, "mp_main_mixed");
    assert.equal(mainListener.listen, "127.0.0.1");
    assert.ok(mainListener.users.some((u) => u.username === "mp-main"));
    assert.ok(mainListener.users.some((u) => u.username.startsWith("mp-n-")));
    assert.ok(mainListener.users.some((u) => u.username.startsWith("p_")));
    assert.ok(plan.doc.rules.some((r) => r.startsWith("IN-USER,mp-n-")));
    for (const l of plan.doc.listeners) {
      assert.equal(l.listen, "127.0.0.1");
    }
    assert.ok(plan.doc.rules.includes("DOMAIN-SUFFIX,deepseek.com,DIRECT"));
    assert.equal(plan.doc.rules[plan.doc.rules.length - 1], "MATCH,MAGPIE_MAIN");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("轻量纯 JS 代理引擎端到端 CONNECT 分流（直连 / 上游代理鉴权 / 拒绝）", async () => {
  // 1. 启动一个模拟目标服务端
  const targetHits = [];
  const targetSrv = http.createServer((req, res) => {
    targetHits.push(req.url);
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("hello-target");
  });
  await new Promise((r) => targetSrv.listen(0, "127.0.0.1", r));
  const targetPort = targetSrv.address().port;

  // 2. 启动一个模拟上游 HTTP CONNECT 代理（校验 Basic 认证并透传到 targetSrv）
  const upstreamHits = [];
  const upstreamSrv = http.createServer();
  upstreamSrv.on("connect", (req, clientSock, head) => {
    upstreamHits.push({ url: req.url, auth: req.headers["proxy-authorization"] });
    const up = net.connect({ host: "127.0.0.1", port: targetPort }, () => {
      clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head?.length) up.write(head);
      up.pipe(clientSock);
      clientSock.pipe(up);
    });
    up.on("error", () => clientSock.destroy());
    clientSock.on("error", () => up.destroy());
  });
  await new Promise((r) => upstreamSrv.listen(0, "127.0.0.1", r));
  const upstreamPort = upstreamSrv.address().port;

  // 3. 启动 LiteProxyServer
  const proxyPort = await findFreePort(0);
  const lite = new LiteProxyServer();
  const cfg = defaultConfig();
  cfg.proxyPort = proxyPort;
  cfg.externalProxies = [
    { id: "up1", name: "MockUp", protocol: "http", host: "127.0.0.1", port: upstreamPort, username: "u", password: "p" },
  ];
  cfg.mainTarget = { kind: "external", id: "up1" };
  cfg.rules = [
    { id: "r1", name: "Block", type: "domain", pattern: "blocked.test", action: "reject", enabled: true },
  ];
  await lite.start(cfg);

  try {
    // A) 命中拒绝规则 -> 403
    const blockedStatus = await new Promise((resolve, reject) => {
      const sock = net.connect(proxyPort, "127.0.0.1", () => {
        sock.write("CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n");
      });
      let data = "";
      sock.on("data", (c) => {
        data += c.toString("latin1");
        if (data.includes("\r\n\r\n")) {
          sock.destroy();
          resolve(data.split("\r\n")[0]);
        }
      });
      sock.on("error", reject);
    });
    assert.match(blockedStatus, /403 Forbidden/);

    // B) 命中主代理 -> 经过上游代理且携带 Basic Auth，最终抵达模拟目标
    const proxiedBody = await new Promise((resolve, reject) => {
      const sock = net.connect(proxyPort, "127.0.0.1", () => {
        sock.write(`CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n`);
      });
      let stage = 0;
      let buf = "";
      sock.on("data", (c) => {
        buf += c.toString("latin1");
        if (stage === 0 && buf.includes("\r\n\r\n")) {
          assert.match(buf, /200 Connection Established/);
          stage = 1;
          buf = "";
          sock.write("GET /via-proxy HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n");
        }
      });
      sock.on("end", () => resolve(buf));
      sock.on("error", reject);
    });
    assert.ok(proxiedBody.includes("hello-target"));
    assert.equal(upstreamHits.length, 1);
    assert.equal(upstreamHits[0].url, "api.anthropic.com:443");
    assert.equal(upstreamHits[0].auth, "Basic " + Buffer.from("u:p").toString("base64"));
    assert.deepEqual(targetHits, ["/via-proxy"]);
  } finally {
    await lite.stop();
    await new Promise((r) => upstreamSrv.close(r));
    await new Promise((r) => targetSrv.close(r));
  }
});

test("HTTP 管理服务安全防线（Host/Origin/Token/CSP）与完整开关流程", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-srv-"));
  const proxyPort = await findFreePort(0);
  const handle = await startServer({
    configDir: dir,
    port: 0,
    options: { proxyPort, forceLite: true },
  });

  try {
    const base = `http://127.0.0.1:${handle.port}`;

    // 1. 静态首页包含 frame-ancestors * wails: 且不设置会拦截 sandboxed opaque origin 的 script-src/connect-src 'self'
    const homeRes = await fetch(`${base}/`);
    assert.equal(homeRes.status, 200);
    const csp = homeRes.headers.get("content-security-policy") || "";
    assert.match(csp, /frame-ancestors \* wails:/);
    assert.doesNotMatch(csp, /script-src\s+'self'|connect-src\s+'self'/);
    const html = await homeRes.text();
    assert.ok(html.includes(handle.token));
    assert.doesNotMatch(html, /__MAGPIE_PROXY_VERSION__/);
    assert.match(html, /id="versionBadge">v\d+\.\d+\.\d+</);
    // Magpie iframe 只有 sandbox="allow-scripts"（没有 allow-forms），绝不能使用 <form> 或 type="submit"
    assert.doesNotMatch(html, /<form\b/i);
    assert.doesNotMatch(html, /type=["']submit["']/i);

    // 1b. 模拟 Magpie sandbox="allow-scripts" iframe (Origin: null) 导入并解析节点
    const importRes = await fetch(`${base}/api/subscriptions`, {
      method: "POST",
      headers: {
        origin: "null",
        "content-type": "application/json",
        [TOKEN_HEADER]: handle.token,
      },
      body: JSON.stringify({
        name: "SandboxTest",
        content: "trojan://pass@hk.example.com:443#HK%20Sandbox",
      }),
    });
    assert.equal(importRes.status, 200);
    const imported = await importRes.json();
    assert.deepEqual(imported.subscription.nodeNames, ["HK Sandbox"]);

    // 2. 无口令调用 API 被拒绝（401）
    const unauth = await fetch(`${base}/api/state`);
    assert.equal(unauth.status, 401);

    // 3. 跨站 Origin 被拒绝（403）
    const crossOrigin = await fetch(`${base}/api/state`, {
      headers: { origin: "https://evil.example", [TOKEN_HEADER]: handle.token },
    });
    assert.equal(crossOrigin.status, 403);

    // 4. 合法口令读取状态、添加外部代理、开启开关 -> 检查仅写了 Magpie settings.json -> 关闭后还原
    const headers = { "content-type": "application/json", [TOKEN_HEADER]: handle.token };
    const addExt = await fetch(`${base}/api/external-proxies`, {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "LocalTest", protocol: "http", host: "127.0.0.1", port: 19001 }),
    });
    assert.equal(addExt.status, 200);

    const onRes = await fetch(`${base}/api/toggle`, {
      method: "POST",
      headers,
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(onRes.status, 200);
    const onState = await onRes.json();
    assert.equal(onState.config.enabled, true);
    assert.equal(onState.runtime.running, true);

    const magpieOn = await readMagpieSettings(dir);
    assert.equal(magpieOn.proxy, "@mp_main");

    const offRes = await fetch(`${base}/api/toggle`, {
      method: "POST",
      headers,
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(offRes.status, 200);
    const magpieOff = await readMagpieSettings(dir);
    assert.equal(magpieOff.proxy, undefined);
  } finally {
    await handle.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("管理口令跨插件宿主重启保持有效：旧页面口令对新宿主仍可用，删除口令文件后才轮换", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-token-"));
  const otherDir = await mkdtemp(join(tmpdir(), "magpie-proxy-token-other-"));
  const proxyPort = await findFreePort(0);
  const opts = { configDir: dir, port: 0, options: { proxyPort, forceLite: true } };
  let handle = null;
  try {
    handle = await startServer(opts);
    const firstToken = handle.token;
    assert.match(firstToken, /^[0-9a-f]{64}$/);
    const tokenFile = join(dir, "magpie-proxy", UI_TOKEN_FILE);
    assert.equal((await readFile(tokenFile, "utf8")).trim(), firstToken);

    const firstBase = `http://127.0.0.1:${handle.port}`;
    const before = await fetch(`${firstBase}/api/state`, { headers: { [TOKEN_HEADER]: firstToken } });
    assert.equal(before.status, 200);
    await handle.close();
    handle = null;

    // 模拟 Magpie 因代理设置变化替换插件宿主：新进程、同一配置目录
    handle = await startServer(opts);
    assert.equal(handle.token, firstToken);
    const secondBase = `http://127.0.0.1:${handle.port}`;
    const oldPageAfterRestart = await fetch(`${secondBase}/api/state`, {
      headers: { origin: "null", [TOKEN_HEADER]: firstToken },
    });
    assert.equal(oldPageAfterRestart.status, 200, "重启后旧口令必须仍然有效");
    await handle.close();
    handle = null;

    // 不同配置目录独立签发
    const otherToken = await resolveUiToken(otherDir);
    assert.match(otherToken, /^[0-9a-f]{64}$/);
    assert.notEqual(otherToken, firstToken);

    // 删除口令文件（强制轮换）后重启：签发新口令，旧口令才被拒绝
    await rm(tokenFile);
    handle = await startServer(opts);
    assert.match(handle.token, /^[0-9a-f]{64}$/);
    assert.notEqual(handle.token, firstToken);
    assert.equal((await readFile(tokenFile, "utf8")).trim(), handle.token);
    const stale = await fetch(`http://127.0.0.1:${handle.port}/api/state`, {
      headers: { [TOKEN_HEADER]: firstToken },
    });
    assert.equal(stale.status, 401);
  } finally {
    if (handle) await handle.close();
    await rm(dir, { recursive: true, force: true });
    await rm(otherDir, { recursive: true, force: true });
  }
});

test("真实 Mihomo 核心启动、鉴权校验、热切换节点与干净退出", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-mihomo-"));
  const runner = new MihomoRunner(dir);
  try {
    const bin = await locateMihomoBinary("", dir);
    if (!bin.path) {
      t.skip("本机未检测到 mihomo 可执行文件，跳过真实内核测试");
      return;
    }

    await saveSubscriptionProxies(
      "sub_live",
      [
        { name: "Mock Node A", type: "socks5", server: "127.0.0.1", port: 19991, udp: true },
        { name: "Mock Node B", type: "socks5", server: "127.0.0.1", port: 19992, udp: true },
      ],
      dir,
    );

    const cfg = defaultConfig();
    cfg.enabled = true;
    cfg.proxyPort = await findFreePort(0);
    cfg.subscriptions = [
      { id: "sub_live", name: "LiveSub", url: "", updatedAt: Date.now(), nodeNames: ["Mock Node A", "Mock Node B"] },
    ];
    cfg.mainTarget = { kind: "node", subId: "sub_live", nodeName: "Mock Node A" };

    const plan = await runner.start(cfg);
    assert.equal(runner.running, true);
    assert.ok(runner.pid > 0);

    // 校验控制端口强制要求 secret，防止本机其他程序越权操控
    const noAuth = await fetch(`http://127.0.0.1:${plan.apiPort}/version`);
    assert.equal(noAuth.status, 401);

    const withAuth = await fetch(`http://127.0.0.1:${plan.apiPort}/version`, {
      headers: { authorization: `Bearer ${plan.secret}` },
    });
    assert.equal(withAuth.status, 200);

    // 校验热切换节点
    const switched = await runner.selectMainOutbound({ kind: "node", subId: "sub_live", nodeName: "Mock Node B" });
    assert.equal(switched, true);

    await runner.stop();
    assert.equal(runner.running, false);
  } finally {
    await runner.stop();
    await rm(dir, { recursive: true, force: true });
  }
});
