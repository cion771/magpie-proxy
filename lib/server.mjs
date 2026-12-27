// Magpie Proxy 本地 HTTP 服务（仅监听 127.0.0.1）：
//   - 提供页面静态资源（ui/）与 /api/* 控制接口
//   - 安全防线与 Magpie 官方 page-chat 一致：Host 校验 + Origin 校验 + 每进程随机口令（x-magpie-proxy-token）
//   - 返回 Content-Security-Policy: frame-ancestors * wails: 以同时兼容桌面窗口（Windows/macOS/Linux）和 magpie web

import { randomBytes, timingSafeEqual } from "node:crypto";
import { open, readFile } from "node:fs/promises";
import http from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { ProxyEngine } from "./engine.mjs";
import { readMagpieFontCss } from "./magpie-sync.mjs";
import { magpieConfigDir, PLUGIN_ROOT, pluginDataDir, pluginVersion, writeAtomic } from "./paths.mjs";
import { DEFAULT_UI_PORT } from "./store.mjs";

export const TOKEN_HEADER = "x-magpie-proxy-token";
export const UI_TOKEN_FILE = "ui-token";
const UI_TOKEN_RE = /^[0-9a-f]{64}$/;

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

async function readStoredToken(file) {
  try {
    const value = (await readFile(file, "utf8")).trim();
    return UI_TOKEN_RE.test(value) ? value : "";
  } catch {
    return "";
  }
}

// Magpie 在代理设置变化时会替换 Bun 插件宿主进程。口令必须跨重启保持稳定，
// 否则已经打开的页面仍拿着旧口令，下一次 API 请求就会 401（Missing or invalid token）。
export async function resolveUiToken(configDir) {
  const file = join(pluginDataDir(configDir), UI_TOKEN_FILE);
  const existing = await readStoredToken(file);
  if (existing) return existing;

  const fresh = randomBytes(32).toString("hex");
  try {
    // 独占创建：多个宿主同时冷启动时只有一个能写入，其余进程读取同一个值
    const fh = await open(file, "wx", 0o600);
    try {
      await fh.writeFile(fresh + "\n", "utf8");
    } finally {
      await fh.close();
    }
  } catch (err) {
    if (err?.code === "EEXIST") {
      for (let i = 0; i < 20; i++) {
        const stored = await readStoredToken(file);
        if (stored) return stored;
        await delay(25);
      }
    }
  }
  const stored = await readStoredToken(file);
  if (stored) return stored;
  await writeAtomic(file, fresh + "\n");
  return (await readStoredToken(file)) || fresh;
}

const UI_ROOT = join(PLUGIN_ROOT, "ui");
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json; charset=utf-8",
};

// 注意：Magpie 桌面端插件页面运行在 <iframe sandbox="allow-scripts"> 的 opaque origin ("null") 中，
// 不能设置 default-src/script-src/connect-src 'self'（'self' 无法匹配 opaque origin，会拦截脚本和 API 请求）。
// 安全防线由 Host 白名单 + Origin 白名单 + 仅注入无 CORS 首页的每进程随机 TOKEN 共同保证（与官方 page-chat 一致）。
const PAGE_CSP = "frame-ancestors * wails:";

export async function startServer(opts = {}) {
  const configDir = opts.configDir || magpieConfigDir();
  const rawPort = opts.port ?? opts.options?.port ?? DEFAULT_UI_PORT;
  const requestedPort = Number(rawPort);
  const port = Number.isInteger(requestedPort) && requestedPort >= 0 && requestedPort <= 65535
    ? requestedPort
    : DEFAULT_UI_PORT;

  const engine = opts.engine || new ProxyEngine({ configDir, options: opts.options || {} });
  let token = "";
  let ready = false;
  const hosts = new Set();
  const ownOrigins = new Set();

  const refreshHostAllowlist = (actualPort) => {
    hosts.clear();
    ownOrigins.clear();
    for (const h of [`127.0.0.1:${actualPort}`, `localhost:${actualPort}`, `[::1]:${actualPort}`]) {
      hosts.add(h);
      ownOrigins.add(`http://${h}`);
    }
  };

  const hostAllowed = (req) => hosts.has(String(req.headers.host || "").toLowerCase());
  const originAllowed = (req) => {
    const o = req.headers.origin;
    return o === undefined || o === "null" || ownOrigins.has(o);
  };
  const tokenValid = (req) => {
    const got = Buffer.from(String(req.headers[TOKEN_HEADER] || ""));
    const want = Buffer.from(token);
    return got.length === want.length && timingSafeEqual(got, want);
  };

  const sendJson = (res, status, data, req) => {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...corsHeaders(req, ownOrigins),
    });
    res.end(body);
  };

  const handler = async (req, res) => {
    const urlObj = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = urlObj.pathname;

    if (!ready) {
      if (pathname === "/api/ping") sendJson(res, 503, { ok: false, error: "代理服务正在初始化" }, req);
      else {
        res.writeHead(503, { "content-type": "text/plain; charset=utf-8" });
        res.end("Proxy service is starting");
      }
      return;
    }
    if (!hostAllowed(req)) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8" });
      res.end("Forbidden host");
      return;
    }

    if (req.method === "OPTIONS") {
      if (!originAllowed(req)) {
        res.writeHead(403);
        res.end();
        return;
      }
      res.writeHead(204, corsHeaders(req, ownOrigins));
      res.end();
      return;
    }

    // 公开无害端点：健康检查与字体 CSS
    if (pathname === "/api/ping" && req.method === "GET") {
      sendJson(res, 200, { ok: true, version: pluginVersion(), mode: engine.mode }, req);
      return;
    }
    if (pathname === "/api/fonts.css" && req.method === "GET") {
      const css = await readMagpieFontCss(configDir);
      res.writeHead(200, {
        "content-type": "text/css; charset=utf-8",
        "cache-control": "no-store",
        "access-control-allow-origin": "*",
        "x-content-type-options": "nosniff",
      });
      res.end(css);
      return;
    }

    // API 路由全部强制 Origin + Token 校验
    if (pathname.startsWith("/api/")) {
      if (!originAllowed(req)) {
        sendJson(res, 403, { error: "Forbidden origin" }, req);
        return;
      }
      if (!tokenValid(req)) {
        sendJson(res, 401, { error: "Missing or invalid token" }, req);
        return;
      }
      try {
        await handleApi(req, res, pathname, engine, (status, data) => sendJson(res, status, data, req));
      } catch (err) {
        sendJson(res, 400, { error: err?.message || String(err) }, req);
      }
      return;
    }

    // 静态 UI 页面（index.html 动态注入每进程口令，且不附带 CORS 允许头，防止外站窃取口令）
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405);
      res.end();
      return;
    }

    const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const resolvedPath = resolve(UI_ROOT, normalize(rel));
    if (!resolvedPath.startsWith(resolve(UI_ROOT))) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }

    try {
      const content = await readFile(resolvedPath);
      const ext = extname(resolvedPath).toLowerCase();
      if (rel === "index.html") {
        const html = content
          .toString("utf8")
          .replaceAll("__MAGPIE_PROXY_TOKEN__", token)
          .replaceAll("__MAGPIE_PROXY_VERSION__", pluginVersion());
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "content-security-policy": PAGE_CSP,
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
        });
        res.end(req.method === "HEAD" ? undefined : html);
        return;
      }
      res.writeHead(200, {
        "content-type": MIME[ext] || "application/octet-stream",
        "cache-control": "no-cache",
        "access-control-allow-origin": "*",
        "content-security-policy": PAGE_CSP,
        "x-content-type-options": "nosniff",
      });
      res.end(req.method === "HEAD" ? undefined : content);
    } catch {
      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
      res.end("Not found");
    }
  };

  const srv = http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json; charset=utf-8" });
      }
      res.end(JSON.stringify({ error: err?.message || "Internal server error" }));
    });
  });

  await new Promise((resolveListen, rejectListen) => {
    srv.once("error", rejectListen);
    srv.listen(port, "127.0.0.1", () => {
      srv.off("error", rejectListen);
      resolveListen();
    });
  });

  const addr = srv.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  refreshHostAllowlist(actualPort);
  try {
    try {
      token = await resolveUiToken(configDir);
    } catch {
      token = randomBytes(32).toString("hex");
    }
    await engine.init();
    ready = true;
  } catch (err) {
    await new Promise((done) => {
      srv.close(() => done());
      srv.closeAllConnections?.();
    });
    await Promise.resolve().then(() => engine.shutdown?.()).catch(() => {});
    throw err;
  }

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    ready = false;
    let firstError = null;
    try {
      await engine.shutdown();
    } catch (err) {
      firstError = err;
    }
    await new Promise((done) => {
      srv.close(() => done());
      srv.closeAllConnections?.();
    });
    if (firstError) throw firstError;
  };

  return { server: srv, port: actualPort, token, engine, close };
}

async function handleApi(req, res, pathname, engine, send) {
  const method = req.method;

  if (pathname === "/api/state" && method === "GET") {
    send(200, await engine.getState());
    return;
  }

  if (pathname === "/api/toggle" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.toggle(body.enabled === true));
    return;
  }

  if (pathname === "/api/main-target" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.selectMainTarget(body.target));
    return;
  }

  if (pathname === "/api/scopes" && method === "PUT") {
    const body = await readJsonBody(req);
    send(200, await engine.updatePatch({ scopes: body.scopes }));
    return;
  }

  if (pathname === "/api/rules" && method === "PUT") {
    const body = await readJsonBody(req);
    send(200, await engine.updatePatch({ rules: body.rules }));
    return;
  }

  if (pathname === "/api/pinned-nodes" && method === "PUT") {
    const body = await readJsonBody(req);
    const patch = { pinnedNodes: body.pinnedNodes };
    if (typeof body.syncNamedProxies === "boolean") patch.syncNamedProxies = body.syncNamedProxies;
    send(200, await engine.updatePatch(patch));
    return;
  }

  if (pathname === "/api/settings" && method === "PUT") {
    const body = await readJsonBody(req);
    const allowed = {};
    if (body.proxyPort !== undefined) allowed.proxyPort = body.proxyPort;
    if (body.mihomoPath !== undefined) allowed.mihomoPath = body.mihomoPath;
    if (body.testUrl !== undefined) allowed.testUrl = body.testUrl;
    if (body.syncNamedProxies !== undefined) allowed.syncNamedProxies = body.syncNamedProxies;
    if (body.interfaceMode !== undefined) allowed.interfaceMode = body.interfaceMode;
    if (body.interfaceName !== undefined) allowed.interfaceName = body.interfaceName;
    if (body.mergeByExitIp !== undefined) allowed.mergeByExitIp = body.mergeByExitIp;
    if (body.excludeRiskyNodes !== undefined) allowed.excludeRiskyNodes = body.excludeRiskyNodes;
    if (body.riskExcludeRules !== undefined) allowed.riskExcludeRules = body.riskExcludeRules;
    if (body.probeTargets !== undefined) allowed.probeTargets = body.probeTargets;
    if (body.autoFailoverMode !== undefined) allowed.autoFailoverMode = body.autoFailoverMode;
    send(200, await engine.updatePatch(allowed));
    return;
  }

  if (pathname === "/api/traffic" && method === "GET") {
    send(200, await engine.getTraffic());
    return;
  }

  if (pathname === "/api/traffic/reset" && method === "POST") {
    send(200, await engine.resetTraffic());
    return;
  }

  if (pathname === "/api/probe/subscription" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.probeSubscription(body.subId, {
      checkExits: body.checkExits !== false,
      checkServices: body.checkServices !== false,
    }));
    return;
  }

  if (pathname === "/api/probe/target" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.probeTarget(body.target, {
      checkExit: body.checkExit !== false,
      checkServices: body.checkServices !== false,
    }));
    return;
  }

  if (pathname === "/api/failover/check" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.checkAndFailover({ autoSwitch: body.autoSwitch === true }));
    return;
  }

  if (pathname === "/api/external-proxies" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.addExternalProxy(body));
    return;
  }

  const extMatch = /^\/api\/external-proxies\/([^/]+)$/.exec(pathname);
  if (extMatch && method === "DELETE") {
    send(200, await engine.removeExternalProxy(decodeURIComponent(extMatch[1])));
    return;
  }

  if (pathname === "/api/subscriptions" && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.importSubscription(body));
    return;
  }

  const subRefresh = /^\/api\/subscriptions\/([^/]+)\/refresh$/.exec(pathname);
  if (subRefresh && method === "POST") {
    const body = await readJsonBody(req);
    send(200, await engine.refreshSubscription(decodeURIComponent(subRefresh[1]), body));
    return;
  }

  const subDelete = /^\/api\/subscriptions\/([^/]+)$/.exec(pathname);
  if (subDelete && method === "DELETE") {
    send(200, await engine.removeSubscription(decodeURIComponent(subDelete[1])));
    return;
  }

  if (pathname === "/api/test-delay" && method === "POST") {
    const body = await readJsonBody(req);
    if (body.subId && body.all) {
      send(200, await engine.testSubscriptionDelays(body.subId));
      return;
    }
    send(200, await engine.testTargetDelay(body.target));
    return;
  }

  if (pathname === "/api/test-connectivity" && method === "POST") {
    send(200, await engine.testConnectivity());
    return;
  }

  if (pathname === "/api/restore-magpie" && method === "POST") {
    send(200, await engine.restoreMagpie());
    return;
  }

  send(404, { error: "Unknown API route" });
}

function corsHeaders(req, ownOrigins) {
  const o = req.headers?.origin;
  const allow = o === "null" ? "null" : o && ownOrigins.has(o) ? o : "null";
  return {
    "access-control-allow-origin": allow,
    "access-control-allow-headers": `content-type, ${TOKEN_HEADER}`,
    "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
    vary: "Origin",
  };
}

async function readJsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 8 * 1024 * 1024) throw new Error("请求体过大（超过 8MB）");
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new Error("请求体不是合法的 JSON");
  }
}
