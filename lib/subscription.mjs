// 订阅拉取与多协议解析器：
// 支持 Clash YAML（含超长机场配置自动抽取 proxies 区块）、纯 YAML 节点数组、JSON、Base64 订阅、
// 以及多行节点 URI（vless / vmess（JSON 与 Shadowrocket）/ trojan / ss / ssr / hysteria2 / hy2 / hysteria / tuic / anytls / socks5 / http）。

import { rm } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import { join } from "node:path";
import tls from "node:tls";
import { dialViaUpstream } from "./lite-proxy.mjs";
import { magpieConfigDir, readJsonFile, subscriptionsDir, writeJsonAtomic } from "./paths.mjs";
import { extractClashProxiesSection, parseYaml } from "./yaml.mjs";

export function subscriptionFilePath(subId, configDir = magpieConfigDir()) {
  return join(subscriptionsDir(configDir), `${subId}.json`);
}

export async function saveSubscriptionProxies(subId, proxies, configDir = magpieConfigDir()) {
  await writeJsonAtomic(subscriptionFilePath(subId, configDir), { proxies });
}

export async function loadSubscriptionProxies(subId, configDir = magpieConfigDir()) {
  const data = await readJsonFile(subscriptionFilePath(subId, configDir), null);
  return Array.isArray(data?.proxies) ? data.proxies : [];
}

export async function deleteSubscriptionProxies(subId, configDir = magpieConfigDir()) {
  await rm(subscriptionFilePath(subId, configDir), { force: true }).catch(() => {});
}

/**
 * 拉取远程订阅链接并解析节点。
 * 支持通过指定 HTTP/HTTPS/SOCKS5 代理拉取（兼容 Bun 与 Node.js），并自动跟随 3xx 重定向。
 */
export async function fetchSubscription(url, options = {}) {
  const trimmed = String(url || "").trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new Error("订阅链接必须以 http:// 或 https:// 开头");
  }

  const proxyUrl = String(options.proxyUrl || "").trim();
  const timeoutMs = options.timeoutMs || 20000;
  const userAgent = options.userAgent || "clash-verge/v2.0.0";

  let status = 0;
  let headers = {};
  let text = "";

  if (proxyUrl) {
    const ext = parseProxyUrlToExt(proxyUrl);
    const res = await fetchTextViaProxy(trimmed, ext, { userAgent, timeoutMs });
    status = res.status;
    headers = res.headers;
    text = res.text;
  } else {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(trimmed, {
        method: "GET",
        redirect: "follow",
        headers: {
          "user-agent": userAgent,
          accept: "*/*",
        },
        signal: controller.signal,
      });
      status = resp.status;
      headers = { "subscription-userinfo": resp.headers.get("subscription-userinfo") || "" };
      text = await resp.text();
    } catch (err) {
      if (err?.name === "AbortError") {
        throw new Error("拉取订阅超时（20 秒），如果订阅地址需要代理访问，请先填写「拉取代理」或直接粘贴订阅内容");
      }
      const detail = err?.cause?.message || err?.message || String(err);
      throw new Error(`拉取订阅失败：${detail}（若链接需翻墙访问，可指定拉取代理或粘贴/导入本地文件）`);
    } finally {
      clearTimeout(timer);
    }
  }

  if (status < 200 || status >= 300) {
    throw new Error(`订阅服务器返回 HTTP ${status}`);
  }

  const userInfo = parseUserInfoHeader(headers["subscription-userinfo"]);
  const parsed = parseSubscriptionContent(text);
  return { ...parsed, userInfo };
}

function parseProxyUrlToExt(raw) {
  const withScheme = /^[a-z]+:\/\//i.test(raw) ? raw : `http://${raw}`;
  const u = new URL(withScheme);
  const proto = u.protocol.replace(":", "").toLowerCase();
  const protocol = proto === "socks5h" || proto === "socks" ? "socks5" : proto;
  if (!["http", "https", "socks5"].includes(protocol)) {
    throw new Error(`不支持的拉取代理协议：${proto}`);
  }
  const port = Number(u.port) || (protocol === "socks5" ? 1080 : protocol === "https" ? 443 : 80);
  return {
    protocol,
    host: u.hostname.replace(/^\[|\]$/g, ""),
    port,
    username: decodeURIComponent(u.username || ""),
    password: decodeURIComponent(u.password || ""),
  };
}

async function fetchTextViaProxy(rawUrl, extProxy, { userAgent, timeoutMs }, redirects = 0) {
  if (redirects > 5) throw new Error("订阅链接重定向次数过多");
  const u = new URL(rawUrl);
  const isHttps = u.protocol === "https:";
  const port = Number(u.port) || (isHttps ? 443 : 80);
  const sock = await dialViaUpstream(u.hostname, port, extProxy, timeoutMs);
  const transportSock = isHttps ? tls.connect({ socket: sock, servername: u.hostname }) : sock;

  return new Promise((resolve, reject) => {
    const mod = isHttps ? https : http;
    const req = mod.request(
      {
        createConnection: () => transportSock,
        hostname: u.hostname,
        port,
        path: u.pathname + u.search,
        method: "GET",
        headers: {
          host: u.host,
          "user-agent": userAgent,
          accept: "*/*",
          connection: "close",
        },
      },
      (res) => {
        const loc = res.headers.location;
        if (res.statusCode && [301, 302, 303, 307, 308].includes(res.statusCode) && loc) {
          res.resume();
          const nextUrl = new URL(loc, u).toString();
          fetchTextViaProxy(nextUrl, extProxy, { userAgent, timeoutMs }, redirects + 1).then(resolve, reject);
          return;
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode || 0,
            headers: res.headers || {},
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    const timer = setTimeout(() => {
      req.destroy(new Error("通过代理拉取订阅超时"));
    }, timeoutMs);
    req.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    req.on("close", () => clearTimeout(timer));
    req.end();
  });
}

export function parseUserInfoHeader(header) {
  if (!header) return null;
  const info = { upload: 0, download: 0, total: 0, expire: 0 };
  let any = false;
  for (const part of String(header).split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim().toLowerCase();
    const v = Number(part.slice(idx + 1).trim());
    if (!Number.isFinite(v) || v < 0) continue;
    if (k === "upload" || k === "download" || k === "total" || k === "expire") {
      info[k] = Math.floor(v);
      any = true;
    }
  }
  return any ? info : null;
}

/**
 * 解析订阅文本（Clash YAML / 独立 YAML 节点列表 / JSON / Base64 / 纯 URI 列表），返回 { proxies, nodeNames }。
 */
export function parseSubscriptionContent(content) {
  const trimmed = String(content ?? "").replace(/^\uFEFF/, "").trim();
  if (!trimmed) {
    throw new Error("订阅内容为空");
  }

  // 检测是否误拉到 HTML 网页（如 Cloudflare 验证页、404/登录页）
  if (/^<!doctype\s+html|^<html[\s>]/i.test(trimmed)) {
    throw new Error("订阅返回的是 HTML 网页而非节点数据，请检查订阅链接是否有效、过期或被拦截");
  }

  // 1. 尝试 JSON 格式（{ proxies: [...] } 或 [ { name, type, server, port } ]）
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsedJson = JSON.parse(trimmed);
      const arr = Array.isArray(parsedJson) ? parsedJson : Array.isArray(parsedJson?.proxies) ? parsedJson.proxies : null;
      if (arr) {
        const res = collectClashProxyObjects(arr);
        if (res) return res;
      }
    } catch {}
  }

  // 2. 尝试 Clash YAML（先精准抽取 proxies 区块避免大配置里其他字段干扰，再兜底全文解析）
  if (/(^|\n)\s*proxies\s*:/m.test(trimmed)) {
    const section = extractClashProxiesSection(trimmed);
    for (const candidate of [section, trimmed].filter(Boolean)) {
      const doc = parseYaml(candidate);
      if (doc && Array.isArray(doc.proxies) && doc.proxies.length > 0) {
        const res = collectClashProxyObjects(doc.proxies);
        if (res) return res;
      }
    }
    if (/(^|\n)\s*proxy-providers\s*:/m.test(trimmed)) {
      throw new Error("该 Clash 配置使用了外部 proxy-providers（不含内联 proxies），请直接导入对应的 provider 订阅链接");
    }
  }

  // 3. 尝试无 `proxies:` 头的纯 YAML 节点数组（如直接粘贴 `- name: ...`）
  if (/^\s*-\s+(name|type|server|\{)/m.test(trimmed)) {
    const doc = parseYaml(trimmed);
    if (Array.isArray(doc)) {
      const res = collectClashProxyObjects(doc);
      if (res) return res;
    }
  }

  // 4. 尝试 Base64 解码后再解析（支持 Base64 包裹的 URI 列表或 Clash YAML）
  const decoded = tryDecodeBase64Subscription(trimmed) ?? trimmed;
  if (decoded !== trimmed && /(^|\n)\s*proxies\s*:/m.test(decoded)) {
    return parseSubscriptionContent(decoded);
  }

  const proxies = [];
  const nodeNames = [];
  const seen = new Map();
  for (const rawLine of decoded.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("//")) continue;
    const node = parseUriToClashProxy(line);
    if (!node) continue;
    const uniqueName = deduplicateName(String(node.name || "Node").trim() || "Node", seen);
    node.name = uniqueName;
    proxies.push(node);
    nodeNames.push(uniqueName);
  }

  if (proxies.length === 0) {
    throw new Error(
      "未在订阅内容中解析出有效节点（支持 Clash YAML、Base64 订阅，以及 vless / vmess / trojan / ss / ssr / hysteria2 / tuic / anytls / socks5 / http 链接）",
    );
  }
  return { proxies, nodeNames };
}

function collectClashProxyObjects(items) {
  const proxies = [];
  const nodeNames = [];
  const seen = new Map();
  for (const item of items) {
    if (!item || typeof item !== "object" || !item.type || !item.server) continue;
    const baseName = String(item.name || `${item.type}-${item.server}`).trim();
    const uniqueName = deduplicateName(baseName, seen);
    const clone = { ...item, name: uniqueName };
    if (typeof clone.port === "string" && /^\d+$/.test(clone.port)) {
      clone.port = Number(clone.port);
    }
    proxies.push(clone);
    nodeNames.push(uniqueName);
  }
  return proxies.length > 0 ? { proxies, nodeNames } : null;
}

function deduplicateName(base, seen) {
  const count = (seen.get(base) || 0) + 1;
  seen.set(base, count);
  return count === 1 ? base : `${base} (${count})`;
}

export function decodeBase64Flexible(input) {
  const clean = String(input || "").trim().replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) return null;
  const pad = clean.length % 4 === 0 ? clean : clean + "=".repeat(4 - (clean.length % 4));
  try {
    const buf = Buffer.from(pad, "base64");
    const text = buf.toString("utf8");
    if (!text) return null;
    return text;
  } catch {
    return null;
  }
}

function tryDecodeBase64Subscription(text) {
  if (/^(vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|anytls|socks5?|https?):\/\//i.test(text)) {
    return null;
  }
  const decoded = decodeBase64Flexible(text);
  if (!decoded) return null;
  if (
    /(vless|vmess|trojan|ss|ssr|hysteria2|hy2|hysteria|tuic|anytls|socks5?|https?):\/\//i.test(decoded) ||
    /(^|\n)\s*proxies\s*:/m.test(decoded)
  ) {
    return decoded;
  }
  return null;
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * 宽容解析标准 URI，兼容 userinfo 中含特殊字符或 fragment 含中文/空格的情况。
 */
function parseUrlLenient(line) {
  try {
    return new URL(line);
  } catch {
    const schemeEnd = line.indexOf("://");
    if (schemeEnd < 0) return null;
    const scheme = line.slice(0, schemeEnd);
    let rest = line.slice(schemeEnd + 3);
    let hash = "";
    const hashIdx = rest.indexOf("#");
    if (hashIdx >= 0) {
      hash = rest.slice(hashIdx);
      rest = rest.slice(0, hashIdx);
    }
    let search = "";
    const qIdx = rest.indexOf("?");
    if (qIdx >= 0) {
      search = rest.slice(qIdx);
      rest = rest.slice(0, qIdx);
    }
    const atIdx = rest.lastIndexOf("@");
    if (atIdx >= 0) {
      const auth = rest.slice(0, atIdx);
      const hostPart = rest.slice(atIdx + 1);
      const colonIdx = auth.indexOf(":");
      const encodedAuth =
        colonIdx >= 0
          ? `${encodeURIComponent(safeDecode(auth.slice(0, colonIdx)))}:${encodeURIComponent(safeDecode(auth.slice(colonIdx + 1)))}`
          : encodeURIComponent(safeDecode(auth));
      try {
        return new URL(`${scheme}://${encodedAuth}@${hostPart}${search}${hash}`);
      } catch {
        return null;
      }
    }
    return null;
  }
}

/**
 * 将单条代理 URI 解析为 Mihomo/Clash 节点对象。
 */
export function parseUriToClashProxy(uri) {
  const line = String(uri || "").trim();
  const idx = line.indexOf("://");
  if (idx <= 0) return null;
  const scheme = line.slice(0, idx).toLowerCase();
  try {
    switch (scheme) {
      case "vmess":
        return parseVmess(line.slice(8));
      case "vless":
        return parseVless(line);
      case "trojan":
        return parseTrojan(line);
      case "ss":
        return parseShadowsocks(line.slice(5));
      case "ssr":
        return parseShadowsocksR(line.slice(6));
      case "hysteria2":
      case "hy2":
        return parseHysteria2(line);
      case "hysteria":
        return parseHysteria1(line);
      case "tuic":
        return parseTuic(line);
      case "anytls":
        return parseAnyTls(line);
      case "socks5":
      case "socks":
        return parseSocks5(line);
      case "http":
      case "https":
        return parseHttpUri(line);
      default:
        return null;
    }
  } catch {
    return null;
  }
}

function parseVmess(payload) {
  // 1. 标准 V2RayN Base64 JSON 格式
  const qIdx = payload.indexOf("?");
  const b64Part = qIdx >= 0 ? payload.slice(0, qIdx) : payload;
  const decoded = decodeBase64Flexible(b64Part);
  if (decoded && decoded.trim().startsWith("{")) {
    const j = JSON.parse(decoded);
    const server = String(j.add || "").trim();
    const port = Number(j.port);
    const uuid = String(j.id || "").trim();
    if (!server || !Number.isInteger(port) || port < 1 || !uuid) return null;

    const node = {
      name: String(j.ps || `${server}:${port}`).trim(),
      type: "vmess",
      server,
      port,
      uuid,
      alterId: Number(j.aid) || 0,
      cipher: String(j.scy || "auto"),
      udp: true,
    };
    const net = String(j.net || "tcp").toLowerCase();
    if (net && net !== "tcp") node.network = net;
    const tlsVal = String(j.tls || "").toLowerCase();
    if (tlsVal === "tls" || tlsVal === "1" || tlsVal === "true") {
      node.tls = true;
      const sni = String(j.sni || j.host || "").trim();
      if (sni) node.servername = sni;
    }
    if (j.fp) node["client-fingerprint"] = String(j.fp);
    if (net === "ws") {
      const wsOpts = {};
      if (j.path) wsOpts.path = String(j.path);
      if (j.host) wsOpts.headers = { Host: String(j.host) };
      if (Object.keys(wsOpts).length) node["ws-opts"] = wsOpts;
    } else if (net === "grpc") {
      const grpcOpts = {};
      if (j.path) grpcOpts["grpc-service-name"] = String(j.path);
      if (Object.keys(grpcOpts).length) node["grpc-opts"] = grpcOpts;
    }
    return node;
  }

  // 2. Shadowrocket 格式：vmess://base64(cipher:uuid@host:port)?remarks=...&obfs=...
  if (decoded && decoded.includes("@")) {
    const at = decoded.lastIndexOf("@");
    const cred = decoded.slice(0, at);
    const hp = splitHostPort(decoded.slice(at + 1));
    const colon = cred.indexOf(":");
    if (!hp || colon < 0) return null;
    const cipher = cred.slice(0, colon) || "auto";
    const uuid = cred.slice(colon + 1);
    const params = new URLSearchParams(qIdx >= 0 ? payload.slice(qIdx + 1) : "");
    const node = {
      name: safeDecode(params.get("remarks") || `${hp.host}:${hp.port}`),
      type: "vmess",
      server: hp.host,
      port: hp.port,
      uuid,
      alterId: Number(params.get("alterId")) || 0,
      cipher,
      udp: true,
    };
    if (params.get("tls") === "1") {
      node.tls = true;
      if (params.get("peer")) node.servername = params.get("peer");
      if (params.get("allowInsecure") === "1") node["skip-cert-verify"] = true;
    }
    const obfs = (params.get("obfs") || "").toLowerCase();
    if (obfs === "websocket") {
      node.network = "ws";
      const wsOpts = {};
      if (params.get("path")) wsOpts.path = params.get("path");
      if (params.get("obfsParam")) wsOpts.headers = { Host: params.get("obfsParam") };
      if (Object.keys(wsOpts).length) node["ws-opts"] = wsOpts;
    }
    return node;
  }

  return null;
}

function parseVless(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 443;
  const uuid = safeDecode(u.username);
  if (!server || !uuid) return null;

  const q = u.searchParams;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${server}:${port}`,
    type: "vless",
    server,
    port,
    uuid,
    udp: true,
  };
  const flow = q.get("flow");
  if (flow) node.flow = flow;
  const security = (q.get("security") || "").toLowerCase();
  if (security === "tls" || security === "reality") {
    node.tls = true;
    const sni = q.get("sni") || q.get("host");
    if (sni) node.servername = sni;
    if (q.get("fp")) node["client-fingerprint"] = q.get("fp");
    if (q.get("allowInsecure") === "1" || q.get("insecure") === "1") {
      node["skip-cert-verify"] = true;
    }
    const alpn = q.get("alpn");
    if (alpn) node.alpn = alpn.split(",").map((s) => s.trim()).filter(Boolean);
    if (security === "reality") {
      const ro = {};
      if (q.get("pbk")) ro["public-key"] = q.get("pbk");
      if (q.get("sid")) ro["short-id"] = q.get("sid");
      if (Object.keys(ro).length) node["reality-opts"] = ro;
    }
  }
  const type = (q.get("type") || "tcp").toLowerCase();
  if (type && type !== "tcp") node.network = type;
  if (type === "ws") {
    const wsOpts = {};
    if (q.get("path")) wsOpts.path = q.get("path");
    if (q.get("host")) wsOpts.headers = { Host: q.get("host") };
    if (Object.keys(wsOpts).length) node["ws-opts"] = wsOpts;
  } else if (type === "grpc") {
    const grpcOpts = {};
    const sn = q.get("serviceName") || q.get("path");
    if (sn) grpcOpts["grpc-service-name"] = sn;
    if (Object.keys(grpcOpts).length) node["grpc-opts"] = grpcOpts;
  }
  return node;
}

function parseTrojan(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 443;
  const password = safeDecode(u.username);
  if (!server || !password) return null;

  const q = u.searchParams;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${server}:${port}`,
    type: "trojan",
    server,
    port,
    password,
    udp: true,
  };
  const sni = q.get("sni") || q.get("peer");
  if (sni) node.sni = sni;
  if (q.get("allowInsecure") === "1" || q.get("insecure") === "1") {
    node["skip-cert-verify"] = true;
  }
  if (q.get("fp")) node["client-fingerprint"] = q.get("fp");
  const alpn = q.get("alpn");
  if (alpn) node.alpn = alpn.split(",").map((s) => s.trim()).filter(Boolean);
  const type = (q.get("type") || "").toLowerCase();
  if (type && type !== "tcp") node.network = type;
  if (type === "ws") {
    const wsOpts = {};
    if (q.get("path")) wsOpts.path = q.get("path");
    if (q.get("host")) wsOpts.headers = { Host: q.get("host") };
    if (Object.keys(wsOpts).length) node["ws-opts"] = wsOpts;
  } else if (type === "grpc") {
    const grpcOpts = {};
    const sn = q.get("serviceName") || q.get("path");
    if (sn) grpcOpts["grpc-service-name"] = sn;
    if (Object.keys(grpcOpts).length) node["grpc-opts"] = grpcOpts;
  }
  return node;
}

function parseShadowsocks(rest) {
  let body = rest;
  let name = "";
  const hashIdx = body.indexOf("#");
  if (hashIdx >= 0) {
    name = safeDecode(body.slice(hashIdx + 1));
    body = body.slice(0, hashIdx);
  }
  let queryStr = "";
  const qIdx = body.indexOf("?");
  if (qIdx >= 0) {
    queryStr = body.slice(qIdx + 1);
    body = body.slice(0, qIdx);
  }

  let cipher = "";
  let password = "";
  let server = "";
  let port = 0;

  const atIdx = body.lastIndexOf("@");
  if (atIdx >= 0) {
    const userInfoRaw = body.slice(0, atIdx);
    const hostPort = body.slice(atIdx + 1);
    const userInfo = userInfoRaw.includes(":")
      ? safeDecode(userInfoRaw)
      : decodeBase64Flexible(userInfoRaw) || safeDecode(userInfoRaw);
    const colonIdx = userInfo.indexOf(":");
    if (colonIdx < 0) return null;
    cipher = userInfo.slice(0, colonIdx);
    password = userInfo.slice(colonIdx + 1);
    const parsedHost = splitHostPort(hostPort);
    if (!parsedHost) return null;
    server = parsedHost.host;
    port = parsedHost.port;
  } else {
    const decoded = decodeBase64Flexible(body);
    if (!decoded) return null;
    const at = decoded.lastIndexOf("@");
    if (at < 0) return null;
    const userInfo = decoded.slice(0, at);
    const colonIdx = userInfo.indexOf(":");
    if (colonIdx < 0) return null;
    cipher = userInfo.slice(0, colonIdx);
    password = userInfo.slice(colonIdx + 1);
    const parsedHost = splitHostPort(decoded.slice(at + 1));
    if (!parsedHost) return null;
    server = parsedHost.host;
    port = parsedHost.port;
  }

  if (!server || !port || !cipher) return null;
  const node = {
    name: name || `${server}:${port}`,
    type: "ss",
    server,
    port,
    cipher,
    password,
    udp: true,
  };

  if (queryStr) {
    const params = new URLSearchParams(queryStr);
    const pluginParam = params.get("plugin") || "";
    if (pluginParam.startsWith("obfs-local") || pluginParam.startsWith("simple-obfs")) {
      const opts = {};
      for (const seg of pluginParam.split(";").slice(1)) {
        const i = seg.indexOf("=");
        if (i < 0) continue;
        const k = seg.slice(0, i);
        const v = seg.slice(i + 1);
        if (k === "obfs") opts.mode = v;
        else if (k === "obfs-host") opts.host = v;
      }
      if (Object.keys(opts).length) {
        node.plugin = "obfs";
        node["plugin-opts"] = opts;
      }
    }
  }
  return node;
}

function parseShadowsocksR(rest) {
  const decoded = decodeBase64Flexible(rest);
  if (!decoded) return null;
  const [mainPart, queryPart = ""] = decoded.split("/?");
  const parts = mainPart.split(":");
  if (parts.length < 6) return null;
  const passwordB64 = parts.pop();
  const obfs = parts.pop();
  const cipher = parts.pop();
  const protocol = parts.pop();
  const port = Number(parts.pop());
  const server = parts.join(":").replace(/^\[|\]$/g, "");
  const password = decodeBase64Flexible(passwordB64) || "";
  if (!server || !Number.isInteger(port) || !cipher) return null;

  const q = new URLSearchParams(queryPart);
  const remarks = decodeBase64Flexible(q.get("remarks") || "") || `${server}:${port}`;
  const node = {
    name: remarks,
    type: "ssr",
    server,
    port,
    cipher,
    password,
    protocol,
    obfs,
    udp: true,
  };
  const protoparam = decodeBase64Flexible(q.get("protoparam") || "");
  const obfsparam = decodeBase64Flexible(q.get("obfsparam") || "");
  if (protoparam) node["protocol-param"] = protoparam;
  if (obfsparam) node["obfs-param"] = obfsparam;
  return node;
}

function parseHysteria2(line) {
  const normalized = line.replace(/^hy2:\/\//i, "hysteria2://");
  const u = parseUrlLenient(normalized);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 443;
  const password = safeDecode(u.username || u.password);
  if (!server || !password) return null;
  const q = u.searchParams;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${server}:${port}`,
    type: "hysteria2",
    server,
    port,
    password,
  };
  if (q.get("sni")) node.sni = q.get("sni");
  if (q.get("insecure") === "1" || q.get("allowInsecure") === "1") {
    node["skip-cert-verify"] = true;
  }
  if (q.get("obfs")) node.obfs = q.get("obfs");
  if (q.get("obfs-password")) node["obfs-password"] = q.get("obfs-password");
  return node;
}

function parseHysteria1(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 443;
  if (!server) return null;
  const q = u.searchParams;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${server}:${port}`,
    type: "hysteria",
    server,
    port,
    up: q.get("upmbps") || "50",
    down: q.get("downmbps") || "100",
  };
  if (q.get("auth")) node["auth-str"] = q.get("auth");
  if (q.get("peer")) node.sni = q.get("peer");
  if (q.get("protocol")) node.protocol = q.get("protocol");
  if (q.get("obfsParam")) node.obfs = q.get("obfsParam");
  if (q.get("insecure") === "1") node["skip-cert-verify"] = true;
  return node;
}

function parseTuic(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 443;
  const uuid = safeDecode(u.username);
  const password = safeDecode(u.password);
  if (!server || !uuid) return null;
  const q = u.searchParams;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${server}:${port}`,
    type: "tuic",
    server,
    port,
    uuid,
    password,
    udp: true,
  };
  if (q.get("sni")) node.sni = q.get("sni");
  if (q.get("alpn")) node.alpn = q.get("alpn").split(",").map((s) => s.trim()).filter(Boolean);
  if (q.get("congestion_control")) node["congestion-controller"] = q.get("congestion_control");
  if (q.get("udp_relay_mode")) node["udp-relay-mode"] = q.get("udp_relay_mode");
  if (q.get("allow_insecure") === "1" || q.get("insecure") === "1") {
    node["skip-cert-verify"] = true;
  }
  return node;
}

function parseAnyTls(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 443;
  const password = safeDecode(u.username || u.password);
  if (!server || !password) return null;
  const q = u.searchParams;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${server}:${port}`,
    type: "anytls",
    server,
    port,
    password,
    udp: true,
  };
  if (q.get("sni")) node.sni = q.get("sni");
  if (q.get("insecure") === "1" || q.get("allowInsecure") === "1") {
    node["skip-cert-verify"] = true;
  }
  if (q.get("fp")) node["client-fingerprint"] = q.get("fp");
  return node;
}

function parseSocks5(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port) || 1080;
  if (!server) return null;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `SOCKS5 ${server}:${port}`,
    type: "socks5",
    server,
    port,
    udp: true,
  };
  if (u.username) node.username = safeDecode(u.username);
  if (u.password) node.password = safeDecode(u.password);
  return node;
}

function parseHttpUri(line) {
  const u = parseUrlLenient(line);
  if (!u) return null;
  const server = u.hostname.replace(/^\[|\]$/g, "");
  const isHttps = u.protocol === "https:";
  const port = Number(u.port) || (isHttps ? 443 : 80);
  if (!server) return null;
  const node = {
    name: safeDecode(u.hash.slice(1)) || `${isHttps ? "HTTPS" : "HTTP"} ${server}:${port}`,
    type: "http",
    server,
    port,
  };
  if (isHttps) node.tls = true;
  if (u.username) node.username = safeDecode(u.username);
  if (u.password) node.password = safeDecode(u.password);
  return node;
}

function splitHostPort(hp) {
  const s = hp.trim().replace(/\/.*$/, "");
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end < 0) return null;
    const host = s.slice(1, end);
    const port = Number(s.slice(end + 2));
    return host && Number.isInteger(port) && port > 0 && port <= 65535 ? { host, port } : null;
  }
  const idx = s.lastIndexOf(":");
  if (idx < 0) return null;
  const host = s.slice(0, idx);
  const port = Number(s.slice(idx + 1));
  return host && Number.isInteger(port) && port > 0 && port <= 65535 ? { host, port } : null;
}
