// 真实出口 IP 核验、业务级连通性探测、同 IP 多协议分组、地区归一化与故障转移冷却工具。

import { createHash } from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";

const MAX_PROBE_RESPONSE_BYTES = 256 * 1024;

export const EXIT_PROBE_SERVICES = [
  { id: "icanhazip", name: "icanhazip", endpoint: "https://ipv4.icanhazip.com/", trace: false },
  { id: "amazonaws", name: "AWS CheckIP", endpoint: "https://checkip.amazonaws.com/", trace: false },
  { id: "akamai", name: "Akamai", endpoint: "https://whatismyip.akamai.com/", trace: false },
  { id: "cftrace", name: "Cloudflare Trace", endpoint: "https://1.1.1.1/cdn-cgi/trace", trace: true },
  { id: "ipify", name: "ipify", endpoint: "https://api.ipify.org/", trace: false },
  { id: "geojs", name: "GeoJS", endpoint: "https://ipv4.geojs.io/v1/ip", trace: false },
];

const REGION_ALIASES = [
  ["US", ["united states", "usa", "美国", "美西", "美东", "洛杉矶", "圣何塞", "西雅图", "硅谷", "纽约", "达拉斯", "芝加哥", "凤凰城", "弗吉尼亚", "🇺🇸"]],
  ["JP", ["japan", "日本", "东京", "大阪", "🇯🇵"]],
  ["SG", ["singapore", "新加坡", "狮城", "🇸🇬"]],
  ["HK", ["hong kong", "hongkong", "香港", "🇭🇰"]],
  ["TW", ["taiwan", "台湾", "台北", "新北", "🇹🇼"]],
  ["KR", ["korea", "south korea", "韩国", "首尔", "🇰🇷"]],
  ["GB", ["united kingdom", "britain", "england", "英国", "伦敦", "🇬🇧"]],
  ["DE", ["germany", "德国", "法兰克福", "🇩🇪"]],
  ["FR", ["france", "法国", "巴黎", "🇫🇷"]],
  ["NL", ["netherlands", "荷兰", "阿姆斯特丹", "🇳🇱"]],
  ["CA", ["canada", "加拿大", "多伦多", "温哥华", "🇨🇦"]],
  ["AU", ["australia", "澳大利亚", "澳洲", "悉尼", "墨尔本", "🇦🇺"]],
  ["IN", ["india", "印度", "孟买", "新德里", "🇮🇳"]],
  ["TR", ["turkey", "türkiye", "土耳其", "伊斯坦布尔", "🇹🇷"]],
  ["MY", ["malaysia", "马来西亚", "吉隆坡", "🇲🇾"]],
  ["TH", ["thailand", "泰国", "曼谷", "🇹🇭"]],
  ["VN", ["vietnam", "越南", "胡志明", "河内", "🇻🇳"]],
  ["ID", ["indonesia", "印度尼西亚", "印尼", "雅加达", "🇮🇩"]],
  ["PH", ["philippines", "菲律宾", "马尼拉", "🇵🇭"]],
  ["AE", ["united arab emirates", "dubai", "阿联酋", "迪拜", "🇦🇪"]],
  ["CH", ["switzerland", "瑞士", "苏黎世", "🇨🇭"]],
  ["RU", ["russia", "俄罗斯", "莫斯科", "🇷🇺"]],
  ["BR", ["brazil", "巴西", "圣保罗", "🇧🇷"]],
];

export const FAILOVER_COOLDOWN_MS = 30 * 60 * 1000;
export const FAILOVER_DAILY_WINDOW_MS = 24 * 60 * 60 * 1000;
export const FAILOVER_DAILY_MAX = 2;

/**
 * 判断是否为公网 IPv4（严格拒绝私网、回环、链路本地、CGNAT、组播与 Clash fake-ip 198.18.0.0/15）。
 */
export function isPublicIPv4(ip) {
  const s = String(ip || "").trim();
  if (!net.isIPv4(s)) return false;
  const parts = s.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

/**
 * 从节点名和出口 IP 检测结果提取标准 ISO-2 国家/地区代码。
 */
export function targetCountryKey(nodeName, exitCheck) {
  const cc = String(exitCheck?.countryCode || "").trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(cc)) return cc;
  const haystacks = [exitCheck?.country, nodeName]
    .filter(Boolean)
    .map((v) => String(v).toLowerCase());
  for (const [code, aliases] of REGION_ALIASES) {
    if (haystacks.some((h) => aliases.some((a) => h.includes(a)))) return code;
  }
  return cc;
}

function decodeChunkedBody(buf) {
  const out = [];
  let rest = buf;
  for (let i = 0; i < 10000; i++) {
    const nl = rest.indexOf("\r\n");
    if (nl < 0) break;
    const size = parseInt(rest.subarray(0, nl).toString("utf8").split(";")[0], 16);
    if (!Number.isFinite(size) || size === 0) break;
    out.push(rest.subarray(nl + 2, nl + 2 + size));
    rest = rest.subarray(nl + 2 + size + 2);
  }
  return Buffer.concat(out);
}

function parseExitProbeBody(body, trace) {
  if (!trace) {
    return { ip: String(body || "").trim(), loc: "" };
  }
  let ip = "";
  let loc = "";
  for (const line of String(body || "").split(/\r?\n/)) {
    if (line.startsWith("ip=")) ip = line.slice(3).trim();
    else if (line.startsWith("loc=")) loc = line.slice(4).trim();
  }
  return { ip, loc };
}

function summarizeProbeError(err) {
  const msg = String(err?.message || err || "");
  if (/before secure TLS connection|EOF|ECONNRESET|socket hang up/i.test(msg)) return "TLS EOF";
  if (/timeout/i.test(msg)) return "超时";
  return msg.slice(0, 60);
}

/**
 * 通过本地 HTTP CONNECT 隧道发起 HTTPS GET 请求（严格校验证书、限制响应体 256 KB）。
 */
export function httpsRequestOverConnectTunnel(proxyPort, authHeader, endpoint, timeoutMs = 7000, activeSockets = new Set()) {
  return new Promise((resolve, reject) => {
    const u = new URL(endpoint);
    const targetPort = Number(u.port) || 443;
    let settled = false;
    let tunnelSock = null;
    let tlsSock = null;

    const cleanup = () => {
      if (tlsSock) {
        activeSockets.delete(tlsSock);
        try { tlsSock.destroy(); } catch {}
      }
      if (tunnelSock) {
        activeSockets.delete(tunnelSock);
        try { tunnelSock.destroy(); } catch {}
      }
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const timer = setTimeout(() => fail(new Error("timeout")), timeoutMs);

    const headers = { Host: `${u.hostname}:${targetPort}` };
    if (authHeader) headers["Proxy-Authorization"] = authHeader;

    const connectReq = http.request({
      host: "127.0.0.1",
      port: proxyPort,
      method: "CONNECT",
      path: `${u.hostname}:${targetPort}`,
      headers,
      timeout: timeoutMs,
    });

    connectReq.on("error", (err) => fail(new Error(`proxy connect failed: ${err.message}`)));
    connectReq.on("timeout", () => connectReq.destroy(new Error("proxy connect timeout")));

    connectReq.on("connect", (res, socket) => {
      tunnelSock = socket;
      activeSockets.add(socket);
      if (settled) {
        cleanup();
        return;
      }
      if (res.statusCode !== 200) {
        fail(new Error(`proxy CONNECT HTTP ${res.statusCode}`));
        return;
      }

      const tlsOpts = {
        socket,
        rejectUnauthorized: true,
        ...(net.isIP(u.hostname) ? {} : { servername: u.hostname }),
      };
      tlsSock = tls.connect(tlsOpts);
      activeSockets.add(tlsSock);

      const chunks = [];
      let totalBytes = 0;
      let truncated = false;
      tlsSock.on("secureConnect", () => {
        if (settled) return;
        const reqPath = `${u.pathname || "/"}${u.search || ""}`;
        tlsSock.write(
          `GET ${reqPath} HTTP/1.1\r\n` +
          `Host: ${u.host}\r\n` +
          "User-Agent: curl/8.0\r\n" +
          "Accept: */*\r\n" +
          "Connection: close\r\n\r\n",
        );
      });
      tlsSock.on("data", (d) => {
        if (truncated) return;
        const remain = MAX_PROBE_RESPONSE_BYTES - totalBytes;
        if (remain <= 0) {
          truncated = true;
          try { tlsSock.end(); } catch {}
          return;
        }
        const slice = d.length > remain ? d.subarray(0, remain) : d;
        chunks.push(slice);
        totalBytes += slice.length;
        if (totalBytes >= MAX_PROBE_RESPONSE_BYTES) {
          truncated = true;
          try { tlsSock.end(); } catch {}
        }
      });
      tlsSock.on("error", (err) => fail(new Error(`tls error: ${err.message}`)));
      tlsSock.on("close", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        cleanup();
        const raw = Buffer.concat(chunks);
        const split = raw.indexOf("\r\n\r\n");
        if (split < 0) {
          reject(new Error("empty HTTP response"));
          return;
        }
        const head = raw.subarray(0, split).toString("utf8");
        const statusLine = head.split("\r\n")[0] || "";
        const status = Number(statusLine.split(" ")[1]) || 0;
        let bodyBuf = raw.subarray(split + 4);
        if (/transfer-encoding:\s*chunked/i.test(head)) {
          bodyBuf = decodeChunkedBody(bodyBuf);
        }
        resolve({ status, body: bodyBuf.toString("utf8") });
      });
    });

    connectReq.end();
  });
}

async function httpsGetOverConnectTunnel(proxyPort, authHeader, endpoint, timeoutMs, activeSockets) {
  const res = await httpsRequestOverConnectTunnel(proxyPort, authHeader, endpoint, timeoutMs, activeSockets);
  if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
  return res.body;
}

async function lookupGeoOptional(proxyPort, authHeader, ip) {
  const active = new Set();
  try {
    const raw = await httpsGetOverConnectTunnel(
      proxyPort,
      authHeader,
      `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`,
      3000,
      active,
    );
    const j = JSON.parse(raw);
    return {
      country: j.country || j.country_code || "",
      countryCode: j.country_code || "",
      region: j.region || "",
      city: j.city || "",
      isp: j.organization_name || j.organization || "",
    };
  } catch {
    return null;
  }
}

/**
 * 通过本地代理端口错峰请求 6 个独立服务探测真实公网 IPv4，并可选查询归属地。
 */
export async function checkExitIpViaProxy(proxyPort, authHeader) {
  const winner = await new Promise((resolve, reject) => {
    const activeSockets = new Set();
    const failures = [];
    let settled = false;
    let nextIdx = 0;
    let pending = 0;
    let staggerTimer = null;

    const closeAll = () => {
      if (staggerTimer) clearTimeout(staggerTimer);
      clearTimeout(overallTimer);
      for (const s of activeSockets) {
        try { s.destroy(); } catch {}
      }
      activeSockets.clear();
    };

    const overallTimer = setTimeout(() => {
      if (settled) return;
      settled = true;
      closeAll();
      reject(new Error(`出口 IP 检测超时（14s）：${failures.slice(0, 3).join("；") || "所有探测源均未应答"}`));
    }, 14000);
    overallTimer.unref?.();

    const scheduleNext = () => {
      if (settled || nextIdx >= EXIT_PROBE_SERVICES.length) return;
      if (staggerTimer) clearTimeout(staggerTimer);
      staggerTimer = setTimeout(() => launchOne(), 1000);
      staggerTimer.unref?.();
    };

    const launchOne = () => {
      if (settled || nextIdx >= EXIT_PROBE_SERVICES.length) return;
      const svc = EXIT_PROBE_SERVICES[nextIdx++];
      pending++;
      if (nextIdx < EXIT_PROBE_SERVICES.length) scheduleNext();

      httpsGetOverConnectTunnel(proxyPort, authHeader, svc.endpoint, 7000, activeSockets)
        .then((body) => {
          const { ip, loc } = parseExitProbeBody(body, svc.trace);
          if (!isPublicIPv4(ip)) {
            throw new Error(`返回非公网 IPv4: ${ip || "(empty)"}`);
          }
          if (settled) return;
          settled = true;
          closeAll();
          resolve({ ip, loc, source: svc.id });
        })
        .catch((err) => {
          pending--;
          failures.push(`${svc.id}: ${err?.message || err}`);
          if (settled) return;
          if (pending === 0 && nextIdx < EXIT_PROBE_SERVICES.length) {
            launchOne();
          } else if (pending === 0 && nextIdx >= EXIT_PROBE_SERVICES.length) {
            settled = true;
            closeAll();
            reject(new Error(`出口 IP 检测失败（全部 ${EXIT_PROBE_SERVICES.length} 个探测源均未通过）：${failures.slice(0, 3).join("；")}`));
          }
        });
    };

    launchOne();
  });

  const geo = await lookupGeoOptional(proxyPort, authHeader, winner.ip);
  return {
    ip: winner.ip,
    country: geo?.country || winner.loc || "",
    countryCode: geo?.countryCode || (/^[A-Z]{2}$/i.test(winner.loc) ? winner.loc.toUpperCase() : ""),
    region: geo?.region || "",
    city: geo?.city || "",
    isp: geo?.isp || "",
    source: winner.source,
    checkedAt: new Date().toISOString(),
  };
}

/**
 * 通过本地代理端口探测目标业务 URL 的可达性（支持 HTTP 与 HTTPS）。
 */
export async function probeUrlViaProxy(proxyPort, authHeader, targetUrl, timeoutMs = 6000) {
  const start = Date.now();
  let parsedTarget;
  try {
    parsedTarget = new URL(targetUrl);
  } catch {
    return { ok: false, status: 0, ms: 0, err: "无效地址", checkedAt: new Date().toISOString() };
  }

  if (parsedTarget.protocol === "http:") {
    return new Promise((resolve) => {
      const headers = {
        Host: parsedTarget.host,
        "User-Agent": "curl/8.0",
      };
      if (authHeader) headers["Proxy-Authorization"] = authHeader;
      const req = http.request(
        {
          host: "127.0.0.1",
          port: proxyPort,
          path: targetUrl,
          method: "GET",
          headers,
          timeout: timeoutMs,
        },
        (res) => {
          res.resume();
          res.on("end", () => {
            const ms = Date.now() - start;
            const status = res.statusCode || 0;
            const ok = status > 0 && status < 500;
            resolve({
              ok,
              status,
              ms,
              err: ok ? "" : `HTTP ${status}`,
              checkedAt: new Date().toISOString(),
            });
          });
        },
      );
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", (err) => {
        resolve({
          ok: false,
          status: 0,
          ms: Date.now() - start,
          err: summarizeProbeError(err),
          checkedAt: new Date().toISOString(),
        });
      });
      req.end();
    });
  }

  const active = new Set();
  try {
    const res = await httpsRequestOverConnectTunnel(proxyPort, authHeader, targetUrl, timeoutMs, active);
    const ms = Date.now() - start;
    const isTrace = parsedTarget.pathname.includes("/cdn-cgi/trace");
    const ok = isTrace ? res.status === 200 && /\bip=/.test(res.body) : res.status > 0 && res.status < 500;
    return {
      ok,
      status: res.status,
      ms,
      err: ok ? "" : `HTTP ${res.status || "EOF"}`,
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      ms: Date.now() - start,
      err: summarizeProbeError(err),
      checkedAt: new Date().toISOString(),
    };
  }
}

export function ipGroupInternalName(subId, ip) {
  const hash = createHash("sha256").update(`${subId}\0${ip}`).digest("hex").slice(0, 10);
  return `mp_ipgrp_${hash}`;
}

export function ipGroupKey(subId, ip) {
  return `ipgrp:${subId}\0${ip}`;
}

function stripProtocolSuffix(name) {
  const stripped = String(name || "")
    .replace(/\s*[-_|·/]?\s*(hysteria2|hy2|vless|vmess|trojan|shadowsocks|ss|anytls|tuic|wireguard)\s*$/i, "")
    .trim();
  return stripped || String(name || "");
}

/**
 * 按同订阅 + 已核验真实公网出口 IP 聚合多协议节点（>=2 节点才合并为 url-test 组）。
 */
export function buildExitIpGroups(config, exitChecks = {}) {
  const groups = [];
  const groupByKey = new Map();
  if (config?.mergeByExitIp === false) {
    return { groups, groupByKey };
  }

  const buckets = new Map();
  for (const sub of config?.subscriptions || []) {
    for (const nodeName of sub.nodeNames || []) {
      const nKey = `node:${sub.id}\0${nodeName}`;
      const ex = exitChecks?.[nKey];
      if (!ex?.ip || !isPublicIPv4(ex.ip)) continue;
      const bKey = `${sub.id}\0${ex.ip}`;
      if (!buckets.has(bKey)) {
        buckets.set(bKey, { subId: sub.id, ip: ex.ip, exitIp: ex, nodeNames: [] });
      }
      buckets.get(bKey).nodeNames.push(nodeName);
    }
  }

  for (const b of buckets.values()) {
    if (b.nodeNames.length < 2) continue;
    const key = ipGroupKey(b.subId, b.ip);
    const group = {
      key,
      kind: "ip-group",
      subId: b.subId,
      ip: b.ip,
      name: stripProtocolSuffix(b.nodeNames[0]),
      internalName: ipGroupInternalName(b.subId, b.ip),
      members: b.nodeNames,
      exitIp: b.exitIp,
    };
    groups.push(group);
    groupByKey.set(key, group);
  }

  return { groups, groupByKey };
}

/**
 * 检查是否处于自动故障转移冷却期（30 分钟冷却，或 24 小时内已自动切换 >= 2 次）。
 */
export function isInFailoverCooldown(failoverLog, nowMs = Date.now()) {
  if (!Array.isArray(failoverLog) || failoverLog.length === 0) return false;
  let dailyCount = 0;
  for (const entry of failoverLog) {
    if (!entry || entry.auto === false) continue;
    const ts = typeof entry.at === "number" ? entry.at : Date.parse(entry.at || "");
    if (!Number.isFinite(ts)) continue;
    const age = nowMs - ts;
    if (age < 0) continue;
    if (age < FAILOVER_COOLDOWN_MS) return true;
    if (age < FAILOVER_DAILY_WINDOW_MS) {
      dailyCount += 1;
      if (dailyCount >= FAILOVER_DAILY_MAX) return true;
    }
  }
  return false;
}
