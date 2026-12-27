// 轻量纯 JS 本地 HTTP / CONNECT 分流代理引擎（仅绑定 127.0.0.1）。
// 用途：
//   1. 当本机没有 mihomo 可执行文件且仅使用外部 HTTP/SOCKS5 代理或直连规则时，提供零依赖无缝兜底；
//   2. 同样支持按域名/后缀/关键词/IP-CIDR 分流到直连、拒绝、主代理或指定外部 HTTP/SOCKS5 代理；
//   3. 也提供纯 JS 外部 HTTP/SOCKS5 代理连通性测速工具（不依赖 mihomo）。

import http from "node:http";
import net from "node:net";
import tls from "node:tls";

/**
 * 匹配主机名/IP 与分流规则，返回命中的动作：{ action, target, ruleName }。
 */
export function matchDomainRules(host, rules = [], mainTarget = { kind: "direct" }) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (isLoopbackOrLan(h)) {
    return { action: "direct", target: { kind: "direct" }, ruleName: "LAN/Loopback" };
  }
  for (const rule of rules) {
    if (!rule?.enabled) continue;
    const pattern = String(rule.pattern || "").trim().toLowerCase();
    if (!pattern) continue;
    let matched = false;
    if (rule.type === "domain") {
      matched = h === pattern;
    } else if (rule.type === "domain-suffix") {
      const clean = pattern.replace(/^\.+/, "");
      matched = h === clean || h.endsWith("." + clean);
    } else if (rule.type === "domain-keyword") {
      matched = h.includes(pattern);
    } else if (rule.type === "ip-cidr") {
      matched = matchIpv4Cidr(h, pattern);
    }
    if (matched) {
      if (rule.action === "direct") return { action: "direct", target: { kind: "direct" }, ruleName: rule.name };
      if (rule.action === "reject") return { action: "reject", target: null, ruleName: rule.name };
      if (rule.action === "target") return { action: "target", target: rule.target, ruleName: rule.name };
      return { action: "proxy", target: mainTarget, ruleName: rule.name };
    }
  }
  return {
    action: mainTarget?.kind === "direct" ? "direct" : "proxy",
    target: mainTarget || { kind: "direct" },
    ruleName: "MATCH",
  };
}

function isLoopbackOrLan(host) {
  if (!host || host === "localhost" || host === "::1" || host.endsWith(".local")) return true;
  if (net.isIPv4(host)) {
    return (
      matchIpv4Cidr(host, "127.0.0.0/8") ||
      matchIpv4Cidr(host, "10.0.0.0/8") ||
      matchIpv4Cidr(host, "172.16.0.0/12") ||
      matchIpv4Cidr(host, "192.168.0.0/16") ||
      matchIpv4Cidr(host, "169.254.0.0/16")
    );
  }
  return false;
}

function ipv4ToInt(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

export function matchIpv4Cidr(ip, cidr) {
  if (!net.isIPv4(ip)) return false;
  const [netIp, prefixStr] = String(cidr).split("/");
  const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(netIp);
  if (a === null || b === null) return false;
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (a & mask) === (b & mask);
}

/**
 * 通过外部 HTTP / HTTPS / SOCKS5 代理（或直连）建立到 targetHost:targetPort 的 TCP 隧道。
 */
export async function dialViaUpstream(targetHost, targetPort, extProxy = null, timeoutMs = 12000) {
  if (!extProxy) {
    return connectTcp(targetHost, targetPort, timeoutMs);
  }
  if (extProxy.protocol === "socks5") {
    return dialSocks5(extProxy, targetHost, targetPort, timeoutMs);
  }
  return dialHttpConnect(extProxy, targetHost, targetPort, timeoutMs);
}

function connectTcp(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    const timer = setTimeout(() => {
      sock.destroy(new Error("连接超时"));
    }, timeoutMs);
    sock.once("connect", () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function connectTls(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host, port, servername: host });
    const timer = setTimeout(() => {
      sock.destroy(new Error("TLS 代理连接超时"));
    }, timeoutMs);
    sock.once("secureConnect", () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function dialHttpConnect(ext, targetHost, targetPort, timeoutMs) {
  const sock = ext.protocol === "https"
    ? await connectTls(ext.host, ext.port, timeoutMs)
    : await connectTcp(ext.host, ext.port, timeoutMs);

  const authHeader =
    ext.username || ext.password
      ? `Proxy-Authorization: Basic ${Buffer.from(`${ext.username || ""}:${ext.password || ""}`).toString("base64")}\r\n`
      : "";
  const reqText =
    `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
    `Host: ${targetHost}:${targetPort}\r\n` +
    authHeader +
    `Proxy-Connection: keep-alive\r\n\r\n`;

  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      cleanup();
      sock.destroy();
      reject(new Error("上游 HTTP 代理 CONNECT 握手超时"));
    }, timeoutMs);

    const onError = (err) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error("上游 HTTP 代理提前关闭连接"));
    };
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const endIdx = buf.indexOf("\r\n\r\n");
      if (endIdx < 0) {
        if (buf.length > 16384) {
          cleanup();
          sock.destroy();
          reject(new Error("上游 HTTP 代理响应头过大"));
        }
        return;
      }
      const head = buf.slice(0, endIdx).toString("latin1");
      const statusLine = head.split("\r\n")[0] || "";
      const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(statusLine);
      const code = m ? Number(m[1]) : 0;
      cleanup();
      if (code !== 200) {
        sock.destroy();
        reject(new Error(`上游 HTTP 代理拒绝连接：${statusLine || "未知响应"}`));
        return;
      }
      const leftover = buf.slice(endIdx + 4);
      if (leftover.length > 0) sock.unshift(leftover);
      resolve(sock);
    };
    const cleanup = () => {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("error", onError);
      sock.off("close", onClose);
    };

    sock.on("data", onData);
    sock.once("error", onError);
    sock.once("close", onClose);
    sock.write(reqText);
  });
}

async function dialSocks5(ext, targetHost, targetPort, timeoutMs) {
  const sock = await connectTcp(ext.host, ext.port, timeoutMs);
  const reader = createSocketReader(sock, timeoutMs);
  try {
    const hasAuth = Boolean(ext.username || ext.password);
    sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    const methodResp = await reader.readExact(2);
    if (methodResp[0] !== 0x05) throw new Error("SOCKS5 版本不匹配");
    if (methodResp[1] === 0xff) throw new Error("SOCKS5 代理拒绝认证方式");

    if (methodResp[1] === 0x02) {
      const u = Buffer.from(ext.username || "", "utf8");
      const p = Buffer.from(ext.password || "", "utf8");
      sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
      const authResp = await reader.readExact(2);
      if (authResp[1] !== 0x00) throw new Error("SOCKS5 用户名或密码认证失败");
    }

    // 始终使用 ATYP=0x03（域名）把域名交给上游解析，避免本地 DNS 泄漏
    const hostBuf = Buffer.from(targetHost, "utf8");
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));

    const replyHead = await reader.readExact(4);
    if (replyHead[0] !== 0x05 || replyHead[1] !== 0x00) {
      throw new Error(`SOCKS5 CONNECT 失败（错误码 0x${replyHead[1].toString(16)}）`);
    }
    const atyp = replyHead[3];
    if (atyp === 0x01) await reader.readExact(4 + 2);
    else if (atyp === 0x04) await reader.readExact(16 + 2);
    else if (atyp === 0x03) {
      const len = (await reader.readExact(1))[0];
      await reader.readExact(len + 2);
    } else {
      throw new Error(`SOCKS5 未知地址类型 ${atyp}`);
    }
    reader.release();
    return sock;
  } catch (err) {
    reader.release();
    sock.destroy();
    throw err;
  }
}

function createSocketReader(sock, timeoutMs) {
  let buf = Buffer.alloc(0);
  let waiting = null;
  let endedErr = null;

  const onData = (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (waiting && buf.length >= waiting.n) {
      const { n, resolve, timer } = waiting;
      waiting = null;
      clearTimeout(timer);
      const out = buf.slice(0, n);
      buf = buf.slice(n);
      resolve(out);
    }
  };
  const onEnd = (err) => {
    endedErr = err || new Error("连接已关闭");
    if (waiting) {
      const { reject, timer } = waiting;
      waiting = null;
      clearTimeout(timer);
      reject(endedErr);
    }
  };

  sock.on("data", onData);
  sock.once("error", onEnd);
  sock.once("close", () => onEnd());

  return {
    readExact(n) {
      if (buf.length >= n) {
        const out = buf.slice(0, n);
        buf = buf.slice(n);
        return Promise.resolve(out);
      }
      if (endedErr) return Promise.reject(endedErr);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          waiting = null;
          reject(new Error("代理握手读取超时"));
        }, timeoutMs);
        waiting = { n, resolve, reject, timer };
      });
    },
    release() {
      sock.off("data", onData);
      sock.off("error", onEnd);
      if (buf.length > 0) {
        sock.unshift(buf);
        buf = Buffer.alloc(0);
      }
    },
  };
}

/**
 * 纯 JS 测试外部 HTTP/SOCKS5 代理连通性与耗时（不依赖 mihomo）。
 */
export async function testExternalProxy(ext, testUrl = "http://www.gstatic.com/generate_204", timeoutMs = 5000) {
  const parsed = new URL(testUrl);
  const targetHost = parsed.hostname;
  const targetPort = Number(parsed.port) || (parsed.protocol === "https:" ? 443 : 80);
  const start = Date.now();
  let sock = null;
  try {
    sock = await dialViaUpstream(targetHost, targetPort, ext, timeoutMs);
    const delay = Math.max(1, Date.now() - start);
    sock.destroy();
    return { ok: true, delay };
  } catch (err) {
    sock?.destroy();
    return { ok: false, error: err?.message || String(err) };
  }
}

/**
 * 轻量本地 HTTP / CONNECT 代理服务（仅绑定 127.0.0.1）。
 */
export class LiteProxyServer {
  constructor() {
    this.server = null;
    this.port = 0;
    this.config = null;
    this.stats = { requests: 0, direct: 0, proxied: 0, rejected: 0 };
  }

  get running() {
    return Boolean(this.server && this.server.listening);
  }

  updateConfig(config) {
    this.config = config;
  }

  resolveExt(target) {
    if (!target || target.kind === "direct") return null;
    if (target.kind !== "external") throw new Error("不支持的出站目标类型");
    const ext = (this.config?.externalProxies || []).find((p) => p.id === target.id);
    if (!ext) throw new Error(`外部代理已失效：${target.id}。请重新选择出口。`);
    return ext;
  }

  async start(config) {
    await this.stop();
    this.config = config;

    const srv = http.createServer((req, res) => this.handleHttp(req, res));
    srv.on("connect", (req, clientSock, head) => this.handleConnect(req, clientSock, head));

    try {
      await new Promise((resolve, reject) => {
        srv.once("error", reject);
        srv.listen(config.proxyPort, "127.0.0.1", () => {
          srv.off("error", reject);
          resolve();
        });
      });
    } catch (err) {
      srv.close();
      throw err;
    }

    this.server = srv;
    const addr = srv.address();
    this.port = typeof addr === "object" && addr ? addr.port : config.proxyPort;
    return this.port;
  }

  async stop() {
    const srv = this.server;
    this.server = null;
    this.port = 0;
    if (!srv) return;
    await new Promise((done) => {
      srv.close(() => done());
      srv.closeAllConnections?.();
    });
  }

  async handleConnect(req, clientSock, head) {
    this.stats.requests++;
    const [rawHost, rawPort] = String(req.url || "").split(":");
    const targetHost = rawHost || "";
    const targetPort = Number(rawPort) || 443;

    const decision = matchDomainRules(targetHost, this.config?.rules, this.config?.mainTarget);
    if (decision.action === "reject") {
      this.stats.rejected++;
      clientSock.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
      return;
    }

    try {
      const ext = this.resolveExt(decision.target);
      if (ext) this.stats.proxied++;
      else this.stats.direct++;
      const upstream = await dialViaUpstream(targetHost, targetPort, ext, 15000);
      clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) upstream.write(head);
      upstream.pipe(clientSock);
      clientSock.pipe(upstream);
      const closeBoth = () => {
        upstream.destroy();
        clientSock.destroy();
      };
      upstream.once("error", closeBoth);
      clientSock.once("error", closeBoth);
    } catch (err) {
      clientSock.end(`HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n${err?.message || "Upstream error"}`);
    }
  }

  async handleHttp(req, res) {
    this.stats.requests++;
    let targetUrl;
    try {
      targetUrl = new URL(req.url);
    } catch {
      res.writeHead(400, { "content-type": "text/plain" });
      res.end("Bad proxy request URL");
      return;
    }

    const targetHost = targetUrl.hostname;
    const targetPort = Number(targetUrl.port) || (targetUrl.protocol === "https:" ? 443 : 80);
    const decision = matchDomainRules(targetHost, this.config?.rules, this.config?.mainTarget);

    if (decision.action === "reject") {
      this.stats.rejected++;
      res.writeHead(403, { "content-type": "text/plain" });
      res.end("Blocked by Magpie Proxy rule");
      return;
    }

    try {
      const ext = this.resolveExt(decision.target);
      if (ext) this.stats.proxied++;
      else this.stats.direct++;
      const sock = await dialViaUpstream(targetHost, targetPort, ext, 15000);
      const headers = { ...req.headers };
      delete headers["proxy-connection"];
      delete headers["proxy-authorization"];
      headers.host = targetUrl.host;

      const outReq = http.request(
        {
          createConnection: () => sock,
          method: req.method,
          path: targetUrl.pathname + targetUrl.search,
          headers,
        },
        (upRes) => {
          res.writeHead(upRes.statusCode || 502, upRes.headers);
          upRes.pipe(res);
        },
      );
      outReq.on("error", (err) => {
        if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
        res.end(err?.message || "Bad Gateway");
      });
      req.pipe(outReq);
    } catch (err) {
      res.writeHead(502, { "content-type": "text/plain" });
      res.end(err?.message || "Upstream dial failed");
    }
  }
}
