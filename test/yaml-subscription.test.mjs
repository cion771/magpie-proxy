import assert from "node:assert/strict";
import test from "node:test";
import { parseSubscriptionContent, parseUriToClashProxy, parseUserInfoHeader } from "../lib/subscription.mjs";
import { parseYaml, stringifyYaml } from "../lib/yaml.mjs";

test("YAML 解析支持 Clash 块级映射、嵌套对象与行内 flow map", () => {
  const sample = `
# 订阅注释
port: 7890
proxies:
  - name: "日本 #01: 专线"
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example.com
    alpn:
      - h2
      - http/1.1
  - {name: '香港 02', type: trojan, server: hk.example.com, port: 443, password: 'p@ss:word', udp: true}
`;
  const doc = parseYaml(sample);
  assert.equal(doc.port, 7890);
  assert.equal(doc.proxies.length, 2);
  assert.equal(doc.proxies[0].name, "日本 #01: 专线");
  assert.equal(doc.proxies[0]["ws-opts"].path, "/ws");
  assert.equal(doc.proxies[0]["ws-opts"].headers.Host, "cdn.example.com");
  assert.deepEqual(doc.proxies[0].alpn, ["h2", "http/1.1"]);
  assert.equal(doc.proxies[1].name, "香港 02");
  assert.equal(doc.proxies[1].password, "p@ss:word");
  assert.equal(doc.proxies[1].udp, true);
});

test("YAML 序列化安全转义特殊字符并可无损回读", () => {
  const obj = {
    mode: "rule",
    "allow-lan": false,
    proxies: [
      { name: "node: #1\nline", type: "http", server: "127.0.0.1", port: 8080, password: "a: b #c" },
    ],
    rules: ["DOMAIN-SUFFIX,anthropic.com,MAGPIE_MAIN", "MATCH,DIRECT"],
  };
  const yaml = stringifyYaml(obj);
  const back = parseYaml(yaml);
  assert.deepEqual(back, obj);
});

test("多协议 URI 解析（VLESS / VMess / Trojan / SS / Hysteria2 / TUIC / SOCKS5）", () => {
  const vless = parseUriToClashProxy(
    "vless://uuid-123@us.example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=abcd&flow=xtls-rprx-vision#US%20Reality",
  );
  assert.equal(vless.type, "vless");
  assert.equal(vless.name, "US Reality");
  assert.equal(vless.tls, true);
  assert.equal(vless["reality-opts"]["public-key"], "PUBKEY");
  assert.equal(vless["reality-opts"]["short-id"], "abcd");

  const vmessJson = Buffer.from(
    JSON.stringify({ ps: "SG WS", add: "sg.example.com", port: "443", id: "vmess-id", aid: 0, net: "ws", tls: "tls", host: "h.sg.com", path: "/v" }),
  ).toString("base64");
  const vmess = parseUriToClashProxy(`vmess://${vmessJson}`);
  assert.equal(vmess.type, "vmess");
  assert.equal(vmess.name, "SG WS");
  assert.equal(vmess.port, 443);
  assert.equal(vmess["ws-opts"].path, "/v");

  const trojan = parseUriToClashProxy("trojan://secretpass@tr.example.com:443?sni=tr.example.com&allowInsecure=1#Trojan%20HK");
  assert.equal(trojan.type, "trojan");
  assert.equal(trojan.password, "secretpass");
  assert.equal(trojan["skip-cert-verify"], true);

  const ssCred = Buffer.from("aes-256-gcm:myPass").toString("base64");
  const ss = parseUriToClashProxy(`ss://${ssCred}@ss.example.com:8388#SS%20Node`);
  assert.equal(ss.type, "ss");
  assert.equal(ss.cipher, "aes-256-gcm");
  assert.equal(ss.password, "myPass");
  assert.equal(ss.port, 8388);

  const hy2 = parseUriToClashProxy("hy2://hy2pass@hy.example.com:8443?sni=hy.example.com&insecure=1#HY2");
  assert.equal(hy2.type, "hysteria2");
  assert.equal(hy2.password, "hy2pass");
  assert.equal(hy2.sni, "hy.example.com");

  const tuic = parseUriToClashProxy("tuic://tuic-uuid:tuic-pass@tuic.example.com:443?sni=tuic.example.com&alpn=h3#TUIC");
  assert.equal(tuic.type, "tuic");
  assert.equal(tuic.uuid, "tuic-uuid");
  assert.equal(tuic.password, "tuic-pass");
  assert.deepEqual(tuic.alpn, ["h3"]);

  const socks = parseUriToClashProxy("socks5://user:pass@127.0.0.1:1080#Local%20Socks");
  assert.equal(socks.type, "socks5");
  assert.equal(socks.username, "user");
  assert.equal(socks.password, "pass");
});

test("Base64 订阅与 subscription-userinfo 解析及重名去重", () => {
  const raw = [
    "trojan://p1@a.example.com:443#Same",
    "trojan://p2@b.example.com:443#Same",
  ].join("\n");
  const b64 = Buffer.from(raw).toString("base64");
  const parsed = parseSubscriptionContent(b64);
  assert.deepEqual(parsed.nodeNames, ["Same", "Same (2)"]);

  const info = parseUserInfoHeader("upload=1024; download=2048; total=1048576; expire=1900000000");
  assert.deepEqual(info, { upload: 1024, download: 2048, total: 1048576, expire: 1900000000 });
});

test("大型机场完整 Clash YAML（含制表符、块级标量与非标准缩进）、Shadowrocket VMess、SSR 与 HTML 误返回检测", () => {
  const bigClash = `
mixed-port: 7890
dns:
  enable: true
  custom-note: |
    multiline block
    with: colon
proxies:
\t-   name: TabNode
\t    type: vless
\t    server: tab.example.com
\t    port: 443
\t    uuid: u-1
\t-   name: TabNode2
\t    type: trojan
\t    server: tab2.example.com
\t    port: 443
\t    password: pw
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - TabNode
`;
  const parsed = parseSubscriptionContent(bigClash);
  assert.deepEqual(parsed.nodeNames, ["TabNode", "TabNode2"]);
  assert.equal(parsed.proxies[0].server, "tab.example.com");

  // 0 缩进序列（proxies: 与 - name: 同缩进，机场常见）
  const zeroIndentClash = `proxies:\n- name: ZeroIndentNode\n  type: trojan\n  server: zero.example.com\n  port: 443\n  password: pw`;
  assert.deepEqual(parseSubscriptionContent(zeroIndentClash).nodeNames, ["ZeroIndentNode"]);

  // 无 proxies: 头的纯 YAML 数组
  const rawList = `- name: BareNode\n  type: socks5\n  server: 127.0.0.1\n  port: 1080`;
  assert.deepEqual(parseSubscriptionContent(rawList).nodeNames, ["BareNode"]);

  // Shadowrocket VMess + SSR + AnyTLS
  const srB64 = Buffer.from("auto:11111111-2222-3333-4444-555555555555@sr.example.com:443").toString("base64");
  const ssrPass = Buffer.from("ssrpass").toString("base64");
  const ssrRem = Buffer.from("SSR节点").toString("base64");
  const ssrB64 = Buffer.from(`ssr.example.com:8388:origin:aes-256-cfb:plain:${ssrPass}/?remarks=${ssrRem}`).toString("base64");
  const multi = [
    `vmess://${srB64}?remarks=SR%20Node&tls=1&peer=sr.example.com`,
    `ssr://${ssrB64}`,
    `anytls://mypass@any.example.com:443?sni=any.example.com#AnyTLS`,
  ].join("\n");
  const parsedMulti = parseSubscriptionContent(multi);
  assert.deepEqual(parsedMulti.nodeNames, ["SR Node", "SSR节点", "AnyTLS"]);
  assert.equal(parsedMulti.proxies[0].type, "vmess");
  assert.equal(parsedMulti.proxies[1].type, "ssr");
  assert.equal(parsedMulti.proxies[2].type, "anytls");

  // HTML 网页错误提示清晰
  assert.throws(() => parseSubscriptionContent("<!doctype html><html><body>403</body></html>"), /HTML/);
});
