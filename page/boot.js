// Magpie 沙箱带路页：将框架导航至本插件的本地服务（桌面端 127.0.0.1:<port>，magpie web 走 magpie.service）。
(async () => {
  const DEFAULT_PORT = 13488;
  let port = DEFAULT_PORT;
  let theme = "";
  let tokens = null;
  let service = "";

  try {
    const info = await window.magpie?.ready;
    if (info) {
      if (typeof info.dark === "boolean") theme = info.dark ? "dark" : "light";
      if (info.tokens && typeof info.tokens === "object") tokens = info.tokens;
    }
  } catch {}

  try {
    const s = window.magpie?.service;
    if (typeof s === "string" && /^https?:\/\//.test(s)) service = s;
  } catch {}

  try {
    const opts = await window.magpie?.options?.get?.();
    if (opts && Number.isFinite(Number(opts.port)) && Number(opts.port) > 0) {
      port = Number(opts.port);
    }
  } catch {}

  const q = new URLSearchParams();
  if (theme) q.set("theme", theme);
  if (tokens) {
    const slim = {};
    for (const [k, v] of Object.entries(tokens)) {
      const val = String(v ?? "").trim();
      if (val) slim[k] = val;
    }
    if (Object.keys(slim).length) {
      try {
        q.set("tokens", btoa(unescape(encodeURIComponent(JSON.stringify(slim)))));
      } catch {}
    }
  }

  function armTimeout(p) {
    setTimeout(() => {
      const said = document.getElementById("said");
      if (!said) return;
      said.textContent = "本地代理管理服务暂未响应（127.0.0.1:" + p + "）";
      if (document.getElementById("boot-retry")) return;
      const btn = document.createElement("button");
      btn.id = "boot-retry";
      btn.type = "button";
      btn.textContent = "重试连接";
      btn.addEventListener("click", () => location.reload());
      said.parentNode.appendChild(btn);
    }, 5000);
  }

  if (service) {
    armTimeout(port);
    location.replace(service + "?" + q.toString());
    return;
  }

  const target = "http://127.0.0.1:" + port + "/?" + q.toString();
  if (!isLoopback(location.hostname)) {
    const said = document.getElementById("said");
    if (said) {
      said.textContent = "当前页面不是在本机打开，请通过新版 magpie web 的内置转发或 SSH 端口转发访问 127.0.0.1:" + port + "。";
    }
    return;
  }

  armTimeout(port);
  location.replace(target);
})();

function isLoopback(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  return h === "" || h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127\./.test(h);
}
