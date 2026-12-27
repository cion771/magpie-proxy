(() => {
  const TOKEN = document.querySelector('meta[name="mp-token"]')?.content || "";
  const TOKEN_HEADER = "x-magpie-proxy-token";

  let state = null;
  let activeTab = "overview";
  let nodeFilter = "";
  let trafficFilter = "";
  let trafficOnlyActive = false;
  let probeTargetsDraft = null;
  let trafficTimer = null;
  let probePollTimer = null;
  let toastTimer = null;

  // 1. 继承 Magpie 传入的主题与设计令牌（兼容桌面窗口与 magpie web）
  applyMagpieThemeFromQuery();

  window.addEventListener("error", (ev) => {
    setError(`页面脚本错误：${ev.message || "未知错误"}`);
  });
  window.addEventListener("unhandledrejection", (ev) => {
    setError(`操作异常：${ev.reason?.message || String(ev.reason || "未知错误")}`);
  });

  function applyMagpieThemeFromQuery() {
    const q = new URLSearchParams(location.search);
    const theme = q.get("theme");
    if (theme === "dark" || theme === "light") {
      document.documentElement.dataset.theme = theme;
    }
    const rawTokens = q.get("tokens");
    if (rawTokens) {
      try {
        const parsed = JSON.parse(decodeURIComponent(escape(atob(rawTokens))));
        const root = document.documentElement.style;
        const map = {
          bg: "--bg",
          card: "--card",
          fg: "--fg",
          muted: "--muted",
          accent: "--accent",
          border: "--border",
          font: "--font",
        };
        for (const [k, cssVar] of Object.entries(map)) {
          if (parsed[k]) root.setProperty(cssVar, String(parsed[k]));
        }
      } catch {}
    }
  }

  // 2. 相对路径 API 封装（自动携带每进程口令，兼容 magpie web 反向代理路径）
  async function api(path, opts = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs || 10000);
    let res;
    try {
      res = await fetch(path, {
        method: opts.method || "GET",
        headers: {
          [TOKEN_HEADER]: TOKEN,
          ...(opts.body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        signal: controller.signal,
      });
    } catch (err) {
      throw new Error(err?.name === "AbortError" ? "请求超时，请检查代理服务状态" : (err?.message || "无法连接代理管理服务"));
    } finally {
      clearTimeout(timer);
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const error = new Error(data.error || `请求失败（HTTP ${res.status}）`);
      error.status = res.status;
      if (res.status === 401 && reloadForFreshToken()) {
        return new Promise(() => {});
      }
      throw error;
    }
    return data;
  }

  const AUTH_RETRY_HASH = "#mp-auth-retry";
  let authReloadArmed = false;

  // 仅升级后仍停留在旧页面时会遇到 401：刷新一次即可拿到当前宿主注入的口令；用 hash 标记防止无限刷新。
  function reloadForFreshToken() {
    if (authReloadArmed || location.hash === AUTH_RETRY_HASH) return false;
    authReloadArmed = true;
    try {
      location.hash = AUTH_RETRY_HASH;
      location.reload();
      return true;
    } catch {
      return false;
    }
  }

  function clearAuthRetryMarker() {
    if (location.hash !== AUTH_RETRY_HASH) return;
    try {
      history.replaceState(null, "", location.pathname + location.search);
    } catch {
      try {
        location.hash = "";
      } catch {}
    }
  }

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  async function waitForService(timeoutMs = 60000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const res = await fetch("api/ping", { cache: "no-store", signal: AbortSignal.timeout(1500) });
        if (res.ok) return true;
      } catch {}
      await sleep(500);
    }
    return false;
  }

  // 仅用于幂等操作（开关或还原）。先等宿主恢复并核对实际状态，再决定是否重试原请求。
  async function mutateAcrossHostRestart(path, body, isApplied) {
    try {
      return await api(path, { method: "POST", body });
    } catch (err) {
      if (err?.status) throw err;
      showToast("Magpie 正在应用代理设置并重启插件宿主，请稍候…");
      if (!(await waitForService(60000))) throw new Error("等待代理服务恢复超时，请刷新页面确认当前状态。");
      const latest = await api("api/state");
      if (isApplied(latest)) return latest;
      return await api(path, { method: "POST", body });
    }
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  }

  function setError(msg) {
    const el = document.getElementById("errorBanner");
    if (!msg) {
      el.hidden = true;
      el.textContent = "";
    } else {
      el.hidden = false;
      el.textContent = msg;
    }
  }

  function targetKey(target) {
    if (!target || target.kind === "direct") return "direct";
    if (target.kind === "external") return `ext:${target.id}`;
    if (target.kind === "node") return `node:${target.subId}\0${target.nodeName}`;
    if (target.kind === "ip-group") return `ipgrp:${target.subId}\0${target.ip}`;
    return "direct";
  }

  function parseTargetKey(val) {
    if (!val) return null;
    if (val === "direct") return { kind: "direct" };
    if (val.startsWith("ext:")) return val.length > 4 ? { kind: "external", id: val.slice(4) } : null;
    if (val.startsWith("node:")) {
      const rest = val.slice(5);
      const sep = rest.indexOf("\0");
      if (sep > 0) return { kind: "node", subId: rest.slice(0, sep), nodeName: rest.slice(sep + 1) };
    }
    if (val.startsWith("ipgrp:")) {
      const rest = val.slice(6);
      const sep = rest.indexOf("\0");
      if (sep > 0) return { kind: "ip-group", subId: rest.slice(0, sep), ip: rest.slice(sep + 1) };
    }
    return null;
  }

  function describeTarget(target) {
    if (!target || target.kind === "direct") return "直连 (DIRECT)";
    if (target.kind === "external") {
      const ext = (state?.config?.externalProxies || []).find((p) => p.id === target.id);
      return ext ? `外部代理 · ${ext.name}` : `外部代理 (${target.id})`;
    }
    if (target.kind === "node") {
      return `订阅节点 · ${target.nodeName}`;
    }
    if (target.kind === "ip-group") {
      return `同 IP 组 · ${target.ip}`;
    }
    return "未知出口";
  }

  function matchNodeRiskClient(nodeName, exitCheck) {
    const rules = state?.config?.riskExcludeRules || [];
    if (!Array.isArray(rules) || !rules.length) return "";
    const fields = [nodeName, exitCheck?.country, exitCheck?.countryCode, exitCheck?.region, exitCheck?.city, exitCheck?.isp, exitCheck?.ip]
      .filter((v) => v != null && String(v).trim() !== "")
      .map((v) => String(v).toLowerCase());
    for (const rule of rules) {
      const token = String(rule || "").trim();
      if (token && fields.some((f) => f.includes(token.toLowerCase()))) return token;
    }
    return "";
  }

  function formatSpeed(bps) {
    return `${formatBytes(bps)}/s`;
  }

  function isActualTarget(target) {
    const actual = state?.runtime?.actualMainTarget;
    return Boolean(state?.runtime?.running && actual && target?.kind !== "direct" && targetKey(actual) === targetKey(target));
  }

  function actualMatches(target) {
    return Boolean(state?.runtime?.running && state?.runtime?.targetSynced === true &&
      state?.runtime?.actualMainTarget && target && targetKey(state.runtime.actualMainTarget) === targetKey(target));
  }

  function describeActual(runtime = state?.runtime) {
    if (!runtime?.running) return "实际出口：未运行";
    if (!runtime.actualMainTarget) return "实际出口未确认";
    if (runtime.targetSynced === false) return `实际：${describeTarget(runtime.actualMainTarget)}（保存：${describeTarget(state.config.mainTarget)}，未一致）`;
    return `实际出口：${describeTarget(runtime.actualMainTarget)}`;
  }

  function switchResultMessage(target, name) {
    return actualMatches(target) ? `主出口已切换为：${name}` : "配置已保存，但实际出口尚未确认，请检查代理运行状态";
  }

  function fillTargetSelect(selectEl, selectedTarget, includeDirect = true) {
    selectEl.innerHTML = "";
    if (includeDirect) {
      const opt = document.createElement("option");
      opt.value = "direct";
      opt.textContent = "直连 (DIRECT)";
      selectEl.appendChild(opt);
    }
    const exts = state?.config?.externalProxies || [];
    if (exts.length) {
      const grp = document.createElement("optgroup");
      grp.label = "外部代理";
      for (const ext of exts) {
        const opt = document.createElement("option");
        opt.value = `ext:${ext.id}`;
        opt.textContent = `${ext.name} (${ext.protocol}://${ext.host}:${ext.port})`;
        grp.appendChild(opt);
      }
      selectEl.appendChild(grp);
    }
    const ipGroups = state?.exitIpGroups || [];
    if (ipGroups.length) {
      const grp = document.createElement("optgroup");
      grp.label = "同 IP 多协议组 (url-test)";
      for (const g of ipGroups) {
        const opt = document.createElement("option");
        opt.value = g.key;
        opt.textContent = `${g.name} · ${g.ip} (${g.members.length} 协议)`;
        grp.appendChild(opt);
      }
      selectEl.appendChild(grp);
    }
    for (const sub of state?.config?.subscriptions || []) {
      if (!sub.nodeNames?.length) continue;
      const grp = document.createElement("optgroup");
      grp.label = `订阅 · ${sub.name}`;
      for (const nodeName of sub.nodeNames) {
        const opt = document.createElement("option");
        opt.value = `node:${sub.id}\0${nodeName}`;
        opt.textContent = nodeName;
        grp.appendChild(opt);
      }
      selectEl.appendChild(grp);
    }
    if (!selectedTarget) { selectEl.value = ""; return; }
    const want = targetKey(selectedTarget);
    if ([...selectEl.options].some((o) => o.value === want)) {
      selectEl.value = want;
    } else {
      if (selectedTarget.kind !== "direct") {
        const missing = document.createElement("option");
        missing.value = "";
        missing.textContent = "当前保存的出口不可用，请重新选择";
        selectEl.prepend(missing);
      }
      selectEl.value = "";
    }
  }

  function formatDelayBadge(delayObj) {
    const span = document.createElement("span");
    if (!delayObj) {
      span.className = "pill pill-muted";
      span.textContent = "未测速";
      return span;
    }
    if (delayObj.ok && delayObj.delay > 0) {
      span.className = delayObj.delay < 260 ? "pill pill-safe" : delayObj.delay < 700 ? "pill pill-warn" : "pill pill-err";
      span.textContent = `${delayObj.delay} ms`;
      return span;
    }
    span.className = "pill pill-err";
    span.textContent = delayObj.error || "超时";
    return span;
  }

  function formatBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
  }

  // ---- 渲染各分区 ----

  function renderAll() {
    if (!state) return;
    const { config, runtime, mihomo } = state;

    setError(runtime.lastError || "");

    const masterToggle = document.getElementById("masterToggle");
    masterToggle.checked = Boolean(config.enabled);
    document.getElementById("masterLabel").textContent = config.enabled ? "已开启" : "已关闭";

    const statusLine = document.getElementById("statusLine");
    if (runtime.lastError && config.enabled && !runtime.running) {
      statusLine.textContent = runtime.lastError;
    } else if (config.enabled && runtime.recovering) {
      statusLine.textContent = `内核异常，正在恢复（第 ${runtime.retryCount + 1} 次尝试）`;
    } else if (config.enabled && runtime.running) {
      const modeName = runtime.mode === "mihomo" ? "Mihomo 内核" : "轻量纯 JS 引擎";
      statusLine.textContent = `运行中（${modeName}）· 监听 ${runtime.listenUrl} · ${describeActual(runtime)}`;
    } else if (config.enabled) {
      statusLine.textContent = "代理开关已开启，但引擎未运行，请查看下方错误或日志。";
    } else {
      statusLine.textContent = "当前未接管 Magpie 网络，开启右上角开关即可仅代理 Magpie 内部连接。";
    }

    const totalNodes = (config.subscriptions || []).reduce((acc, s) => acc + (s.nodeNames?.length || 0), 0);
    document.getElementById("cntNodes").textContent = String(totalNodes);
    document.getElementById("cntExternal").textContent = String((config.externalProxies || []).length);
    document.getElementById("cntRules").textContent = String((config.rules || []).length);

    renderOverview();
    renderSubscriptions();
    renderTraffic();
    renderExternalProxies();
    renderRules();
    renderSettings();
  }

  function renderProbeProgress(progress) {
    const box = document.getElementById("probeProgressBox");
    if (!box) return;
    if (!progress || !progress.running) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    document.getElementById("probeProgressText").textContent = progress.text || "正在探测…";
    const pct = typeof progress.percent === "number" ? progress.percent : 0;
    document.getElementById("probeProgressPct").textContent = `${pct}%`;
    document.getElementById("probeProgressFill").style.width = `${pct}%`;
  }

  function renderTraffic() {
    const tr = state?.traffic || {};
    const isMihomoRunning = state?.runtime?.mode === "mihomo" && state?.runtime?.running;
    document.getElementById("trafficTotalUp").textContent = formatBytes(tr.totalUpload || 0);
    document.getElementById("trafficTotalDown").textContent = formatBytes(tr.totalDownload || 0);
    document.getElementById("trafficSpeedUp").textContent = `↑ ${formatSpeed(tr.upSpeed || 0)}`;
    document.getElementById("trafficSpeedDown").textContent = `↓ ${formatSpeed(tr.downSpeed || 0)}`;
    document.getElementById("trafficActiveCount").textContent = String(tr.activeConns || 0);
    document.getElementById("trafficUpdatedAt").textContent = tr.updatedAt ? new Date(tr.updatedAt).toLocaleTimeString() : "暂无数据";
    document.getElementById("trafficStreamState").textContent = isMihomoRunning ? "监控中" : "未运行";

    const obEl = document.getElementById("trafficOutboundList");
    obEl.innerHTML = "";
    const outbounds = Array.isArray(tr.byOutbound) ? tr.byOutbound : [];
    if (!outbounds.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "暂无流量统计。启用 Mihomo 代理并产生请求后将自动记录。";
      obEl.appendChild(empty);
    } else {
      const maxTotal = Math.max(1, ...outbounds.map((o) => (Number(o.upload) || 0) + (Number(o.download) || 0)));
      for (const ob of outbounds) {
        const total = (Number(ob.upload) || 0) + (Number(ob.download) || 0);
        const pct = total > 0 ? Math.max(3, Math.round((total / maxTotal) * 100)) : 0;
        const row = document.createElement("div");
        row.className = "outbound-row";

        const top = document.createElement("div");
        top.className = "outbound-top";
        const left = document.createElement("div");
        const title = document.createElement("b");
        title.textContent = ob.name || ob.id;
        left.appendChild(title);
        if (ob.activeConns > 0) {
          const pill = document.createElement("span");
          pill.className = "pill pill-safe";
          pill.style.marginLeft = "8px";
          pill.textContent = `${ob.activeConns} 活跃`;
          left.appendChild(pill);
        }
        const right = document.createElement("span");
        right.className = "mono muted";
        right.textContent = `总 ${formatBytes(total)} · ↑ ${formatBytes(ob.upload)} / ↓ ${formatBytes(ob.download)}` +
          ((ob.upSpeed || ob.downSpeed) ? ` · 实时 ↑${formatSpeed(ob.upSpeed)} ↓${formatSpeed(ob.downSpeed)}` : "");
        top.append(left, right);

        const track = document.createElement("div");
        track.className = "bar-track";
        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = `${pct}%`;
        track.appendChild(fill);

        row.append(top, track);
        obEl.appendChild(row);
      }
    }

    const wrap = document.getElementById("trafficConnsWrap");
    wrap.innerHTML = "";
    const q = trafficFilter.trim().toLowerCase();
    const conns = (tr.recentConnections || []).filter((c) => {
      if (trafficOnlyActive && !c.active) return false;
      if (!q) return true;
      return `${c.host || ""} ${c.outbound || ""} ${c.rule || ""} ${c.chain || ""}`.toLowerCase().includes(q);
    });
    if (!conns.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "没有匹配的连接记录。";
      wrap.appendChild(empty);
      return;
    }

    const table = document.createElement("table");
    table.className = "traffic-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const h of ["状态", "目标域名", "出站", "规则", "上传", "下载", "速度"]) {
      const th = document.createElement("th");
      th.textContent = h;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const c of conns.slice(0, 60)) {
      const trEl = document.createElement("tr");
      const tdState = document.createElement("td");
      const sp = document.createElement("span");
      sp.className = c.active ? "pill pill-safe" : "pill pill-muted";
      sp.textContent = c.active ? "活跃" : "结束";
      tdState.appendChild(sp);

      const tdHost = document.createElement("td");
      tdHost.className = "mono host-col";
      tdHost.title = c.host || "";
      tdHost.textContent = c.host || "—";

      const tdOut = document.createElement("td");
      tdOut.textContent = c.outbound || "—";

      const tdRule = document.createElement("td");
      tdRule.className = "mono muted";
      tdRule.textContent = c.rule || "—";

      const tdUp = document.createElement("td");
      tdUp.className = "mono";
      tdUp.textContent = formatBytes(c.upload || 0);

      const tdDown = document.createElement("td");
      tdDown.className = "mono";
      tdDown.textContent = formatBytes(c.download || 0);

      const tdSpd = document.createElement("td");
      tdSpd.className = "mono muted";
      tdSpd.textContent = c.active && ((c.upSpeed || 0) > 0 || (c.downSpeed || 0) > 0)
        ? `↑${formatSpeed(c.upSpeed)} ↓${formatSpeed(c.downSpeed)}`
        : "—";

      trEl.append(tdState, tdHost, tdOut, tdRule, tdUp, tdDown, tdSpd);
      tbody.appendChild(trEl);
    }
    table.append(thead, tbody);
    wrap.appendChild(table);
  }

  function renderOverview() {
    const { config, runtime, mihomo, magpie } = state;

    const statEngine = document.getElementById("statEngine");
    statEngine.textContent = runtime.running
      ? runtime.mode === "mihomo"
        ? `Mihomo (PID ${runtime.pid || "-"})`
        : "轻量纯 JS 代理"
      : "未运行";
    document.getElementById("statListen").textContent = runtime.listenUrl || `127.0.0.1:${config.proxyPort}（待启动）`;
    document.getElementById("statMainTarget").textContent = describeActual(runtime);

    const statMihomo = document.getElementById("statMihomo");
    statMihomo.textContent = mihomo.available ? "已就绪" : "未找到（仅外部代理模式）";
    const sourceLabels = {
      "workspace-flowgate": "自动复用工作区 FlowGate 内置核心",
      "data-bin": "插件数据目录 bin/",
      "plugin-bin": "插件内置 bin/",
      "plugin-gz": "插件 assets/ 自动解压",
      custom: "自定义路径",
      "custom-gz": "自定义 .gz 自动解压",
      path: "系统 PATH",
      "not-found": "可在「设置」指定 mihomo 路径",
    };
    document.getElementById("statMihomoSource").textContent = sourceLabels[mihomo.source] || mihomo.source;

    fillTargetSelect(document.getElementById("mainTargetSelect"), config.mainTarget, true);

    // 按用途分流
    const scopesEl = document.getElementById("scopesList");
    scopesEl.innerHTML = "";
    const scopeDefs = [
      { key: "api", title: "模型与 API 请求", field: "settings.proxy" },
      { key: "plugin", title: "插件与内核下载", field: "settings.pluginProxy" },
      { key: "update", title: "Magpie 自动更新", field: "settings.updateProxy" },
      { key: "sync", title: "配置同步与备份", field: "settings.syncProxy" },
    ];
    for (const def of scopeDefs) {
      const sc = config.scopes?.[def.key] || { mode: "follow", target: null };
      const row = document.createElement("div");
      row.className = "scope-row";
      row.dataset.scopeKey = def.key;

      const meta = document.createElement("div");
      meta.className = "scope-meta";
      const b = document.createElement("b");
      b.textContent = def.title;
      const sp = document.createElement("span");
      sp.textContent = def.field;
      meta.append(b, sp);

      const modeSel = document.createElement("select");
      modeSel.className = "input scope-mode";
      for (const [val, label] of [
        ["follow", "跟随分流主入口"],
        ["direct", "始终直连 (direct)"],
        ["keep", "不接管（保留原设置）"],
        ["target", "指定节点 / 外部代理"],
      ]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = label;
        modeSel.appendChild(opt);
      }
      modeSel.value = sc.mode;

      const targetSel = document.createElement("select");
      targetSel.className = "input scope-target";
      fillTargetSelect(targetSel, sc.target, false);
      targetSel.disabled = sc.mode !== "target";
      if (sc.mode !== "target") {
        targetSel.style.opacity = "0.5";
      }

      modeSel.addEventListener("change", () => {
        const isTarget = modeSel.value === "target";
        targetSel.disabled = !isTarget;
        targetSel.style.opacity = isTarget ? "1" : "0.5";
      });

      row.append(meta, modeSel, targetSel);
      scopesEl.appendChild(row);
    }

    // Magpie 生效快照
    const snapEl = document.getElementById("magpieSnapshot");
    snapEl.innerHTML = "";
    const snapRows = [
      ["模型与 API 代理 (proxy)", magpie.proxy || "（跟随系统 / 未设置）"],
      ["插件下载代理 (pluginProxy)", magpie.pluginProxy || "（跟随主代理）"],
      ["更新代理 (updateProxy)", magpie.updateProxy || "（跟随主代理）"],
      ["同步代理 (syncProxy)", magpie.syncProxy || "（跟随主代理）"],
    ];
    for (const [k, v] of snapRows) {
      const box = document.createElement("div");
      box.className = "snap-item";
      const ke = document.createElement("div");
      ke.className = "k";
      ke.textContent = k;
      const ve = document.createElement("div");
      ve.className = "v";
      ve.textContent = v;
      box.append(ke, ve);
      snapEl.appendChild(box);
    }

    const managed = (magpie.namedProxies || []).filter((p) => p.managed);
    const namedBox = document.createElement("div");
    namedBox.className = "snap-item";
    namedBox.style.gridColumn = "1 / -1";
    const nk = document.createElement("div");
    nk.className = "k";
    nk.textContent = `已同步到 Magpie 的命名代理（共 ${managed.length} 个，可在供应商/账号编辑器中选用）`;
    const nv = document.createElement("div");
    nv.className = "v";
    nv.textContent = managed.length
      ? managed.map((p) => `${p.name} → ${p.url}${p.user ? ` (${p.user})` : ""}`).join("  |  ")
      : "暂无（开启总开关且启用命名代理同步后自动生成）";
    namedBox.append(nk, nv);
    snapEl.appendChild(namedBox);
  }

  function renderSubscriptions() {
    const container = document.getElementById("subsContainer");
    container.innerHTML = "";
    const subs = state.config.subscriptions || [];
    if (!subs.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "尚未导入任何订阅。在上方填写订阅链接或粘贴 Clash YAML / 节点链接即可开始。";
      container.appendChild(empty);
      return;
    }

    renderProbeProgress(state.probeProgress);

    const pinnedSet = new Set((state.config.pinnedNodes || []).map((p) => `${p.subId}\0${p.nodeName}`));
    const mainKey = targetKey(state.config.mainTarget);
    const actualKey = state.runtime?.actualMainTarget ? targetKey(state.runtime.actualMainTarget) : null;
    const filter = nodeFilter.trim().toLowerCase();
    const exitChecks = state.exitChecks || {};
    const serviceChecks = state.serviceChecks || {};
    const enabledProbes = (state.config.probeTargets || []).filter((p) => p.enabled !== false);
    const allIpGroups = state.exitIpGroups || [];

    for (const sub of subs) {
      const block = document.createElement("div");
      block.className = "sub-block";

      const header = document.createElement("div");
      header.className = "sub-header";

      const titleWrap = document.createElement("div");
      titleWrap.className = "sub-title";
      const b = document.createElement("b");
      b.textContent = sub.name;
      const cnt = document.createElement("span");
      cnt.className = "pill pill-muted";
      cnt.textContent = `${sub.nodeNames?.length || 0} 个节点`;
      titleWrap.append(b, cnt);

      if (sub.userInfo && sub.userInfo.total > 0) {
        const used = (sub.userInfo.upload || 0) + (sub.userInfo.download || 0);
        const infoPill = document.createElement("span");
        infoPill.className = "pill pill-accent";
        infoPill.textContent = `已用 ${formatBytes(used)} / ${formatBytes(sub.userInfo.total)}`;
        titleWrap.appendChild(infoPill);
      }

      const actions = document.createElement("div");
      actions.className = "sub-actions";

      const btnTestAll = document.createElement("button");
      btnTestAll.type = "button";
      btnTestAll.className = "btn btn-sm";
      btnTestAll.textContent = "全部测速";
      btnTestAll.addEventListener("click", async () => {
        btnTestAll.disabled = true;
        btnTestAll.textContent = "测速中…";
        try {
          const res = await api("api/test-delay", { method: "POST", body: { subId: sub.id, all: true }, timeoutMs: 60000 });
          state.delays = res.delays || state.delays;
          renderSubscriptions();
          showToast(`「${sub.name}」测速完成`);
        } catch (err) {
          showToast(err.message);
        } finally {
          btnTestAll.disabled = false;
          btnTestAll.textContent = "全部测速";
        }
      });
      actions.appendChild(btnTestAll);

      const btnProbeAll = document.createElement("button");
      btnProbeAll.type = "button";
      btnProbeAll.className = "btn btn-sm btn-primary";
      btnProbeAll.textContent = "测速并验 IP";
      btnProbeAll.addEventListener("click", async () => {
        btnProbeAll.disabled = true;
        btnProbeAll.textContent = "探测中…";
        startProbePolling();
        try {
          const res = await api("api/probe/subscription", {
            method: "POST",
            body: { subId: sub.id, checkExits: true, checkServices: true },
            timeoutMs: 180000,
          });
          if (res.state) state = res.state;
          renderAll();
          showToast(`「${sub.name}」延迟、出口 IP 与业务连通探测完成`);
        } catch (err) {
          showToast(err.message);
        } finally {
          stopProbePolling();
          renderProbeProgress(null);
          btnProbeAll.disabled = false;
          btnProbeAll.textContent = "测速并验 IP";
        }
      });
      actions.appendChild(btnProbeAll);

      if (sub.url) {
        const btnRefresh = document.createElement("button");
        btnRefresh.type = "button";
        btnRefresh.className = "btn btn-sm";
        btnRefresh.textContent = "刷新订阅";
        btnRefresh.addEventListener("click", async () => {
          btnRefresh.disabled = true;
          btnRefresh.textContent = "更新中…";
          try {
            state = await api(`api/subscriptions/${encodeURIComponent(sub.id)}/refresh`, { method: "POST", body: {} });
            renderAll();
            showToast(`「${sub.name}」已更新`);
          } catch (err) {
            showToast(err.message);
          } finally {
            btnRefresh.disabled = false;
            btnRefresh.textContent = "刷新订阅";
          }
        });
        actions.appendChild(btnRefresh);
      }

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-sm btn-danger-ghost";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", async () => {
        try {
          state = await api(`api/subscriptions/${encodeURIComponent(sub.id)}`, { method: "DELETE" });
          renderAll();
          showToast(`已删除订阅「${sub.name}」`);
        } catch (err) {
          showToast(err.message);
        }
      });
      actions.appendChild(btnDel);

      header.append(titleWrap, actions);
      block.appendChild(header);

      const subGroups = allIpGroups.filter((g) => g.subId === sub.id);
      if (subGroups.length) {
        const grpWrap = document.createElement("div");
        grpWrap.className = "ip-group-grid";
        for (const g of subGroups) {
          const gTarget = { kind: "ip-group", subId: g.subId, ip: g.ip };
          const gActual = actualKey === g.key;
          const gCard = document.createElement("div");
          gCard.className = `node-card${gActual ? " selected" : ""}`;
          gCard.addEventListener("click", async () => {
            try {
              state = await api("api/main-target", { method: "POST", body: { target: gTarget } });
              renderAll();
              showToast(switchResultMessage(gTarget, `${g.name} (${g.ip})`));
            } catch (err) {
              showToast(err.message);
            }
          });
          const gTop = document.createElement("div");
          gTop.className = "node-top";
          const gName = document.createElement("div");
          gName.className = "node-name";
          gName.textContent = g.name;
          const gBadge = document.createElement("span");
          gBadge.className = "pill pill-accent";
          gBadge.textContent = `url-test · ${g.members.length} 协议`;
          gTop.append(gName, gBadge);
          const gMeta = document.createElement("div");
          gMeta.className = "muted mono";
          gMeta.textContent = `${g.ip}${g.exitIp?.country ? ` · ${g.exitIp.country}` : ""}`;
          gCard.append(gTop, gMeta);
          grpWrap.appendChild(gCard);
        }
        block.appendChild(grpWrap);
      }

      const grid = document.createElement("div");
      grid.className = "node-grid";
      const matchedNodes = (sub.nodeNames || []).filter((n) => {
        if (!filter) return true;
        const ex = exitChecks[`node:${sub.id}\0${n}`];
        return n.toLowerCase().includes(filter) || String(ex?.ip || "").toLowerCase().includes(filter) || String(ex?.country || "").toLowerCase().includes(filter);
      });

      for (const nodeName of matchedNodes) {
        const target = { kind: "node", subId: sub.id, nodeName };
        const key = targetKey(target);
        const isActual = actualKey === key;
        const isConfigured = mainKey === key;
        const isPinned = pinnedSet.has(`${sub.id}\0${nodeName}`);

        const card = document.createElement("div");
        card.className = `node-card${isActual ? " selected" : ""}`;
        card.addEventListener("click", async () => {
          try {
            state = await api("api/main-target", { method: "POST", body: { target } });
            renderAll();
            showToast(switchResultMessage(target, nodeName));
          } catch (err) {
            showToast(err.message);
          }
        });

        const top = document.createElement("div");
        top.className = "node-top";
        const nameEl = document.createElement("div");
        nameEl.className = "node-name";
        nameEl.title = nodeName;
        nameEl.textContent = nodeName;

        const starBtn = document.createElement("button");
        starBtn.type = "button";
        starBtn.className = `star-btn${isPinned ? " pinned" : ""}`;
        starBtn.title = isPinned ? "取消同步为 Magpie 命名代理" : "同步为 Magpie 命名代理（供单个供应商/账号选用）";
        starBtn.textContent = isPinned ? "★" : "☆";
        starBtn.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          const nextPinned = isPinned
            ? (state.config.pinnedNodes || []).filter((p) => !(p.subId === sub.id && p.nodeName === nodeName))
            : [...(state.config.pinnedNodes || []), { subId: sub.id, nodeName }];
          try {
            state = await api("api/pinned-nodes", { method: "PUT", body: { pinnedNodes: nextPinned } });
            renderAll();
            showToast(isPinned ? `已取消同步「${nodeName}」` : `已将「${nodeName}」同步为 Magpie 命名代理`);
          } catch (err) {
            showToast(err.message);
          }
        });
        if (isActual || isConfigured) {
          const role = document.createElement("span");
          role.className = `pill ${isActual ? "pill-accent" : "pill-muted"}`;
          role.textContent = isActual ? (isConfigured ? "当前实际出口" : "实际使用中") : "已保存，未生效";
          top.append(nameEl, role, starBtn);
        } else {
          top.append(nameEl, starBtn);
        }

        const metaRow = document.createElement("div");
        metaRow.className = "node-meta";
        const ex = exitChecks[key];
        if (ex?.ip) {
          const ipPill = document.createElement("span");
          ipPill.className = "pill pill-muted mono";
          ipPill.title = [ex.ip, ex.country, ex.region, ex.city, ex.isp].filter(Boolean).join(" · ");
          ipPill.textContent = ex.country ? `${ex.ip} · ${ex.country}` : ex.ip;
          metaRow.appendChild(ipPill);
        }
        const riskReason = matchNodeRiskClient(nodeName, ex);
        if (riskReason) {
          const rPill = document.createElement("span");
          rPill.className = "pill pill-warn";
          rPill.textContent = `风险: ${riskReason}`;
          metaRow.appendChild(rPill);
        }
        const svcs = serviceChecks[key] || {};
        const svcRow = document.createElement("div");
        svcRow.className = "node-services";
        for (const pt of enabledProbes) {
          const sr = svcs[pt.id];
          if (!sr) continue;
          const sp = document.createElement("span");
          sp.className = `pill ${sr.ok ? "pill-safe" : "pill-err"}`;
          sp.title = sr.ok ? `${pt.name}: ${sr.ms} ms` : `${pt.name}: ${sr.err || "不可达"}`;
          sp.textContent = `${pt.name.split("/")[0].trim()} ${sr.ok ? "✓" : "✕"}`;
          svcRow.appendChild(sp);
        }

        const foot = document.createElement("div");
        foot.className = "node-foot";
        const delayBadge = formatDelayBadge(state.delays?.[key]);

        const btnWrap = document.createElement("div");
        btnWrap.className = "list-actions";

        const btnProbeOne = document.createElement("button");
        btnProbeOne.type = "button";
        btnProbeOne.className = "btn btn-sm btn-ghost";
        btnProbeOne.textContent = "验 IP";
        btnProbeOne.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          btnProbeOne.disabled = true;
          btnProbeOne.textContent = "…";
          try {
            const res = await api("api/probe/target", {
              method: "POST",
              body: { target, checkExit: true, checkServices: true },
              timeoutMs: 30000,
            });
            if (res.exitIp) state.exitChecks[res.key] = res.exitIp;
            if (res.services) state.serviceChecks[res.key] = res.services;
            renderSubscriptions();
            showToast(res.exitIp?.ip ? `出口 IP：${res.exitIp.ip}` : "探测完成");
          } catch (err) {
            showToast(err.message);
          } finally {
            btnProbeOne.disabled = false;
            btnProbeOne.textContent = "验 IP";
          }
        });

        const btnPing = document.createElement("button");
        btnPing.type = "button";
        btnPing.className = "btn btn-sm btn-ghost";
        btnPing.textContent = "测速";
        btnPing.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          btnPing.disabled = true;
          btnPing.textContent = "…";
          try {
            const res = await api("api/test-delay", { method: "POST", body: { target } });
            state.delays[res.key] = res;
            renderSubscriptions();
          } catch (err) {
            showToast(err.message);
          } finally {
            btnPing.disabled = false;
            btnPing.textContent = "测速";
          }
        });
        btnWrap.append(btnProbeOne, btnPing);
        foot.append(delayBadge, btnWrap);

        card.append(top);
        if (metaRow.childNodes.length) card.append(metaRow);
        if (svcRow.childNodes.length) card.append(svcRow);
        card.append(foot);
        grid.appendChild(card);
      }

      if (!matchedNodes.length) {
        const em = document.createElement("div");
        em.className = "muted";
        em.textContent = "没有匹配当前搜索词的节点";
        block.appendChild(em);
      } else {
        block.appendChild(grid);
      }
      container.appendChild(block);
    }
  }

  function renderExternalProxies() {
    const listEl = document.getElementById("externalList");
    listEl.innerHTML = "";
    const exts = state.config.externalProxies || [];
    if (!exts.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "暂无外部 HTTP/SOCKS5 代理。";
      listEl.appendChild(empty);
      return;
    }

    const mainKey = targetKey(state.config.mainTarget);
    const actualKey = state.runtime?.actualMainTarget ? targetKey(state.runtime.actualMainTarget) : null;
    for (const ext of exts) {
      const target = { kind: "external", id: ext.id };
      const key = targetKey(target);
      const isActual = actualKey === key;
      const isConfigured = mainKey === key;
      const isMain = isActual && state.runtime?.targetSynced === true;

      const row = document.createElement("div");
      row.className = "list-row";

      const main = document.createElement("div");
      main.className = "list-main";
      const name = document.createElement("b");
      name.textContent = ext.name;
      const addr = document.createElement("span");
      addr.className = "mono muted";
      addr.textContent = `${ext.protocol}://${ext.host}:${ext.port}`;
      main.append(name, addr);

      if (isMain) {
        const badge = document.createElement("span");
        badge.className = "pill pill-accent";
        badge.textContent = "当前主出口";
        main.appendChild(badge);
      }
      if (ext.syncToMagpie !== false) {
        const badge = document.createElement("span");
        badge.className = "pill pill-muted";
        badge.textContent = "已同步命名代理";
        main.appendChild(badge);
      }
      main.appendChild(formatDelayBadge(state.delays?.[key]));

      const actions = document.createElement("div");
      actions.className = "list-actions";

      const btnTest = document.createElement("button");
      btnTest.type = "button";
      btnTest.className = "btn btn-sm";
      btnTest.textContent = "测速";
      btnTest.addEventListener("click", async () => {
        btnTest.disabled = true;
        try {
          const res = await api("api/test-delay", { method: "POST", body: { target } });
          state.delays[res.key] = res;
          renderExternalProxies();
        } catch (err) {
          showToast(err.message);
        } finally {
          btnTest.disabled = false;
        }
      });

      const btnUse = document.createElement("button");
      btnUse.type = "button";
      btnUse.className = "btn btn-sm btn-primary";
      btnUse.textContent = isMain ? "使用中" : (isConfigured ? "应用配置" : "设为主出口");
      btnUse.disabled = isMain;
      btnUse.addEventListener("click", async () => {
        try {
          state = await api("api/main-target", { method: "POST", body: { target } });
          renderAll();
          showToast(switchResultMessage(target, ext.name));
        } catch (err) {
          showToast(err.message);
        }
      });

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-sm btn-danger-ghost";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", async () => {
        try {
          state = await api(`api/external-proxies/${encodeURIComponent(ext.id)}`, { method: "DELETE" });
          renderAll();
          showToast(`已删除「${ext.name}」`);
        } catch (err) {
          showToast(err.message);
        }
      });

      actions.append(btnTest, btnUse, btnDel);
      row.append(main, actions);
      listEl.appendChild(row);
    }
  }

  function renderRules() {
    // 1. Magpie 当前供应商快捷按钮
    const provBar = document.getElementById("magpieProvidersBar");
    const provChips = document.getElementById("magpieProvidersChips");
    provChips.innerHTML = "";
    const withHosts = (state.providers || []).filter((p) => p.host);
    provBar.hidden = withHosts.length === 0;
    for (const p of withHosts) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip-btn";
      btn.textContent = `+ ${p.name} (${p.host})`;
      btn.addEventListener("click", () => {
        addRuleQuick({
          name: `${p.name} 分流`,
          type: "domain",
          pattern: p.host,
          action: "proxy",
        });
      });
      provChips.appendChild(btn);
    }

    // 2. 预设 AI 供应商模板
    const presetChips = document.getElementById("presetChips");
    presetChips.innerHTML = "";
    for (const preset of state.presets || []) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip-btn";
      btn.textContent = `+ ${preset.label}`;
      btn.addEventListener("click", () => {
        addRuleQuick({
          name: preset.label,
          type: preset.type,
          pattern: preset.pattern,
          action: preset.recommendedAction || "proxy",
        });
      });
      presetChips.appendChild(btn);
    }

    // 3. 规则目标下拉框
    fillTargetSelect(document.getElementById("ruleTarget"), null, false);

    // 4. 规则列表
    const listEl = document.getElementById("rulesList");
    listEl.innerHTML = "";
    const rules = state.config.rules || [];
    if (!rules.length) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "暂无分流规则，所有流量将走默认出口。";
      listEl.appendChild(empty);
      return;
    }

    const typeNames = {
      "domain-suffix": "后缀",
      domain: "精确",
      "domain-keyword": "关键词",
      "ip-cidr": "IP-CIDR",
    };

    rules.forEach((rule, idx) => {
      const row = document.createElement("div");
      row.className = "list-row";
      if (!rule.enabled) row.style.opacity = "0.55";

      const main = document.createElement("div");
      main.className = "list-main";

      const toggle = document.createElement("input");
      toggle.type = "checkbox";
      toggle.checked = rule.enabled !== false;
      toggle.addEventListener("change", async () => {
        const next = rules.map((r, i) => (i === idx ? { ...r, enabled: toggle.checked } : r));
        await saveRules(next);
      });

      const typeBadge = document.createElement("span");
      typeBadge.className = "pill pill-muted";
      typeBadge.textContent = typeNames[rule.type] || rule.type;

      const pat = document.createElement("span");
      pat.className = "mono";
      pat.textContent = rule.pattern;

      const nameEl = document.createElement("span");
      nameEl.className = "muted";
      nameEl.textContent = rule.name && rule.name !== rule.pattern ? `(${rule.name})` : "";

      const actBadge = document.createElement("span");
      if (rule.action === "direct") {
        actBadge.className = "pill pill-safe";
        actBadge.textContent = "直连";
      } else if (rule.action === "reject") {
        actBadge.className = "pill pill-err";
        actBadge.textContent = "拒绝";
      } else if (rule.action === "target") {
        actBadge.className = "pill pill-warn";
        actBadge.textContent = describeTarget(rule.target);
      } else {
        actBadge.className = "pill pill-accent";
        actBadge.textContent = "走主代理";
      }

      main.append(toggle, typeBadge, pat, nameEl, actBadge);

      const actions = document.createElement("div");
      actions.className = "list-actions";

      const btnUp = document.createElement("button");
      btnUp.type = "button";
      btnUp.className = "btn btn-sm btn-ghost";
      btnUp.textContent = "↑";
      btnUp.disabled = idx === 0;
      btnUp.addEventListener("click", async () => {
        const next = [...rules];
        [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
        await saveRules(next);
      });

      const btnDown = document.createElement("button");
      btnDown.type = "button";
      btnDown.className = "btn btn-sm btn-ghost";
      btnDown.textContent = "↓";
      btnDown.disabled = idx === rules.length - 1;
      btnDown.addEventListener("click", async () => {
        const next = [...rules];
        [next[idx + 1], next[idx]] = [next[idx], next[idx + 1]];
        await saveRules(next);
      });

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-sm btn-danger-ghost";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", async () => {
        await saveRules(rules.filter((_, i) => i !== idx));
      });

      actions.append(btnUp, btnDown, btnDel);
      row.append(main, actions);
      listEl.appendChild(row);
    });
  }

  function renderProbeTargetsList() {
    const listEl = document.getElementById("probeTargetsList");
    if (!listEl) return;
    if (!probeTargetsDraft) {
      probeTargetsDraft = (state?.config?.probeTargets || []).map((p) => ({ ...p }));
    }
    listEl.innerHTML = "";
    const single = probeTargetsDraft.length <= 1;
    probeTargetsDraft.forEach((pt, idx) => {
      const row = document.createElement("div");
      row.className = "list-row";
      const main = document.createElement("div");
      main.className = "list-main";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = pt.enabled !== false;
      cb.addEventListener("change", () => {
        probeTargetsDraft[idx].enabled = cb.checked;
      });
      const b = document.createElement("b");
      b.textContent = pt.name;
      const u = document.createElement("span");
      u.className = "mono muted";
      u.textContent = pt.url;
      main.append(cb, b, u);
      const del = document.createElement("button");
      del.type = "button";
      del.className = "btn btn-sm btn-danger-ghost";
      del.textContent = "删除";
      del.disabled = single;
      del.addEventListener("click", () => {
        probeTargetsDraft.splice(idx, 1);
        renderProbeTargetsList();
      });
      row.append(main, del);
      listEl.appendChild(row);
    });
  }

  function renderSettings() {
    const { config, mihomo, runtime, network } = state;
    document.getElementById("setProxyPort").value = String(config.proxyPort || 17890);
    document.getElementById("setTestUrl").value = config.testUrl || "";
    document.getElementById("setMihomoPath").value = config.mihomoPath || "";
    document.getElementById("setSyncNamed").checked = config.syncNamedProxies !== false;
    document.getElementById("setMergeByExitIp").checked = config.mergeByExitIp !== false;
    document.getElementById("setExcludeRisky").checked = config.excludeRiskyNodes !== false;
    document.getElementById("setRiskRules").value = Array.isArray(config.riskExcludeRules)
      ? config.riskExcludeRules.join(", ")
      : "";
    document.getElementById("setAutoFailoverMode").value = config.autoFailoverMode || "off";

    const ifaceSel = document.getElementById("setInterfaceSelect");
    ifaceSel.innerHTML = "";
    const curVal = config.interfaceMode === "none"
      ? "__none__"
      : (config.interfaceMode === "manual" && config.interfaceName ? `nic:${config.interfaceName}` : "__auto__");
    const optAuto = document.createElement("option");
    optAuto.value = "__auto__";
    optAuto.textContent = "自动选择物理网卡（推荐，防 TUN 回环）";
    ifaceSel.appendChild(optAuto);
    for (const ic of network?.interfaces || []) {
      const opt = document.createElement("option");
      opt.value = `nic:${ic.name}`;
      opt.textContent = `${ic.name} [${ic.physical ? "物理" : "虚拟/TUN"}${ic.ip ? ` · ${ic.ip}` : ""}]`;
      ifaceSel.appendChild(opt);
    }
    const optNone = document.createElement("option");
    optNone.value = "__none__";
    optNone.textContent = "不绑定网卡（跟随系统默认路由）";
    ifaceSel.appendChild(optNone);
    ifaceSel.value = [...ifaceSel.options].some((o) => o.value === curVal) ? curVal : "__auto__";
    document.getElementById("setInterfaceHint").textContent = `当前生效：${network?.effectiveInterface?.label || "自动"}`;

    probeTargetsDraft = (config.probeTargets || []).map((p) => ({ ...p }));
    renderProbeTargetsList();

    const foBox = document.getElementById("failoverLogBox");
    const foLogs = state.failoverLog || [];
    foBox.hidden = foLogs.length === 0;
    foBox.innerHTML = "";
    for (const entry of foLogs.slice(0, 8)) {
      const row = document.createElement("div");
      row.className = "list-row";
      const msg = document.createElement("span");
      msg.textContent = `${entry.from} → ${entry.to}（${entry.reason || "异常"}）`;
      const ts = document.createElement("span");
      ts.className = "muted mono";
      ts.textContent = entry.at ? new Date(entry.at).toLocaleTimeString() : "";
      row.append(msg, ts);
      foBox.appendChild(row);
    }

    const info = mihomo.available
      ? `当前已就绪：${mihomo.path}（来源：${mihomo.source}）`
      : `未检测到 Mihomo 二进制（${mihomo.error || "请填入路径或放到插件 bin/ 目录"}）`;
    document.getElementById("mihomoPathInfo").textContent = info;

    const logs = runtime.logs || [];
    document.getElementById("logsBox").textContent = logs.length
      ? logs.map((l) => `[${new Date(l.ts).toLocaleTimeString()}] ${l.text}`).join("\n")
      : "暂无 Mihomo 内核日志（启动 Mihomo 后输出将显示在这里）。";
  }

  async function saveRules(rules) {
    try {
      state = await api("api/rules", { method: "PUT", body: { rules } });
      renderAll();
      showToast("分流规则已更新");
    } catch (err) {
      showToast(err.message);
    }
  }

  async function addRuleQuick(item) {
    const rules = [...(state.config.rules || [])];
    const dup = rules.find((r) => r.type === item.type && r.pattern.toLowerCase() === item.pattern.toLowerCase());
    if (dup) {
      showToast(`规则「${item.pattern}」已存在`);
      return;
    }
    rules.unshift({
      name: item.name,
      type: item.type,
      pattern: item.pattern,
      action: item.action,
      target: item.target || null,
      enabled: true,
    });
    await saveRules(rules);
  }

  // ---- 事件绑定 ----

  function stopTrafficPolling() {
    if (trafficTimer) {
      clearInterval(trafficTimer);
      trafficTimer = null;
    }
  }

  function startTrafficPolling() {
    stopTrafficPolling();
    trafficTimer = setInterval(async () => {
      if (activeTab !== "traffic" || document.hidden) return;
      try {
        const res = await api("api/traffic");
        if (state && res.traffic) {
          state.traffic = res.traffic;
          renderTraffic();
        }
      } catch {}
    }, 1500);
  }

  function stopProbePolling() {
    if (probePollTimer) {
      clearInterval(probePollTimer);
      probePollTimer = null;
    }
  }

  function startProbePolling() {
    stopProbePolling();
    probePollTimer = setInterval(async () => {
      try {
        const res = await api("api/traffic");
        renderProbeProgress(res.probeProgress);
      } catch {}
    }, 600);
  }

  for (const tabBtn of document.querySelectorAll(".tab")) {
    tabBtn.addEventListener("click", () => {
      activeTab = tabBtn.dataset.tab;
      for (const b of document.querySelectorAll(".tab")) b.classList.toggle("active", b === tabBtn);
      for (const p of document.querySelectorAll(".panel")) {
        p.classList.toggle("active", p.id === `panel-${activeTab}`);
      }
      if (activeTab === "traffic") {
        api("api/traffic").then((res) => {
          if (state && res.traffic) {
            state.traffic = res.traffic;
            renderTraffic();
          }
        }).catch(() => {});
        startTrafficPolling();
      } else {
        stopTrafficPolling();
      }
    });
  }

  document.getElementById("trafficSearch").addEventListener("input", (ev) => {
    trafficFilter = ev.target.value || "";
    renderTraffic();
  });

  document.getElementById("trafficOnlyActive").addEventListener("change", (ev) => {
    trafficOnlyActive = ev.target.checked;
    renderTraffic();
  });

  document.getElementById("btnTrafficRefresh").addEventListener("click", async () => {
    try {
      const res = await api("api/traffic");
      if (state && res.traffic) {
        state.traffic = res.traffic;
        renderTraffic();
        showToast("流量统计已刷新");
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnTrafficReset").addEventListener("click", async () => {
    try {
      const res = await api("api/traffic/reset", { method: "POST", body: {} });
      if (state && res.traffic) {
        state.traffic = res.traffic;
        renderTraffic();
        showToast("已清零流量统计");
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnAddProbe").addEventListener("click", () => {
    const url = document.getElementById("newProbeUrl").value.trim();
    const name = document.getElementById("newProbeName").value.trim();
    if (!/^https?:\/\//i.test(url)) {
      showToast("请输入合法的 http:// 或 https:// 地址");
      return;
    }
    if (!probeTargetsDraft) probeTargetsDraft = [];
    probeTargetsDraft.push({
      id: `custom_${Date.now().toString(36)}`,
      name: name || url.replace(/^https?:\/\//i, "").split("/")[0],
      url,
      enabled: true,
      providers: [],
    });
    document.getElementById("newProbeName").value = "";
    document.getElementById("newProbeUrl").value = "";
    renderProbeTargetsList();
    showToast("已添加到底部列表，点击「保存设置」生效");
  });

  document.getElementById("btnFailoverCheck").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    btn.textContent = "检测中…";
    try {
      const res = await api("api/failover/check", {
        method: "POST",
        body: { autoSwitch: document.getElementById("setAutoFailoverMode").value !== "off" },
        timeoutMs: 45000,
      });
      if (res.state) {
        state = res.state;
        renderAll();
      }
      showToast(res.message || "检测完成");
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "立即检测主出口";
    }
  });

  document.getElementById("masterToggle").addEventListener("change", async (ev) => {
    const want = ev.target.checked;
    ev.target.disabled = true;
    try {
      state = await mutateAcrossHostRestart(
        "api/toggle",
        { enabled: want },
        (latest) => Boolean(latest?.config?.enabled) === want && Boolean(latest?.runtime?.running) === want,
      );
      renderAll();
      showToast(want ? "已开启 Magpie 专属代理（不影响系统其他程序）" : "已关闭代理并还原 Magpie 原配置");
    } catch (err) {
      ev.target.checked = !want;
      setError(err.message);
      showToast(err.message);
    } finally {
      ev.target.disabled = false;
    }
  });

  document.getElementById("btnConnectivity").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    btn.textContent = "检测中…";
    try {
      const res = await api("api/test-connectivity", { method: "POST", body: {} });
      showToast(res.ok ? `Magpie 代理连通正常（${res.delay} ms）` : `连通性异常：${res.error}`);
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "连通性检测";
    }
  });

  document.getElementById("btnApplyMainTarget").addEventListener("click", async () => {
    const val = document.getElementById("mainTargetSelect").value;
    try {
      const target = parseTargetKey(val);
      if (!target) { showToast("请先选择有效的出口"); return; }
      state = await api("api/main-target", { method: "POST", body: { target } });
      renderAll();
      showToast(switchResultMessage(target, describeTarget(target)));
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnSaveScopes").addEventListener("click", async () => {
    const scopes = {};
    for (const row of document.querySelectorAll(".scope-row")) {
      const key = row.dataset.scopeKey;
      const mode = row.querySelector(".scope-mode").value;
      const tVal = row.querySelector(".scope-target").value;
      scopes[key] = {
        mode,
        target: mode === "target" ? parseTargetKey(tVal) : null,
      };
    }
    if (Object.values(scopes).some((scope) => scope.mode === "target" && !scope.target)) { showToast("请为指定出口的用途选择有效的目标"); return; }
    try {
      state = await api("api/scopes", { method: "PUT", body: { scopes } });
      renderAll();
      showToast(actualMatches(state.config.mainTarget) ? "按用途分流配置已保存并应用到 Magpie" : "配置已保存，实际主出口尚未确认");
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnRestoreMagpie").addEventListener("click", async () => {
    try {
      state = await mutateAcrossHostRestart(
        "api/restore-magpie",
        {},
        (latest) => latest?.config?.enabled === false && latest?.runtime?.running === false,
      );
      renderAll();
      showToast("已停止代理并还原 Magpie 原有代理设置");
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnPickSubFile").addEventListener("click", () => {
    document.getElementById("subFileInput").click();
  });

  document.getElementById("subFileInput").addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    ev.target.value = "";
    if (!file) return;
    const errBox = document.getElementById("subImportError");
    errBox.hidden = true;
    try {
      const text = await file.text();
      if (!document.getElementById("subName").value.trim()) {
        document.getElementById("subName").value = file.name.replace(/\.(yaml|yml|txt|json|conf)$/i, "");
      }
      document.getElementById("subContent").value = text;
      showToast(`已载入文件「${file.name}」，点击「导入并解析节点」即可解析`);
    } catch (err) {
      errBox.textContent = `读取本地文件失败：${err.message}`;
      errBox.hidden = false;
    }
  });

  async function handleImportSubscription() {
    const btn = document.getElementById("btnImportSub");
    const errBox = document.getElementById("subImportError");
    errBox.hidden = true;
    errBox.textContent = "";

    const name = document.getElementById("subName").value.trim();
    const url = document.getElementById("subUrl").value.trim();
    const content = document.getElementById("subContent").value.trim();
    const proxyUrl = document.getElementById("subFetchProxy").value.trim();

    if (!url && !content) {
      errBox.textContent = "请先填写订阅链接，或者在下方粘贴订阅内容 / 节点链接。";
      errBox.hidden = false;
      return;
    }

    btn.disabled = true;
    btn.textContent = "解析中…";
    try {
      const res = await api("api/subscriptions", { method: "POST", body: { name, url, content, proxyUrl } });
      state = res.state;
      document.getElementById("subName").value = "";
      document.getElementById("subUrl").value = "";
      document.getElementById("subContent").value = "";
      renderAll();
      showToast(`已导入「${res.subscription.name}」（${res.subscription.nodeNames.length} 个节点）`);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "导入并解析节点";
    }
  }

  document.getElementById("btnImportSub").addEventListener("click", handleImportSubscription);
  for (const id of ["subName", "subUrl", "subFetchProxy"]) {
    document.getElementById(id).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        handleImportSubscription();
      }
    });
  }

  document.getElementById("nodeSearch").addEventListener("input", (ev) => {
    nodeFilter = ev.target.value || "";
    renderSubscriptions();
  });

  async function handleAddExternalProxy() {
    const errBox = document.getElementById("extFormError");
    errBox.hidden = true;
    errBox.textContent = "";
    const host = document.getElementById("extHost").value.trim();
    const port = Number(document.getElementById("extPort").value);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      errBox.textContent = "请填写有效的主机地址和端口（1–65535）。";
      errBox.hidden = false;
      return;
    }
    try {
      state = await api("api/external-proxies", {
        method: "POST",
        body: {
          name: document.getElementById("extName").value.trim() || `${host}:${port}`,
          protocol: document.getElementById("extProto").value,
          host,
          port,
          username: document.getElementById("extUser").value.trim(),
          password: document.getElementById("extPass").value,
          syncToMagpie: document.getElementById("extSync").checked,
        },
      });
      document.getElementById("extName").value = "";
      document.getElementById("extPort").value = "";
      document.getElementById("extUser").value = "";
      document.getElementById("extPass").value = "";
      renderAll();
      showToast("已添加外部代理");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
      showToast(err.message);
    }
  }

  document.getElementById("btnAddExt").addEventListener("click", handleAddExternalProxy);

  document.getElementById("ruleAction").addEventListener("change", (ev) => {
    const showTarget = ev.target.value === "target";
    document.getElementById("ruleTarget").hidden = !showTarget;
  });

  async function handleAddRule() {
    const pattern = document.getElementById("rulePattern").value.trim();
    if (!pattern) {
      showToast("请先输入要匹配的域名或 IP 段");
      return;
    }
    const action = document.getElementById("ruleAction").value;
    const ruleTarget = action === "target" ? parseTargetKey(document.getElementById("ruleTarget").value) : null;
    if (action === "target" && !ruleTarget) { showToast("请先选择有效的目标出口"); return; }
    const nextRule = {
      name: document.getElementById("ruleName").value.trim() || pattern,
      type: document.getElementById("ruleType").value,
      pattern,
      action,
      target: ruleTarget,
      enabled: true,
    };
    const next = [nextRule, ...(state.config.rules || [])];
    document.getElementById("ruleName").value = "";
    document.getElementById("rulePattern").value = "";
    await saveRules(next);
  }

  document.getElementById("btnAddRule").addEventListener("click", handleAddRule);
  document.getElementById("rulePattern").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      handleAddRule();
    }
  });

  document.getElementById("btnSaveSettings").addEventListener("click", async () => {
    const ifaceVal = document.getElementById("setInterfaceSelect").value;
    const interfaceMode = ifaceVal === "__none__" ? "none" : (ifaceVal.startsWith("nic:") ? "manual" : "auto");
    const interfaceName = interfaceMode === "manual" ? ifaceVal.slice(4) : "";
    try {
      state = await api("api/settings", {
        method: "PUT",
        body: {
          proxyPort: Number(document.getElementById("setProxyPort").value),
          testUrl: document.getElementById("setTestUrl").value.trim(),
          mihomoPath: document.getElementById("setMihomoPath").value.trim(),
          syncNamedProxies: document.getElementById("setSyncNamed").checked,
          interfaceMode,
          interfaceName,
          mergeByExitIp: document.getElementById("setMergeByExitIp").checked,
          excludeRiskyNodes: document.getElementById("setExcludeRisky").checked,
          riskExcludeRules: document.getElementById("setRiskRules").value,
          probeTargets: probeTargetsDraft || undefined,
          autoFailoverMode: document.getElementById("setAutoFailoverMode").value,
        },
      });
      renderAll();
      showToast("设置已保存");
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btnRefreshLogs").addEventListener("click", () => loadState(true));

  async function loadState(notify = false) {
    try {
      state = await api("api/state");
      clearAuthRetryMarker();
      renderAll();
      if (notify) showToast("状态已刷新");
    } catch (err) {
      setError(`读取代理状态失败：${err.message}`);
    }
  }

  loadState(false);
})();
