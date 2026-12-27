// Mihomo `/connections` WebSocket 实时流量监控与持久化（零依赖）。

import { join } from "node:path";
import { magpieConfigDir, pluginDataDir, readJsonFile, writeJsonAtomic } from "./paths.mjs";

const RECONNECT_DELAYS_MS = [1000, 2000, 5000, 10000];
const DISK_THROTTLE_MS = 15000;
const MAX_RECENT_CONNS = 100;

export function trafficFilePath(configDir = magpieConfigDir()) {
  return join(pluginDataDir(configDir), "traffic.json");
}

export function createEmptyTrafficState() {
  return {
    updatedAt: null,
    totalUpload: 0,
    totalDownload: 0,
    upSpeed: 0,
    downSpeed: 0,
    activeConns: 0,
    byOutbound: {},
    recentConnections: [],
  };
}

function resolveOutboundInfo(chains, outboundLabelMap) {
  const list = Array.isArray(chains) ? chains : [];
  for (const ch of list) {
    if (typeof ch !== "string" || !ch) continue;
    if (ch === "MAGPIE_MAIN") continue;
    if (outboundLabelMap && outboundLabelMap.has(ch)) {
      return { id: ch, label: outboundLabelMap.get(ch) };
    }
  }
  for (const ch of list) {
    if (typeof ch === "string" && ch) {
      const label = outboundLabelMap?.get(ch) || ch;
      return { id: ch, label };
    }
  }
  return { id: "DIRECT", label: "DIRECT" };
}

/**
 * 将一帧 `/connections` 快照合入内存流量状态（纯函数，便于单元测试）。
 * 返回 { changed, activeCount }。
 */
export function ingestConnectionsSnapshot(state, payload, seenConnBytes = new Map(), outboundLabelMap = null, nowMs = Date.now()) {
  const conns = Array.isArray(payload?.connections) ? payload.connections : [];
  const nowIso = new Date(nowMs).toISOString();
  const prevActiveIds = new Set(seenConnBytes.keys());
  const activeIds = new Set();
  const prevUpSpeed = Number(state.upSpeed) || 0;
  const prevDownSpeed = Number(state.downSpeed) || 0;

  let totalUpSpeed = 0;
  let totalDownSpeed = 0;
  let frameDeltaUp = 0;
  let frameDeltaDown = 0;

  if (!state.byOutbound || typeof state.byOutbound !== "object") state.byOutbound = {};
  for (const rec of Object.values(state.byOutbound)) {
    if (rec && typeof rec === "object") {
      rec.activeConns = 0;
      rec.upSpeed = 0;
      rec.downSpeed = 0;
    }
  }

  const activeRows = [];
  for (const c of conns) {
    const cid = String(c?.id || "");
    if (!cid) continue;
    activeIds.add(cid);

    const up = Number(c.upload) || 0;
    const down = Number(c.download) || 0;
    const prev = seenConnBytes.get(cid);
    const dUp = prev ? (up >= prev.upload ? up - prev.upload : up) : up;
    const dDown = prev ? (down >= prev.download ? down - prev.download : down) : down;
    frameDeltaUp += dUp;
    frameDeltaDown += dDown;

    let upSpeed = prev?.upSpeed || 0;
    let downSpeed = prev?.downSpeed || 0;
    let speedTs = prev?.ts || nowMs;
    if (!prev) {
      upSpeed = 0;
      downSpeed = 0;
      speedTs = nowMs;
    } else if (dUp > 0 || dDown > 0) {
      const dtSec = Math.max(0.5, (nowMs - prev.ts) / 1000);
      upSpeed = Math.round(dUp / dtSec);
      downSpeed = Math.round(dDown / dtSec);
      speedTs = nowMs;
    } else if (nowMs - prev.ts >= 900) {
      upSpeed = 0;
      downSpeed = 0;
      speedTs = nowMs;
    }

    totalUpSpeed += upSpeed;
    totalDownSpeed += downSpeed;
    seenConnBytes.set(cid, { upload: up, download: down, ts: speedTs, upSpeed, downSpeed });

    state.totalUpload = (Number(state.totalUpload) || 0) + dUp;
    state.totalDownload = (Number(state.totalDownload) || 0) + dDown;

    const meta = c.metadata || {};
    const host = String(meta.host || meta.destinationIP || meta.remoteDestination || "-");
    const rule = [c.rule, c.rulePayload].filter(Boolean).join(":");
    const ob = resolveOutboundInfo(c.chains, outboundLabelMap);
    const chainText = (Array.isArray(c.chains) ? c.chains : [])
      .map((ch) => outboundLabelMap?.get(ch) || ch)
      .filter(Boolean)
      .join(" → ");

    if (!state.byOutbound[ob.id]) {
      state.byOutbound[ob.id] = {
        id: ob.id,
        name: ob.label,
        upload: 0,
        download: 0,
        upSpeed: 0,
        downSpeed: 0,
        activeConns: 0,
        lastHost: "",
        lastSeenAt: nowIso,
      };
    }
    const oRec = state.byOutbound[ob.id];
    oRec.name = ob.label;
    oRec.upload = (Number(oRec.upload) || 0) + dUp;
    oRec.download = (Number(oRec.download) || 0) + dDown;
    oRec.upSpeed = (Number(oRec.upSpeed) || 0) + upSpeed;
    oRec.downSpeed = (Number(oRec.downSpeed) || 0) + downSpeed;
    oRec.activeConns = (Number(oRec.activeConns) || 0) + 1;
    if (host && host !== "-") oRec.lastHost = host;
    if (dUp > 0 || dDown > 0 || !prev) oRec.lastSeenAt = nowIso;

    activeRows.push({
      id: cid.slice(0, 8),
      fullId: cid,
      host,
      outbound: ob.label,
      chain: chainText || ob.label,
      rule: rule || "-",
      upload: up,
      download: down,
      upSpeed,
      downSpeed,
      active: true,
      start: c.start || nowIso,
    });
  }

  for (const k of [...seenConnBytes.keys()]) {
    if (!activeIds.has(k)) seenConnBytes.delete(k);
  }

  let connsChanged = activeIds.size !== prevActiveIds.size;
  if (!connsChanged) {
    for (const id of activeIds) {
      if (!prevActiveIds.has(id)) {
        connsChanged = true;
        break;
      }
    }
  }

  const speedDropped = (prevUpSpeed > 0 || prevDownSpeed > 0) && totalUpSpeed === 0 && totalDownSpeed === 0;
  const changed = frameDeltaUp > 0 || frameDeltaDown > 0 || connsChanged || speedDropped;

  state.upSpeed = totalUpSpeed;
  state.downSpeed = totalDownSpeed;
  state.activeConns = activeIds.size;

  if (changed || !state.updatedAt) {
    const historyMap = new Map();
    for (const old of Array.isArray(state.recentConnections) ? state.recentConnections : []) {
      if (!old || (!old.fullId && !old.id)) continue;
      historyMap.set(old.fullId || old.id, {
        ...old,
        upSpeed: 0,
        downSpeed: 0,
        active: false,
      });
    }
    for (const row of activeRows) {
      historyMap.set(row.fullId || row.id, row);
    }
    const merged = [...historyMap.values()].sort((a, b) => {
      if (a.active !== b.active) return a.active ? -1 : 1;
      return String(b.start || "").localeCompare(String(a.start || ""));
    });
    state.recentConnections = merged.slice(0, MAX_RECENT_CONNS);
    state.updatedAt = nowIso;
  }

  return { changed, activeCount: activeIds.size };
}

export class TrafficMonitor {
  constructor(configDir = magpieConfigDir()) {
    this.configDir = configDir;
    this.state = createEmptyTrafficState();
    this.seenConnBytes = new Map();
    this.outboundLabelMap = new Map();
    this.active = false;
    this.ws = null;
    this.targetKey = "";
    this.apiPort = 0;
    this.secret = "";
    this.reconnectTimer = null;
    this.reconnectAttempt = 0;
    this.diskDirty = false;
    this.lastDiskSaveAt = 0;
    this.loaded = false;
  }

  async load() {
    if (this.loaded) return this.state;
    this.loaded = true;
    const raw = await readJsonFile(trafficFilePath(this.configDir), null);
    if (raw && typeof raw === "object") {
      this.state = {
        updatedAt: raw.updatedAt || null,
        totalUpload: Number(raw.totalUpload) || 0,
        totalDownload: Number(raw.totalDownload) || 0,
        upSpeed: 0,
        downSpeed: 0,
        activeConns: 0,
        byOutbound: raw.byOutbound && typeof raw.byOutbound === "object" ? raw.byOutbound : {},
        recentConnections: Array.isArray(raw.recentConnections)
          ? raw.recentConnections.map((c) => ({ ...c, active: false, upSpeed: 0, downSpeed: 0 }))
          : [],
      };
    }
    return this.state;
  }

  async save(force = false) {
    if (!this.diskDirty && !force) return;
    if (!force && Date.now() - this.lastDiskSaveAt < DISK_THROTTLE_MS) return;
    this.diskDirty = false;
    this.lastDiskSaveAt = Date.now();
    try {
      await writeJsonAtomic(trafficFilePath(this.configDir), this.state);
    } catch {
      // ignore transient disk errors
    }
  }

  start({ apiPort, secret = "", outboundLabelMap = new Map() }) {
    this.apiPort = apiPort || 0;
    this.secret = secret || "";
    this.outboundLabelMap = outboundLabelMap instanceof Map ? outboundLabelMap : new Map();
    if (!this.apiPort) return false;

    this.active = true;
    const key = `${this.apiPort}:${this.secret}`;
    if (typeof WebSocket !== "function") return false;
    if (this.ws && this.targetKey === key && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return true;
    }
    this._connect(key);
    return true;
  }

  _connect(key) {
    this._closeSocket();
    this.targetKey = key;
    const url = `ws://127.0.0.1:${this.apiPort}/connections${this.secret ? `?token=${encodeURIComponent(this.secret)}` : ""}`;
    let sock;
    try {
      sock = new WebSocket(url);
    } catch {
      this._scheduleReconnect();
      return;
    }
    this.ws = sock;
    sock.onopen = () => {
      if (this.ws !== sock) return;
      this.reconnectAttempt = 0;
    };
    sock.onmessage = (ev) => {
      if (this.ws !== sock || !this.active) return;
      this.reconnectAttempt = 0;
      let payload;
      try {
        payload = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
      } catch {
        return;
      }
      const { changed } = ingestConnectionsSnapshot(this.state, payload, this.seenConnBytes, this.outboundLabelMap);
      if (changed) {
        this.diskDirty = true;
        this.save(false).catch(() => {});
      }
    };
    sock.onerror = () => {};
    sock.onclose = () => {
      if (this.ws !== sock) return;
      this.ws = null;
      if (this.active) this._scheduleReconnect();
    };
  }

  _scheduleReconnect() {
    if (!this.active || this.reconnectTimer) return;
    const delay = RECONNECT_DELAYS_MS[Math.min(this.reconnectAttempt, RECONNECT_DELAYS_MS.length - 1)];
    this.reconnectAttempt++;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.active && this.apiPort) this._connect(`${this.apiPort}:${this.secret}`);
    }, delay);
    this.reconnectTimer.unref?.();
  }

  _closeSocket() {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      try {
        sock.onopen = null;
        sock.onmessage = null;
        sock.onerror = null;
        sock.onclose = null;
        sock.close();
      } catch {}
    }
  }

  /**
   * 按需 REST 拉取一次快照（WebSocket 不可用或未连接时作为兜底）。
   */
  async pollOnce() {
    if (!this.apiPort) return this.getSnapshot();
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return this.getSnapshot();
    try {
      const resp = await fetch(`http://127.0.0.1:${this.apiPort}/connections`, {
        headers: this.secret ? { authorization: `Bearer ${this.secret}` } : {},
        signal: AbortSignal.timeout(2500),
      });
      if (!resp.ok) return this.getSnapshot();
      const payload = await resp.json();
      const { changed } = ingestConnectionsSnapshot(this.state, payload, this.seenConnBytes, this.outboundLabelMap);
      if (changed) {
        this.diskDirty = true;
        await this.save(false);
      }
    } catch {
      // ignore poll failure
    }
    return this.getSnapshot();
  }

  getSnapshot() {
    return {
      updatedAt: this.state.updatedAt,
      totalUpload: Number(this.state.totalUpload) || 0,
      totalDownload: Number(this.state.totalDownload) || 0,
      upSpeed: Number(this.state.upSpeed) || 0,
      downSpeed: Number(this.state.downSpeed) || 0,
      activeConns: Number(this.state.activeConns) || 0,
      byOutbound: Object.values(this.state.byOutbound || {})
        .sort((a, b) => (Number(b.upload) + Number(b.download)) - (Number(a.upload) + Number(a.download)))
        .slice(0, 50),
      recentConnections: (this.state.recentConnections || []).slice(0, MAX_RECENT_CONNS),
    };
  }

  async reset() {
    this.seenConnBytes.clear();
    this.state = createEmptyTrafficState();
    this.state.updatedAt = new Date().toISOString();
    this.diskDirty = true;
    await this.save(true);
    return this.getSnapshot();
  }

  async stop() {
    this.active = false;
    this.targetKey = "";
    this.reconnectAttempt = 0;
    this._closeSocket();

    let hadActive = this.state.upSpeed > 0 || this.state.downSpeed > 0 || this.state.activeConns > 0;
    this.state.upSpeed = 0;
    this.state.downSpeed = 0;
    this.state.activeConns = 0;
    for (const rec of Object.values(this.state.byOutbound || {})) {
      if (rec && (rec.activeConns > 0 || rec.upSpeed > 0 || rec.downSpeed > 0)) {
        hadActive = true;
        rec.activeConns = 0;
        rec.upSpeed = 0;
        rec.downSpeed = 0;
      }
    }
    for (const c of this.state.recentConnections || []) {
      if (c && (c.active || c.upSpeed > 0 || c.downSpeed > 0)) {
        hadActive = true;
        c.active = false;
        c.upSpeed = 0;
        c.downSpeed = 0;
      }
    }
    if (hadActive) this.diskDirty = true;
    await this.save(this.diskDirty);
  }
}
