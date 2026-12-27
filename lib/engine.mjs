// 代理引擎统一编排器：配置校验、事务式应用、实际出口核对、出口 IP/业务探测、流量监控、内核恢复及 Magpie 设置同步。
import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { LiteProxyServer, testExternalProxy } from "./lite-proxy.mjs";
import {
  applyToMagpieSettings,
  readMagpieProviders,
  readMagpieProxySummary,
  restoreMagpieSettings,
} from "./magpie-sync.mjs";
import { locateMihomoBinary, MAIN_GATEWAY_USER, MihomoRunner, targetKey, validateRuntimeConfig } from "./mihomo.mjs";
import { listNetworkInterfaces, resolveOutboundInterface } from "./network.mjs";
import { magpieConfigDir, pluginDataDir, readJsonFile, writeAtomic, writeJsonAtomic } from "./paths.mjs";
import {
  buildExitIpGroups,
  checkExitIpViaProxy,
  isInFailoverCooldown,
  probeUrlViaProxy,
  targetCountryKey,
} from "./probe.mjs";
import {
  configFilePath,
  DEFAULT_RISK_EXCLUDE_RULES,
  loadConfig,
  matchNodeRisk,
  newId,
  normalizeConfig,
  PROVIDER_RULE_PRESETS,
  saveConfig,
} from "./store.mjs";
import {
  deleteSubscriptionProxies,
  fetchSubscription,
  parseSubscriptionContent,
  saveSubscriptionProxies,
  subscriptionFilePath,
} from "./subscription.mjs";
import { TrafficMonitor } from "./traffic.mjs";

const MAX_RECOVERY_ATTEMPTS = 3;
const FAILOVER_TICK_MS = 60000;
const MAX_FAILOVER_LOG = 50;

function basicAuthHeader(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;
}

export class ProxyEngine {
  constructor(opts = {}) {
    this.configDir = opts.configDir || magpieConfigDir();
    this.optionOverrides = opts.options || {};
    this.config = null;
    this.mihomo = new MihomoRunner(this.configDir);
    this.lite = new LiteProxyServer();
    this.traffic = new TrafficMonitor(this.configDir);
    this.mode = "stopped";
    this.routeUsers = new Map();
    this.delays = {};
    this.exitChecks = {};
    this.serviceChecks = {};
    this.failoverLog = [];
    this.probeProgress = null;
    this.lastError = "";
    this.opLock = Promise.resolve();
    this.initialized = false;
    this.actualMainTarget = null;
    this.recovering = false;
    this.retryCount = 0;
    this._recoveryGeneration = 0;
    this._recoveryTimer = null;
    this._failoverTimer = null;
    this._failoverBusy = false;
    this._shuttingDown = false;
    this.mihomo.onUnexpectedExit = (err) => this._onUnexpectedExit(err);
  }

  _probeCachePath() {
    return join(pluginDataDir(this.configDir), "probe-cache.json");
  }

  async _loadProbeCache() {
    const raw = await readJsonFile(this._probeCachePath(), null);
    if (!raw || typeof raw !== "object") return;
    if (raw.exitChecks && typeof raw.exitChecks === "object") this.exitChecks = raw.exitChecks;
    if (raw.serviceChecks && typeof raw.serviceChecks === "object") this.serviceChecks = raw.serviceChecks;
    if (Array.isArray(raw.failoverLog)) this.failoverLog = raw.failoverLog.slice(0, MAX_FAILOVER_LOG);
  }

  async _saveProbeCache() {
    try {
      await writeJsonAtomic(this._probeCachePath(), {
        exitChecks: this.exitChecks,
        serviceChecks: this.serviceChecks,
        failoverLog: this.failoverLog.slice(0, MAX_FAILOVER_LOG),
      });
    } catch {
      // ignore transient disk errors
    }
  }

  _buildOutboundLabelMap() {
    const map = new Map();
    const plan = this.mihomo.plan;
    if (!plan) return map;
    map.set("DIRECT", "直连 (DIRECT)");
    map.set("REJECT", "拒绝 (REJECT)");
    map.set("MAGPIE_MAIN", "主分流入口");
    const extNames = new Map((this.config?.externalProxies || []).map((e) => [e.id, e.name]));
    for (const [internalName, target] of plan.targetsByInternal?.entries() || []) {
      if (target.kind === "node") map.set(internalName, target.nodeName);
      else if (target.kind === "external") map.set(internalName, extNames.get(target.id) || target.id);
      else if (target.kind === "ip-group") map.set(internalName, `同IP组 · ${target.ip}`);
    }
    return map;
  }

  _startTrafficMonitor() {
    if (this.mode !== "mihomo" || !this.mihomo.running || !this.mihomo.plan) return;
    this.traffic.start({
      apiPort: this.mihomo.plan.apiPort,
      secret: this.mihomo.plan.secret,
      outboundLabelMap: this._buildOutboundLabelMap(),
    });
  }

  _syncFailoverTimer() {
    if (this._failoverTimer) {
      clearInterval(this._failoverTimer);
      this._failoverTimer = null;
    }
    const mode = this.config?.autoFailoverMode || "off";
    if (this._shuttingDown || !this.config?.enabled || this.mode !== "mihomo" || mode === "off") return;
    this._failoverTimer = setInterval(() => {
      if (this._shuttingDown || this._failoverBusy || !this.config?.enabled || this.mode !== "mihomo") return;
      if (this.probeProgress?.running) return;
      this._failoverBusy = true;
      this.checkAndFailover({ autoSwitch: true })
        .catch(() => {})
        .finally(() => {
          this._failoverBusy = false;
        });
    }, FAILOVER_TICK_MS);
    this._failoverTimer.unref?.();
  }

  enqueue(fn) {
    const next = this.opLock.then(fn, fn);
    this.opLock = next.catch(() => {});
    return next;
  }

  async init() {
    if (this.initialized) return this.config;
    this.initialized = true;
    await Promise.all([this._loadProbeCache(), this.traffic.load()]);
    try {
      this.config = await loadConfig(this.configDir, this.optionOverrides);
    } catch (err) {
      this.config = null;
      this.lastError = err?.message || String(err);
      return null;
    }
    if (this.config.enabled) {
      try {
        await this.enqueue(() => this._activate(this.config));
      } catch (err) {
        this.lastError = err?.message || String(err);
      }
    }
    return this.config;
  }

  _requireConfig() {
    if (!this.config) throw new Error(this.lastError || "插件配置不可用，请先修复配置文件后重试。");
  }

  needsSubscriptionNode(config) {
    const isSubKind = (k) => k === "node" || k === "ip-group";
    if (isSubKind(config.mainTarget?.kind)) return true;
    for (const r of config.rules || []) {
      if (r.enabled && r.action === "target" && isSubKind(r.target?.kind)) return true;
    }
    for (const k of ["api", "plugin", "update", "sync"]) {
      const s = config.scopes?.[k];
      if (s?.mode === "target" && isSubKind(s.target?.kind)) return true;
    }
    if (config.syncNamedProxies !== false && (config.pinnedNodes || []).length > 0) return true;
    return false;
  }

  _cancelRecovery() {
    this._recoveryGeneration++;
    if (this._recoveryTimer) clearTimeout(this._recoveryTimer);
    this._recoveryTimer = null;
    this.recovering = false;
    this.retryCount = 0;
  }

  async stopRunners() {
    this._cancelRecovery();
    if (this._failoverTimer) {
      clearInterval(this._failoverTimer);
      this._failoverTimer = null;
    }
    await this.traffic.stop().catch(() => {});
    await Promise.all([this.mihomo.stop(), this.lite.stop()]);
    this.mode = "stopped";
    this.routeUsers = new Map();
    this.actualMainTarget = null;
  }

  async _syncActualState() {
    if (this.mode === "mihomo" && this.mihomo.running) {
      try {
        this.actualMainTarget = await this.mihomo.currentMainTarget();
      } catch {
        this.actualMainTarget = null;
      }
    } else if (this.mode === "lite" && this.lite.running) {
      this.actualMainTarget = this.config?.mainTarget ? { ...this.config.mainTarget } : null;
    } else {
      this.actualMainTarget = null;
    }
  }

  async _startRuntime(cfg) {
    const binary = await locateMihomoBinary(cfg.mihomoPath, this.configDir);
    const hasNodes = this.needsSubscriptionNode(cfg);
    const hasSubs = (cfg.subscriptions || []).length > 0;
    if (binary.path && (hasNodes || hasSubs || !this.optionOverrides.forceLite)) {
      await validateRuntimeConfig(cfg, { configDir: this.configDir, exitChecks: this.exitChecks });
      await this.lite.stop();
      const plan = await this.mihomo.start(cfg, {
        gatewayPassword: cfg.gatewayPassword,
        exitChecks: this.exitChecks,
      });
      this.mode = "mihomo";
      this.routeUsers = plan.routeUsers || new Map();
      this.actualMainTarget = await this.mihomo.currentMainTarget();
      this._startTrafficMonitor();
      this._syncFailoverTimer();
    } else if (hasNodes) {
      throw new Error(
        binary.error ||
          "当前配置引用了订阅节点，但未找到 mihomo 可执行文件。请在「设置」中指定 mihomo 路径，或将其放到插件 bin/ 目录。",
      );
    } else {
      await validateRuntimeConfig(cfg, { configDir: this.configDir, exitChecks: this.exitChecks });
      await this.traffic.stop().catch(() => {});
      await this.mihomo.stop();
      await this.lite.start(cfg);
      this.mode = "lite";
      this.routeUsers = new Map();
      this.actualMainTarget = cfg.mainTarget ? { ...cfg.mainTarget } : { kind: "direct" };
      this._syncFailoverTimer();
    }
    this.lastError = "";
  }

  _sameBackup(a, b) {
    return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  }

  async _publishActive(cfg) {
    const persisted = await readJsonFile(configFilePath(this.configDir), null);
    const needPasswordPersist =
      Boolean(cfg.gatewayPassword) &&
      (!persisted || typeof persisted !== "object" || persisted.gatewayPassword !== cfg.gatewayPassword);
    const result = await applyToMagpieSettings(
      cfg,
      {
        mainPort: cfg.proxyPort,
        gatewayPassword: this.mode === "mihomo" ? cfg.gatewayPassword : "",
        routeUsers: this.routeUsers,
      },
      this.configDir,
      async (nextBackup) => {
        if (needPasswordPersist || !this._sameBackup(this.config?.magpieBackup, nextBackup)) {
          this.config = { ...this.config, magpieBackup: nextBackup };
          await saveConfig(this.config, this.configDir);
        }
      },
    );
    if (needPasswordPersist || !this._sameBackup(this.config?.magpieBackup, result.backup)) {
      this.config = await saveConfig({ ...this.config, magpieBackup: result.backup }, this.configDir);
    }
    return result;
  }

  async _activate(cfg) {
    this._cancelRecovery();
    let published = false;
    let attemptBackup = cfg.magpieBackup;
    try {
      await this._startRuntime(cfg);
      this.config = cfg;
      const result = await this._publishActive(cfg);
      attemptBackup = result.backup;
      published = true;
      await this._syncActualState();
    } catch (err) {
      const message = err?.message || String(err);
      await this.stopRunners().catch(() => {});
      if (published) {
        try {
          await restoreMagpieSettings({ ...cfg, magpieBackup: attemptBackup || this.config?.magpieBackup }, this.configDir);
        } catch (rollbackErr) {
          this.lastError = `${message}；恢复 Magpie 原设置失败：${rollbackErr.message}`;
          throw new Error(this.lastError);
        }
      }
      this.lastError = message;
      throw err;
    }
  }

  async _rollback(previous, prevRaw, { published, attemptBackup }) {
    const errors = [];
    this._cancelRecovery();
    try {
      await this.stopRunners();
    } catch (err) {
      errors.push(`停止候选引擎失败：${err.message}`);
    }
    let runtimeRestored = false;
    if (previous.enabled) {
      this.config = previous;
      try {
        await this._startRuntime(previous);
        runtimeRestored = true;
      } catch (err) {
        errors.push(`恢复原引擎失败：${err.message}`);
        this.mode = "stopped";
        this.actualMainTarget = null;
      }
      if (runtimeRestored) {
        try {
          await applyToMagpieSettings(
            previous,
            {
              mainPort: previous.proxyPort,
              gatewayPassword: this.mode === "mihomo" ? previous.gatewayPassword : "",
              routeUsers: this.routeUsers,
            },
            this.configDir,
          );
        } catch (err) {
          errors.push(`重新发布原设置失败：${err.message}`);
        }
      }
    }
    if (published && (!previous.enabled || !runtimeRestored)) {
      try {
        await restoreMagpieSettings({ ...previous, magpieBackup: attemptBackup || previous.magpieBackup }, this.configDir);
      } catch (err) {
        errors.push(`恢复 Magpie 设置失败：${err.message}`);
      }
    }
    try {
      if (prevRaw == null) await rm(configFilePath(this.configDir), { force: true });
      else await writeAtomic(configFilePath(this.configDir), prevRaw);
      await saveConfig(previous, this.configDir);
    } catch (err) {
      errors.push(`写回原配置失败：${err.message}`);
    }
    this.config = previous;
    await this._syncActualState();
    if (errors.length) throw new Error(errors.join("；"));
  }

  async _replaceConfig(nextCfg) {
    const previous = this.config;
    this._requireConfig();
    if (this._shuttingDown) throw new Error("代理插件正在退出，已取消配置修改。");
    this._cancelRecovery();
    await validateRuntimeConfig(nextCfg, { configDir: this.configDir, exitChecks: this.exitChecks });
    const prevRaw = await readOptional(configFilePath(this.configDir));
    let published = false;
    let attemptBackup = nextCfg.magpieBackup;
    this.config = nextCfg;
    try {
      if (!nextCfg.enabled) {
        await this.stopRunners();
        await restoreMagpieSettings(nextCfg, this.configDir);
        this.config = await saveConfig({ ...nextCfg, magpieBackup: null }, this.configDir);
        this.lastError = "";
        return;
      }
      await this._startRuntime(nextCfg);
      this.config = nextCfg;
      await saveConfig(this.config, this.configDir);
      const result = await this._publishActive(this.config);
      attemptBackup = result.backup;
      published = true;
      await this._syncActualState();
      this.lastError = "";
    } catch (err) {
      const original = err;
      this.lastError = original?.message || String(original);
      try {
        await this._rollback(previous, prevRaw, { published, attemptBackup });
      } catch (rollbackErr) {
        this.lastError = `${this.lastError}；恢复原配置失败：${rollbackErr.message}`;
        throw new Error(this.lastError);
      }
      throw original;
    }
  }

  _onUnexpectedExit(err) {
    if (this._shuttingDown || !this.config?.enabled || this.mode !== "mihomo" || this.recovering) return;
    this.recovering = true;
    this.retryCount = 0;
    this.actualMainTarget = null;
    this.lastError = err?.message || "Mihomo 内核意外退出";
    this._scheduleRecovery(1, this._recoveryGeneration, 1000);
  }

  _scheduleRecovery(attempt, generation, delayMs) {
    const timer = setTimeout(() => {
      this._recoveryTimer = null;
      this.enqueue(async () => {
        if (generation !== this._recoveryGeneration || this._shuttingDown || !this.config?.enabled || this.mode !== "mihomo") return;
        this.retryCount = attempt;
        try {
          const plan = await this.mihomo.start(this.config, {
            gatewayPassword: this.config.gatewayPassword,
            exitChecks: this.exitChecks,
          });
          this.routeUsers = plan.routeUsers || new Map();
          this.actualMainTarget = await this.mihomo.currentMainTarget();
          this._startTrafficMonitor();
          this._syncFailoverTimer();
          try {
            await this._publishActive(this.config);
          } catch (err) {
            this.lastError = `内核已恢复，但同步代理设置失败：${err.message}`;
          }
          if (!this.lastError.includes("同步代理设置失败")) this.lastError = "";
          this.recovering = false;
          this.retryCount = 0;
          await this._syncActualState();
        } catch (err) {
          this.lastError = err?.message || String(err);
          if (attempt < MAX_RECOVERY_ATTEMPTS && generation === this._recoveryGeneration && !this._shuttingDown) {
            this._scheduleRecovery(attempt + 1, generation, 1000 * 2 ** attempt);
          } else {
            this.recovering = false;
          }
        }
      });
    }, delayMs);
    timer.unref?.();
    this._recoveryTimer = timer;
  }

  async toggle(enabled) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const nextCfg = normalizeConfig({ ...this.config, enabled: Boolean(enabled) });
      await this._replaceConfig(nextCfg);
      return this.getState();
    });
  }

  async selectMainTarget(target) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const previous = this.config;
      const nextCfg = normalizeConfig({ ...this.config, mainTarget: target });
      await validateRuntimeConfig(nextCfg, { configDir: this.configDir, exitChecks: this.exitChecks });
      if (!nextCfg.enabled) {
        this.config = await saveConfig(nextCfg, this.configDir);
        return this.getState();
      }
      if (this.mode === "mihomo" && this.mihomo.running) {
        this._cancelRecovery();
        let switched = false;
        try {
          switched = await this.mihomo.selectMainOutbound(nextCfg.mainTarget);
        } catch (err) {
          try {
            const actual = await this.mihomo.currentMainTarget();
            if (actual && targetKey(actual) !== targetKey(previous.mainTarget)) {
              await this.mihomo.selectMainOutbound(previous.mainTarget);
            }
          } catch {}
          if (!/未包含/.test(err?.message || "")) {
            this.lastError = err?.message || String(err);
            await this._syncActualState();
            throw err;
          }
        }
        if (switched) {
          const prevRaw = await readOptional(configFilePath(this.configDir));
          try {
            this.config = await saveConfig(nextCfg, this.configDir);
          } catch (err) {
            try { await this.mihomo.selectMainOutbound(previous.mainTarget); } catch {}
            try {
              if (prevRaw == null) await rm(configFilePath(this.configDir), { force: true });
              else await writeAtomic(configFilePath(this.configDir), prevRaw);
            } catch {}
            this.config = previous;
            await this._syncActualState();
            this.lastError = err?.message || String(err);
            throw err;
          }
          this.lastError = "";
          await this._syncActualState();
          return this.getState();
        }
      } else if (this.mode === "lite" && this.lite.running && !this.needsSubscriptionNode(nextCfg)) {
        const prevRaw = await readOptional(configFilePath(this.configDir));
        try {
          this.config = await saveConfig(nextCfg, this.configDir);
          this.lite.updateConfig(this.config);
        } catch (err) {
          this.config = previous;
          this.lite.updateConfig(previous);
          try {
            if (prevRaw == null) await rm(configFilePath(this.configDir), { force: true });
            else await writeAtomic(configFilePath(this.configDir), prevRaw);
          } catch {}
          throw err;
        }
        this.lastError = "";
        await this._syncActualState();
        return this.getState();
      }
      await this._replaceConfig(nextCfg);
      return this.getState();
    });
  }

  async updatePatch(patch) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const nextCfg = normalizeConfig({ ...this.config, ...patch });
      await this._replaceConfig(nextCfg);
      return this.getState();
    });
  }

  async addExternalProxy(input) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const id = input.id || newId("ext");
      const list = [...(this.config.externalProxies || [])];
      const existingIdx = list.findIndex((p) => p.id === id);
      const item = { ...input, id };
      if (existingIdx >= 0) list[existingIdx] = item;
      else list.push(item);
      const nextCfg = normalizeConfig({ ...this.config, externalProxies: list });
      if (nextCfg.externalProxies.length === this.config.externalProxies.length && existingIdx < 0) {
        throw new Error("外部代理参数无效，请检查主机地址与端口（1-65535）");
      }
      await this._replaceConfig(nextCfg);
      return this.getState();
    });
  }

  async removeExternalProxy(id) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const list = (this.config.externalProxies || []).filter((p) => p.id !== id);
      const nextCfg = normalizeConfig({ ...this.config, externalProxies: list });
      await this._replaceConfig(nextCfg);
      return this.getState();
    });
  }

  async importSubscription({ name, url, content, proxyUrl }) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      let parsed;
      let userInfo = null;
      const trimmedUrl = String(url || "").trim();
      const trimmedContent = String(content || "").trim();
      if (trimmedContent) {
        parsed = parseSubscriptionContent(trimmedContent);
      } else if (trimmedUrl) {
        const res = await fetchSubscription(trimmedUrl, { proxyUrl });
        parsed = { proxies: res.proxies, nodeNames: res.nodeNames };
        userInfo = res.userInfo;
      } else {
        throw new Error("请填写订阅链接，或直接粘贴 Clash YAML / 节点链接内容");
      }
      const subId = newId("sub");
      const sub = {
        id: subId,
        name: String(name || "").trim() || guessSubName(trimmedUrl) || `订阅 ${(this.config.subscriptions || []).length + 1}`,
        url: trimmedUrl,
        updatedAt: Date.now(),
        nodeNames: parsed.nodeNames,
        userInfo,
      };
      const subscriptions = [...(this.config.subscriptions || []), sub];
      let mainTarget = this.config.mainTarget;
      if (mainTarget?.kind === "direct" && parsed.nodeNames.length > 0) {
        mainTarget = { kind: "node", subId, nodeName: parsed.nodeNames[0] };
      }
      const nextCfg = normalizeConfig({ ...this.config, subscriptions, mainTarget });
      await saveSubscriptionProxies(subId, parsed.proxies, this.configDir);
      try {
        await this._replaceConfig(nextCfg);
      } catch (err) {
        await deleteSubscriptionProxies(subId, this.configDir).catch(() => {});
        throw err;
      }
      return { subscription: sub, state: await this.getState() };
    });
  }

  async refreshSubscription(subId, opts = {}) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const subs = [...(this.config.subscriptions || [])];
      const idx = subs.findIndex((s) => s.id === subId);
      if (idx < 0) throw new Error("找不到该订阅");
      const sub = subs[idx];
      if (!sub.url) throw new Error("该订阅为手动粘贴导入，没有远程链接可刷新");
      const res = await fetchSubscription(sub.url, { proxyUrl: opts.proxyUrl });
      subs[idx] = { ...sub, updatedAt: Date.now(), nodeNames: res.nodeNames, userInfo: res.userInfo || sub.userInfo };
      const nextCfg = normalizeConfig({ ...this.config, subscriptions: subs });
      const file = subscriptionFilePath(subId, this.configDir);
      const oldRaw = await readOptional(file);
      await saveSubscriptionProxies(subId, res.proxies, this.configDir);
      try {
        await this._replaceConfig(nextCfg);
      } catch (err) {
        try {
          if (oldRaw == null) await deleteSubscriptionProxies(subId, this.configDir);
          else await writeAtomic(file, oldRaw);
        } catch {}
        throw err;
      }
      return this.getState();
    });
  }

  async removeSubscription(subId) {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      const subscriptions = (this.config.subscriptions || []).filter((s) => s.id !== subId);
      const pinnedNodes = (this.config.pinnedNodes || []).filter((p) => p.subId !== subId);
      const nextCfg = normalizeConfig({ ...this.config, subscriptions, pinnedNodes });
      await this._replaceConfig(nextCfg);
      await deleteSubscriptionProxies(subId, this.configDir);
      return this.getState();
    });
  }

  async testTargetDelay(target) {
    await this.init();
    this._requireConfig();
    const key = targetKey(target);
    let result;
    if (target?.kind === "external") {
      const ext = (this.config.externalProxies || []).find((p) => p.id === target.id);
      if (!ext) throw new Error("找不到该外部代理");
      if (this.mode === "mihomo" && this.mihomo.running) result = await this.mihomo.testDelay(target, this.config.testUrl);
      else result = await testExternalProxy(ext, this.config.testUrl);
    } else if (target?.kind === "node") {
      if (!this.mihomo.running) {
        await this.enqueue(async () => {
          if (!this.mihomo.running) {
            const plan = await this.mihomo.start(this.config, {
              gatewayPassword: this.config.gatewayPassword,
              exitChecks: this.exitChecks,
            });
            this.routeUsers = plan.routeUsers || new Map();
          }
        });
      }
      result = await this.mihomo.testDelay(target, this.config.testUrl);
    } else {
      throw new Error("直连无需测速");
    }
    this.delays[key] = { ...result, testedAt: Date.now() };
    return { key, ...this.delays[key] };
  }

  async testSubscriptionDelays(subId) {
    await this.init();
    this._requireConfig();
    const sub = (this.config.subscriptions || []).find((s) => s.id === subId);
    if (!sub) throw new Error("找不到该订阅");
    if (!this.mihomo.running) {
      await this.enqueue(async () => {
        if (!this.mihomo.running) {
          const plan = await this.mihomo.start(this.config, {
            gatewayPassword: this.config.gatewayPassword,
            exitChecks: this.exitChecks,
          });
          this.routeUsers = plan.routeUsers || new Map();
        }
      });
    }
    const results = {};
    const names = [...(sub.nodeNames || [])];
    const concurrency = 6;
    let cursor = 0;
    const worker = async () => {
      while (cursor < names.length) {
        const nodeName = names[cursor++];
        const target = { kind: "node", subId, nodeName };
        const key = targetKey(target);
        const res = await this.mihomo.testDelay(target, this.config.testUrl, 4500);
        this.delays[key] = { ...res, testedAt: Date.now() };
        results[key] = this.delays[key];
      }
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, names.length) }, worker));
    return { results, delays: this.delays };
  }

  _probeAuthForTarget(target) {
    const plan = this.mihomo.plan;
    if (!plan?.probePort || !plan?.probePassword) return null;
    const internalName = plan.internalNames?.get(targetKey(target));
    if (!internalName) return null;
    return {
      port: plan.probePort,
      authHeader: basicAuthHeader(`p_${internalName}`, plan.probePassword),
    };
  }

  async _ensureMihomoForProbe() {
    if (this.mihomo.running && this.mihomo.plan?.probePort) return;
    await this.enqueue(async () => {
      if (!this.mihomo.running || !this.mihomo.plan?.probePort) {
        const plan = await this.mihomo.start(this.config, {
          gatewayPassword: this.config.gatewayPassword,
          exitChecks: this.exitChecks,
        });
        this.routeUsers = plan.routeUsers || new Map();
        if (this.mode === "mihomo") this._startTrafficMonitor();
      }
    });
  }

  async probeTarget(target, opts = {}) {
    await this.init();
    this._requireConfig();
    if (!target || (target.kind !== "node" && target.kind !== "external" && target.kind !== "ip-group")) {
      throw new Error("不支持探测该出口类型");
    }
    const checkExit = opts.checkExit !== false;
    const checkServices = opts.checkServices !== false;
    const key = targetKey(target);

    if (target.kind === "external") {
      const ext = (this.config.externalProxies || []).find((p) => p.id === target.id);
      if (!ext) throw new Error("找不到该外部代理");
      await this._ensureMihomoForProbe();
    } else {
      await this._ensureMihomoForProbe();
    }

    const probeAuth = this._probeAuthForTarget(target);
    if (!probeAuth) throw new Error("当前运行配置中未包含该节点的探测入口");

    const out = { key, exitIp: this.exitChecks[key] || null, services: this.serviceChecks[key] || {} };
    if (checkExit) {
      const exitRes = await checkExitIpViaProxy(probeAuth.port, probeAuth.authHeader);
      this.exitChecks[key] = exitRes;
      out.exitIp = exitRes;
    }
    if (checkServices) {
      const enabledProbes = (this.config.probeTargets || []).filter((p) => p.enabled !== false);
      const svcMap = { ...(this.serviceChecks[key] || {}) };
      for (const pt of enabledProbes) {
        svcMap[pt.id] = await probeUrlViaProxy(probeAuth.port, probeAuth.authHeader, pt.url, 6000);
      }
      this.serviceChecks[key] = svcMap;
      out.services = svcMap;
    }
    await this._saveProbeCache();
    return out;
  }

  async probeSubscription(subId, opts = {}) {
    await this.init();
    this._requireConfig();
    const sub = (this.config.subscriptions || []).find((s) => s.id === subId);
    if (!sub) throw new Error("找不到该订阅");
    if (this.probeProgress?.running) {
      return { running: true, progress: this.probeProgress, message: "已有探测任务正在进行中" };
    }

    const checkExits = opts.checkExits !== false;
    const checkServices = opts.checkServices !== false;
    const names = [...(sub.nodeNames || [])];
    const enabledProbes = checkServices
      ? (this.config.probeTargets || []).filter((p) => p.enabled !== false)
      : [];
    const totalSteps = 1 + (checkExits ? 1 : 0) + (enabledProbes.length > 0 ? 1 : 0);

    const prevGroupKeys = new Set(buildExitIpGroups(this.config, this.exitChecks).groups.map((g) => g.key));
    this.probeProgress = {
      running: true,
      subId,
      phase: "delay",
      step: 1,
      totalSteps,
      done: 0,
      total: names.length,
      percent: 0,
      text: `步骤 1/${totalSteps} · 延迟测速 (0/${names.length})`,
    };

    try {
      await this._ensureMihomoForProbe();

      // Stage 1: delay test
      const okNames = [];
      let delayDone = 0;
      let cursor = 0;
      const delayWorker = async () => {
        while (cursor < names.length) {
          const nodeName = names[cursor++];
          const target = { kind: "node", subId, nodeName };
          const key = targetKey(target);
          const res = await this.mihomo.testDelay(target, this.config.testUrl, 4500);
          this.delays[key] = { ...res, testedAt: Date.now() };
          if (res.ok) okNames.push(nodeName);
          delayDone++;
          this.probeProgress = {
            ...this.probeProgress,
            done: delayDone,
            total: names.length,
            percent: Math.min(30, Math.round((delayDone / Math.max(1, names.length)) * 30)),
            text: `步骤 1/${totalSteps} · 延迟测速 (${delayDone}/${names.length}) · 可用 ${okNames.length}`,
          };
        }
      };
      await Promise.all(Array.from({ length: Math.min(8, names.length) }, delayWorker));

      // Stage 2: exit IP probe
      if (checkExits && okNames.length > 0) {
        let exitDone = 0;
        let exitOk = 0;
        cursor = 0;
        this.probeProgress = {
          ...this.probeProgress,
          phase: "exit",
          step: 2,
          done: 0,
          total: okNames.length,
          text: `步骤 2/${totalSteps} · 核验出口 IP (0/${okNames.length})`,
        };
        const exitWorker = async () => {
          while (cursor < okNames.length) {
            const nodeName = okNames[cursor++];
            const target = { kind: "node", subId, nodeName };
            const key = targetKey(target);
            const auth = this._probeAuthForTarget(target);
            if (auth) {
              try {
                this.exitChecks[key] = await checkExitIpViaProxy(auth.port, auth.authHeader);
                exitOk++;
              } catch {
                // keep previous or empty
              }
            }
            exitDone++;
            this.probeProgress = {
              ...this.probeProgress,
              done: exitDone,
              total: okNames.length,
              percent: Math.min(65, 30 + Math.round((exitDone / Math.max(1, okNames.length)) * 35)),
              text: `步骤 2/${totalSteps} · 核验出口 IP (${exitDone}/${okNames.length}) · 已验 ${exitOk}`,
            };
          }
        };
        await Promise.all(Array.from({ length: Math.min(6, okNames.length) }, exitWorker));
      }

      // Stage 3: service reachability probe
      if (enabledProbes.length > 0 && okNames.length > 0) {
        const stepNo = checkExits ? 3 : 2;
        const tasks = [];
        for (const nodeName of okNames) {
          for (const pt of enabledProbes) tasks.push({ nodeName, probe: pt });
        }
        let svcDone = 0;
        cursor = 0;
        this.probeProgress = {
          ...this.probeProgress,
          phase: "service",
          step: stepNo,
          done: 0,
          total: tasks.length,
          text: `步骤 ${stepNo}/${totalSteps} · 业务连通探测 (0/${tasks.length})`,
        };
        const svcWorker = async () => {
          while (cursor < tasks.length) {
            const { nodeName, probe } = tasks[cursor++];
            const target = { kind: "node", subId, nodeName };
            const key = targetKey(target);
            const auth = this._probeAuthForTarget(target);
            if (auth) {
              const res = await probeUrlViaProxy(auth.port, auth.authHeader, probe.url, 5500);
              if (!this.serviceChecks[key]) this.serviceChecks[key] = {};
              this.serviceChecks[key][probe.id] = res;
            }
            svcDone++;
            this.probeProgress = {
              ...this.probeProgress,
              done: svcDone,
              total: tasks.length,
              percent: Math.min(98, 65 + Math.round((svcDone / Math.max(1, tasks.length)) * 33)),
              text: `步骤 ${stepNo}/${totalSteps} · 业务连通探测 (${svcDone}/${tasks.length})`,
            };
          }
        };
        await Promise.all(Array.from({ length: Math.min(8, tasks.length) }, svcWorker));
      }

      await this._saveProbeCache();

      // Reload runtime if mergeByExitIp produced new/changed IP groups while active
      if (this.config.enabled && this.mode === "mihomo" && this.mihomo.running && this.config.mergeByExitIp !== false) {
        const nextGroups = buildExitIpGroups(this.config, this.exitChecks).groups;
        const changed = nextGroups.length !== prevGroupKeys.size || nextGroups.some((g) => !prevGroupKeys.has(g.key));
        if (changed) {
          await this.enqueue(async () => {
            if (!this.config.enabled || this.mode !== "mihomo") return;
            try {
              const plan = await this.mihomo.start(this.config, {
                gatewayPassword: this.config.gatewayPassword,
                exitChecks: this.exitChecks,
              });
              this.routeUsers = plan.routeUsers || new Map();
              this.actualMainTarget = await this.mihomo.currentMainTarget();
              this._startTrafficMonitor();
            } catch (err) {
              this.lastError = `更新同 IP 合并组失败：${err?.message || err}`;
            }
          });
        }
      }

      return { state: await this.getState() };
    } finally {
      this.probeProgress = null;
    }
  }

  async checkAndFailover({ autoSwitch = false } = {}) {
    await this.init();
    this._requireConfig();
    if (!this.config.enabled || this.mode !== "mihomo" || !this.mihomo.running) {
      return { checked: false, switched: false, message: "Mihomo 核心未运行" };
    }
    const curTarget = this.actualMainTarget || this.config.mainTarget;
    if (!curTarget || curTarget.kind === "direct") {
      return { checked: false, switched: false, message: "当前主出口为直连，无需故障转移" };
    }
    const enabledProbes = (this.config.probeTargets || []).filter((p) => p.enabled !== false);
    if (enabledProbes.length === 0) {
      return { checked: false, switched: false, message: "未启用任何业务探测目标" };
    }
    const curKey = targetKey(curTarget);
    const curAuth = this._probeAuthForTarget(curTarget);
    if (!curAuth) {
      return { checked: false, switched: false, message: "无法获取当前主出口探测通道" };
    }

    let failedReason = "";
    const curSvcs = { ...(this.serviceChecks[curKey] || {}) };
    for (const pt of enabledProbes) {
      const res = await probeUrlViaProxy(curAuth.port, curAuth.authHeader, pt.url, 6000);
      curSvcs[pt.id] = res;
      if (!res.ok) {
        failedReason = `${pt.name}: ${res.err || "不可达"}`;
        break;
      }
    }
    this.serviceChecks[curKey] = curSvcs;
    await this._saveProbeCache();

    if (!failedReason) {
      return { checked: true, ok: true, switched: false, message: "当前主出口业务探测全部通过" };
    }
    if (!autoSwitch) {
      return { checked: true, ok: false, switched: false, message: `当前主出口业务异常（${failedReason}）` };
    }

    const mode = this.config.autoFailoverMode === "any" ? "any" : this.config.autoFailoverMode === "same-region" ? "same-region" : "off";
    if (mode === "same-region" || mode === "any") {
      if (isInFailoverCooldown(this.failoverLog)) {
        return { checked: true, ok: false, switched: false, message: `探测失败（${failedReason}），但处于冷却期内，跳过自动切换` };
      }
    }

    const excludeRisky = this.config.excludeRiskyNodes !== false;
    const riskRules = Array.isArray(this.config.riskExcludeRules) ? this.config.riskExcludeRules : DEFAULT_RISK_EXCLUDE_RULES;
    const curName = curTarget.nodeName || curTarget.ip || curTarget.id || "";
    const curCountry = targetCountryKey(curName, this.exitChecks[curKey]);

    const candidates = [];
    for (const sub of this.config.subscriptions || []) {
      for (const nodeName of sub.nodeNames || []) {
        const cand = { kind: "node", subId: sub.id, nodeName };
        const key = targetKey(cand);
        if (key === curKey) continue;
        const delay = this.delays[key];
        if (delay && delay.ok === false) continue;
        const ex = this.exitChecks[key] || null;
        if (excludeRisky && matchNodeRisk(nodeName, ex, riskRules).risky) continue;
        if (mode === "same-region" && curCountry && targetCountryKey(nodeName, ex) !== curCountry) continue;
        candidates.push({ target: cand, key, name: nodeName, delay: delay?.ok ? delay.delay : 999999 });
      }
    }
    candidates.sort((a, b) => a.delay - b.delay);

    let chosen = null;
    for (const cand of candidates.slice(0, 12)) {
      const auth = this._probeAuthForTarget(cand.target);
      if (!auth) continue;
      let allOk = true;
      const svcs = { ...(this.serviceChecks[cand.key] || {}) };
      for (const pt of enabledProbes) {
        const res = await probeUrlViaProxy(auth.port, auth.authHeader, pt.url, 5000);
        svcs[pt.id] = res;
        if (!res.ok) {
          allOk = false;
          break;
        }
      }
      this.serviceChecks[cand.key] = svcs;
      if (allOk) {
        chosen = cand;
        break;
      }
    }

    if (!chosen) {
      await this._saveProbeCache();
      return { checked: true, ok: false, switched: false, message: `当前出口异常（${failedReason}），未找到可用的健康替代节点` };
    }

    await this.selectMainTarget(chosen.target);
    const entry = {
      at: new Date().toISOString(),
      from: curName || curKey,
      to: chosen.name,
      reason: failedReason,
      auto: true,
    };
    this.failoverLog = [entry, ...this.failoverLog].slice(0, MAX_FAILOVER_LOG);
    await this._saveProbeCache();
    return {
      checked: true,
      ok: true,
      switched: true,
      entry,
      message: `已自动故障转移：${entry.from} → ${entry.to}（${failedReason}）`,
      state: await this.getState(),
    };
  }

  async getTraffic() {
    await this.init();
    if (this.mode === "mihomo" && this.mihomo.running) {
      await this.traffic.pollOnce();
    }
    return {
      running: this.mode === "mihomo" && this.mihomo.running,
      traffic: this.traffic.getSnapshot(),
      probeProgress: this.probeProgress,
    };
  }

  async resetTraffic() {
    await this.init();
    return { traffic: await this.traffic.reset() };
  }

  async testConnectivity() {
    await this.init();
    this._requireConfig();
    if (!this.config.enabled || this.mode === "stopped") return { ok: false, error: "代理总开关尚未开启" };
    const isMihomo = this.mode === "mihomo";
    return testExternalProxy(
      {
        protocol: "http",
        host: "127.0.0.1",
        port: this.config.proxyPort,
        username: isMihomo ? MAIN_GATEWAY_USER : "",
        password: isMihomo ? (this.config.gatewayPassword || "") : "",
      },
      this.config.testUrl,
      5000,
    );
  }

  async restoreMagpie() {
    return this.enqueue(async () => {
      await this.init();
      this._requireConfig();
      await this._replaceConfig(normalizeConfig({ ...this.config, enabled: false }));
      return this.getState();
    });
  }

  async getState() {
    await this.init();
    const cfg = this.config || normalizeConfig(null);
    const [binary, magpie, providers] = await Promise.all([
      locateMihomoBinary(cfg.mihomoPath, this.configDir),
      readMagpieProxySummary(this.configDir),
      readMagpieProviders(this.configDir),
    ]);
    if (this.mode === "mihomo" && this.mihomo.running) {
      try {
        this.actualMainTarget = await this.mihomo.currentMainTarget();
      } catch {
        this.actualMainTarget = null;
      }
    }
    const running = this.mode === "mihomo" ? this.mihomo.running : this.mode === "lite" ? this.lite.running : false;
    const targetSynced = !running || !this.actualMainTarget ? null : targetKey(this.actualMainTarget) === targetKey(cfg.mainTarget);
    const { groups: exitIpGroups } = buildExitIpGroups(cfg, this.exitChecks);
    const interfaces = listNetworkInterfaces();
    const effectiveInterface = resolveOutboundInterface(cfg);
    return {
      config: cfg,
      runtime: {
        mode: this.mode,
        running,
        pid: this.mode === "mihomo" ? this.mihomo.pid : null,
        listenUrl: this.mode !== "stopped" ? `http://127.0.0.1:${cfg.proxyPort}` : "",
        dedicatedPorts: {},
        routeUsers: Object.fromEntries(this.routeUsers.entries()),
        interfaceName: this.mode === "mihomo" ? (this.mihomo.plan?.interfaceName || "") : "",
        liteStats: this.lite.stats,
        actualMainTarget: this.actualMainTarget,
        targetSynced,
        recovering: this.recovering,
        retryCount: this.retryCount,
        lastError: this.lastError || this.mihomo.lastError || "",
        logs: this.mihomo.logs.slice(-30),
      },
      network: {
        interfaces,
        effectiveInterface,
      },
      mihomo: {
        available: Boolean(binary.path),
        path: binary.path || "",
        source: binary.source,
        error: binary.error || "",
      },
      magpie,
      providers,
      presets: PROVIDER_RULE_PRESETS,
      delays: this.delays,
      exitChecks: this.exitChecks,
      serviceChecks: this.serviceChecks,
      exitIpGroups,
      probeProgress: this.probeProgress,
      failoverLog: this.failoverLog.slice(0, 30),
      traffic: this.traffic.getSnapshot(),
    };
  }

  async shutdown() {
    this._shuttingDown = true;
    await this.stopRunners();
  }
}

async function readOptional(file) {
  try {
    return await readFile(file, "utf8");
  } catch (err) {
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

function guessSubName(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}
