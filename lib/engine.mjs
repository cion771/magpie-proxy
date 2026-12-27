// 代理引擎统一编排器：配置校验、事务式应用、实际出口核对、内核恢复及 Magpie 设置同步。
import { readFile, rm } from "node:fs/promises";
import { LiteProxyServer, testExternalProxy } from "./lite-proxy.mjs";
import {
  applyToMagpieSettings,
  readMagpieProviders,
  readMagpieProxySummary,
  restoreMagpieSettings,
} from "./magpie-sync.mjs";
import { locateMihomoBinary, MihomoRunner, targetKey, validateRuntimeConfig } from "./mihomo.mjs";
import { magpieConfigDir, writeAtomic } from "./paths.mjs";
import { configFilePath, loadConfig, newId, normalizeConfig, PROVIDER_RULE_PRESETS, saveConfig } from "./store.mjs";
import {
  deleteSubscriptionProxies,
  fetchSubscription,
  parseSubscriptionContent,
  saveSubscriptionProxies,
  subscriptionFilePath,
} from "./subscription.mjs";

const MAX_RECOVERY_ATTEMPTS = 3;

export class ProxyEngine {
  constructor(opts = {}) {
    this.configDir = opts.configDir || magpieConfigDir();
    this.optionOverrides = opts.options || {};
    this.config = null;
    this.mihomo = new MihomoRunner(this.configDir);
    this.lite = new LiteProxyServer();
    this.mode = "stopped";
    this.dedicatedPorts = new Map();
    this.delays = {};
    this.lastError = "";
    this.opLock = Promise.resolve();
    this.initialized = false;
    this.actualMainTarget = null;
    this.recovering = false;
    this.retryCount = 0;
    this._recoveryGeneration = 0;
    this._recoveryTimer = null;
    this._shuttingDown = false;
    this.mihomo.onUnexpectedExit = (err) => this._onUnexpectedExit(err);
  }

  enqueue(fn) {
    const next = this.opLock.then(fn, fn);
    this.opLock = next.catch(() => {});
    return next;
  }

  async init() {
    if (this.initialized) return this.config;
    this.initialized = true;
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
    if (config.mainTarget?.kind === "node") return true;
    for (const r of config.rules || []) {
      if (r.enabled && r.action === "target" && r.target?.kind === "node") return true;
    }
    for (const k of ["api", "plugin", "update", "sync"]) {
      const s = config.scopes?.[k];
      if (s?.mode === "target" && s.target?.kind === "node") return true;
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
    await Promise.all([this.mihomo.stop(), this.lite.stop()]);
    this.mode = "stopped";
    this.dedicatedPorts = new Map();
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

  async _startRuntime(cfg, preferredPorts = this.dedicatedPorts) {
    const binary = await locateMihomoBinary(cfg.mihomoPath, this.configDir);
    const hasNodes = this.needsSubscriptionNode(cfg);
    const hasSubs = (cfg.subscriptions || []).length > 0;
    if (binary.path && (hasNodes || hasSubs || !this.optionOverrides.forceLite)) {
      await validateRuntimeConfig(cfg, { configDir: this.configDir });
      await this.lite.stop();
      const plan = await this.mihomo.start(cfg, { preferredPorts });
      this.mode = "mihomo";
      this.dedicatedPorts = plan.dedicatedPorts;
      this.actualMainTarget = await this.mihomo.currentMainTarget();
    } else if (hasNodes) {
      throw new Error(
        binary.error ||
          "当前配置引用了订阅节点，但未找到 mihomo 可执行文件。请在「设置」中指定 mihomo 路径，或将其放到插件 bin/ 目录。",
      );
    } else {
      await validateRuntimeConfig(cfg, { configDir: this.configDir });
      await this.mihomo.stop();
      await this.lite.start(cfg);
      this.mode = "lite";
      this.dedicatedPorts = new Map();
      this.actualMainTarget = cfg.mainTarget ? { ...cfg.mainTarget } : { kind: "direct" };
    }
    this.lastError = "";
  }

  _sameBackup(a, b) {
    return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  }

  async _publishActive(cfg) {
    const result = await applyToMagpieSettings(
      cfg,
      { mainPort: cfg.proxyPort, dedicatedPorts: this.dedicatedPorts },
      this.configDir,
      async (nextBackup) => {
        if (!this._sameBackup(this.config?.magpieBackup, nextBackup)) {
          this.config = { ...this.config, magpieBackup: nextBackup };
          await saveConfig(this.config, this.configDir);
        }
      },
    );
    if (!this._sameBackup(this.config?.magpieBackup, result.backup)) {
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

  async _rollback(previous, prevRaw, { published, attemptBackup, previousPorts }) {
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
        await this._startRuntime(previous, previousPorts);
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
            { mainPort: previous.proxyPort, dedicatedPorts: this.dedicatedPorts },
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
    await validateRuntimeConfig(nextCfg, { configDir: this.configDir });
    const prevRaw = await readOptional(configFilePath(this.configDir));
    const previousPorts = new Map(this.dedicatedPorts);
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
        await this._rollback(previous, prevRaw, { published, attemptBackup, previousPorts });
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
          const plan = await this.mihomo.start(this.config, { preferredPorts: this.dedicatedPorts });
          this.dedicatedPorts = plan.dedicatedPorts;
          this.actualMainTarget = await this.mihomo.currentMainTarget();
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
      await validateRuntimeConfig(nextCfg, { configDir: this.configDir });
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
          if (!this.mihomo.running) await this.mihomo.start(this.config, { preferredPorts: this.dedicatedPorts });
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
        if (!this.mihomo.running) await this.mihomo.start(this.config, { preferredPorts: this.dedicatedPorts });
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

  async testConnectivity() {
    await this.init();
    this._requireConfig();
    if (!this.config.enabled || this.mode === "stopped") return { ok: false, error: "代理总开关尚未开启" };
    return testExternalProxy(
      { protocol: "http", host: "127.0.0.1", port: this.config.proxyPort, username: "", password: "" },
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
    return {
      config: cfg,
      runtime: {
        mode: this.mode,
        running,
        pid: this.mode === "mihomo" ? this.mihomo.pid : null,
        listenUrl: this.mode !== "stopped" ? `http://127.0.0.1:${cfg.proxyPort}` : "",
        dedicatedPorts: Object.fromEntries(this.dedicatedPorts.entries()),
        liteStats: this.lite.stats,
        actualMainTarget: this.actualMainTarget,
        targetSynced,
        recovering: this.recovering,
        retryCount: this.retryCount,
        lastError: this.lastError || this.mihomo.lastError || "",
        logs: this.mihomo.logs.slice(-30),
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
