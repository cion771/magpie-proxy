// 安全读写 Magpie 自身配置文件（~/.config/magpie/settings.json 与 providers.json）。
// 核心隔离保证：
//   - 只修改 Magpie 自己的 settings.json（proxy / pluginProxy / updateProxy / syncProxy / proxies / proxyNames）
//   - 绝不修改操作系统代理、注册表或环境变量
//   - 完整保留 settings.json 中的其他字段，以及用户自己创建的所有非 mp_* 命名代理
//   - 严格遵守 Magpie internal/settings/proxies.go 的校验规则（id 字符集、名称大小写去重、账号密码拆字段）

import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { copyFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import { magpieConfigDir, readJsonFile, writeJsonAtomic } from "./paths.mjs";
import { MAIN_GATEWAY_USER, nodeRouteUsername, targetKey } from "./mihomo.mjs";

export const MANAGED_PROXY_PREFIX = "mp_";

export function magpieSettingsPath(configDir = magpieConfigDir()) {
  return join(configDir, "settings.json");
}

export function magpieProvidersPath(configDir = magpieConfigDir()) {
  return join(configDir, "providers.json");
}

export async function readMagpieSettings(configDir = magpieConfigDir()) {
  const data = await readJsonFile(magpieSettingsPath(configDir), {});
  return data && typeof data === "object" && !Array.isArray(data) ? data : {};
}

/**
 * 读取 Magpie 当前与代理相关的状态摘要（脱敏，不返回密码或密钥）。
 */
export async function readMagpieProxySummary(configDir = magpieConfigDir()) {
  const s = await readMagpieSettings(configDir);
  const proxies = Array.isArray(s.proxies) ? s.proxies : [];
  return {
    settingsExists: existsSync(magpieSettingsPath(configDir)),
    proxy: String(s.proxy || ""),
    pluginProxy: String(s.pluginProxy || ""),
    updateProxy: String(s.updateProxy || ""),
    syncProxy: String(s.syncProxy || ""),
    namedProxies: proxies.map((p) => ({
      id: String(p.id || ""),
      name: String(p.name || ""),
      url: String(p.url || ""),
      ...(p.user ? { user: String(p.user) } : {}),
      managed: String(p.id || "").startsWith(MANAGED_PROXY_PREFIX),
      isGroup: Array.isArray(p.members) && p.members.length > 0,
    })),
  };
}

/**
 * 只读读取 Magpie 的 providers.json，用于 UI 展示用户的供应商列表并支持一键添加域名分流规则。
 */
export async function readMagpieProviders(configDir = magpieConfigDir()) {
  const raw = await readJsonFile(magpieProvidersPath(configDir), null);
  const list = Array.isArray(raw) ? raw : Array.isArray(raw?.providers) ? raw.providers : [];
  const out = [];
  for (const p of list) {
    if (!p || typeof p !== "object") continue;
    const id = String(p.id || p.name || "").trim();
    if (!id) continue;
    const baseUrl = String(p.baseURL || p.baseUrl || p.url || p.endpoint || "").trim();
    let host = "";
    if (baseUrl) {
      try {
        host = new URL(baseUrl).hostname;
      } catch {}
    }
    out.push({
      id,
      name: String(p.name || id),
      host,
      proxy: String(p.proxy || ""),
    });
  }
  return out;
}

/**
 * 为插件管理的命名代理生成符合 Magpie checkProxies() 规则的 ID（仅含 a-z 0-9 _ -，长度 <= 40）。
 */
export function makeManagedProxyId(prefix, rawKey) {
  const hash = createHash("sha256").update(String(rawKey)).digest("hex").slice(0, 12);
  const safePrefix = String(prefix).toLowerCase().replace(/[^a-z0-9_-]/g, "");
  return `${MANAGED_PROXY_PREFIX}${safePrefix}_${hash}`.slice(0, 40);
}

/**
 * 构造外部代理的直连 URL（不含用户名密码，供 NamedProxy.url 使用）或完整 URL（供 settings.proxy 使用）。
 */
export function formatExternalProxyUrl(ext, includeAuth = false) {
  const scheme = ext.protocol || "http";
  const host = ext.host.includes(":") && !ext.host.startsWith("[") ? `[${ext.host}]` : ext.host;
  if (!includeAuth || (!ext.username && !ext.password)) {
    return `${scheme}://${host}:${ext.port}`;
  }
  const auth = ext.password
    ? `${encodeURIComponent(ext.username || "")}:${encodeURIComponent(ext.password)}`
    : encodeURIComponent(ext.username || "");
  return `${scheme}://${auth}@${host}:${ext.port}`;
}

/**
 * 计算启用状态下应写入 Magpie settings.json 的代理字段与命名代理列表。
 */
const BACKUP_FIELDS = ["proxy", "pluginProxy", "updateProxy", "syncProxy"];
const SCOPE_FIELDS = { api: "proxy", plugin: "pluginProxy", update: "updateProxy", sync: "syncProxy" };

export async function readMagpieSettingsStrict(configDir = magpieConfigDir()) {
  const file = magpieSettingsPath(configDir);
  let text;
  try {
    text = await readFile(file, "utf8");
  } catch (err) {
    if (err?.code === "ENOENT") return {};
    throw new Error(`读取 Magpie 设置失败，已停止修改以保护原配置：${err?.message || err}`);
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("Magpie 设置文件不是有效 JSON，已停止修改以保护原配置。");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("Magpie 设置文件格式无效，已停止修改以保护原配置。");
  }
  return data;
}

function normalizedField(value) {
  return String(value ?? "").trim();
}

function formatGatewayUrlWithAuth(port, user, pass) {
  if (!user || !pass) return `http://127.0.0.1:${port}`;
  return `http://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@127.0.0.1:${port}`;
}

function resolveScopeDesired(config, scope, runtimeInfo, externalById, managedProxies) {
  const gatewayPassword = runtimeInfo.gatewayPassword || config.gatewayPassword || "";
  const routeUsers = runtimeInfo.routeUsers || new Map();
  const mainProxyUrl = formatGatewayUrlWithAuth(runtimeInfo.mainPort, MAIN_GATEWAY_USER, gatewayPassword);
  if (!scope || scope.mode === "keep") return "";
  if (scope.mode === "direct") return "direct";
  if (scope.mode === "follow") {
    return config.syncNamedProxies !== false ? "@mp_main" : mainProxyUrl;
  }
  if (scope.mode === "target" && scope.target) {
    if (scope.target.kind === "direct") return "direct";
    if (scope.target.kind === "external") {
      const ext = externalById.get(scope.target.id);
      if (!ext) throw new Error(`指定用途引用的外部代理不存在：${scope.target.id}`);
      if (config.syncNamedProxies !== false && ext.syncToMagpie !== false) {
        return `@${makeManagedProxyId("ext", ext.id)}`;
      }
      return formatExternalProxyUrl(ext, true);
    }
    if (scope.target.kind === "node" || scope.target.kind === "ip-group") {
      const key = targetKey(scope.target);
      const uname = routeUsers.get(key) || (gatewayPassword ? nodeRouteUsername(key) : "");
      if (!uname) throw new Error(`指定用途的目标缺少 IN-USER 路由账号：${scope.target.nodeName || scope.target.ip}`);
      const matchedManaged = managedProxies.find((p) => p.url === `http://127.0.0.1:${runtimeInfo.mainPort}` && p.user === uname);
      return matchedManaged ? `@${matchedManaged.id}` : formatGatewayUrlWithAuth(runtimeInfo.mainPort, uname, gatewayPassword);
    }
  }
  throw new Error("存在无法识别的用途分流配置，请重新选择出口。");
}

/**
 * 计算启用状态下应写入 Magpie settings.json 的代理字段与命名代理列表。
 */
export function computeMagpiePatch(config, runtimeInfo, current = {}) {
  const externalById = new Map((config.externalProxies || []).map((e) => [e.id, e]));
  const gatewayPassword = runtimeInfo.gatewayPassword || config.gatewayPassword || "";
  const routeUsers = runtimeInfo.routeUsers || new Map();
  const dedicatedPorts = runtimeInfo.dedicatedPorts || new Map();
  const managedProxies = [];
  if (config.syncNamedProxies !== false) {
    const mainEntry = {
      id: "mp_main",
      name: "Magpie Proxy · 分流主入口",
      url: `http://127.0.0.1:${runtimeInfo.mainPort}`,
    };
    if (gatewayPassword) {
      mainEntry.user = MAIN_GATEWAY_USER;
      mainEntry.pass = gatewayPassword;
    }
    managedProxies.push(mainEntry);
    for (const ext of config.externalProxies || []) {
      if (ext.syncToMagpie === false) continue;
      const entry = { id: makeManagedProxyId("ext", ext.id), name: `Magpie Proxy · ${ext.name}`, url: formatExternalProxyUrl(ext, false) };
      if (ext.username) entry.user = ext.username;
      if (ext.password) entry.pass = ext.password;
      managedProxies.push(entry);
    }
    for (const pinned of config.pinnedNodes || []) {
      const key = targetKey({ kind: "node", subId: pinned.subId, nodeName: pinned.nodeName });
      const uname = routeUsers.get(key) || (dedicatedPorts.has(key) ? nodeRouteUsername(key) : "");
      if (!uname) continue;
      const nodeEntry = {
        id: makeManagedProxyId("node", key),
        name: `Magpie Proxy · ${pinned.nodeName}`,
        url: `http://127.0.0.1:${runtimeInfo.mainPort}`,
      };
      if (gatewayPassword) {
        nodeEntry.user = uname;
        nodeEntry.pass = gatewayPassword;
      }
      managedProxies.push(nodeEntry);
    }
  }
  const backup = config.magpieBackup && typeof config.magpieBackup === "object" ? config.magpieBackup : {};
  const owned = backup.owned && typeof backup.owned === "object" ? backup.owned : null;
  const ownedNext = {};
  const fields = {};
  for (const key of BACKUP_FIELDS) {
    const scope = config.scopes?.[Object.keys(SCOPE_FIELDS).find((name) => SCOPE_FIELDS[name] === key)];
    const currentValue = normalizedField(current[key]);
    if (!scope || scope.mode === "keep") {
      const marker = owned?.[key];
      fields[key] = marker && currentValue === normalizedField(marker.written)
        ? normalizedField(backup[key])
        : currentValue;
    } else {
      const value = normalizedField(resolveScopeDesired(config, scope, runtimeInfo, externalById, managedProxies));
      fields[key] = value;
      ownedNext[key] = { written: value };
    }
  }
  return { ...fields, managedProxies, ownedNext };
}

/**
 * 将代理插件配置应用到 Magpie settings.json（启用接管）。
 * 若尚未备份原设置，先拍摄一份快照；写盘前通过 beforeWrite 持久化归属信息。
 */
export async function applyToMagpieSettings(config, runtimeInfo, configDir = magpieConfigDir(), beforeWrite = null) {
  const settingsPath = magpieSettingsPath(configDir);
  const current = await readMagpieSettingsStrict(configDir);
  let backup = config.magpieBackup;
  if (!backup) {
    backup = {
      proxy: isManagedRef(current.proxy) ? "" : String(current.proxy || ""),
      pluginProxy: isManagedRef(current.pluginProxy) ? "" : String(current.pluginProxy || ""),
      updateProxy: isManagedRef(current.updateProxy) ? "" : String(current.updateProxy || ""),
      syncProxy: isManagedRef(current.syncProxy) ? "" : String(current.syncProxy || ""),
      capturedAt: Date.now(),
      owned: {},
    };
    if (existsSync(settingsPath)) {
      await copyFile(settingsPath, `${settingsPath}.magpie-proxy.bak`).catch(() => {});
    }
  }
  const patch = computeMagpiePatch({ ...config, magpieBackup: backup }, runtimeInfo, current);
  const nextBackup = { ...backup, owned: patch.ownedNext };
  const applied = {
    proxy: patch.proxy,
    pluginProxy: patch.pluginProxy,
    updateProxy: patch.updateProxy,
    syncProxy: patch.syncProxy,
    managedProxies: patch.managedProxies,
  };
  const next = { ...current };
  for (const key of BACKUP_FIELDS) setOrDelete(next, key, patch[key]);

  const existingProxies = Array.isArray(current.proxies) ? current.proxies : [];
  const userProxies = existingProxies.filter((p) => p && !String(p.id || "").startsWith(MANAGED_PROXY_PREFIX));
  const usedNames = new Set(userProxies.map((p) => String(p.name || "").trim().toLowerCase()));
  const finalManaged = [];
  for (const mp of patch.managedProxies) {
    let name = mp.name.trim();
    let suffix = 2;
    while (usedNames.has(name.toLowerCase())) name = `${mp.name.trim()} (${suffix++})`;
    usedNames.add(name.toLowerCase());
    finalManaged.push({ ...mp, name });
  }
  const mergedProxies = [...userProxies, ...finalManaged];
  if (mergedProxies.length > 0) next.proxies = mergedProxies;
  else delete next.proxies;

  const proxyNames = { ...(current.proxyNames && typeof current.proxyNames === "object" ? current.proxyNames : {}) };
  for (const mp of finalManaged) proxyNames[mp.id] = mp.name;
  if (Object.keys(proxyNames).length > 0) next.proxyNames = proxyNames;

  if (beforeWrite) await beforeWrite(nextBackup);
  if (sameJson(current, next)) return { backup: nextBackup, applied, changed: false };
  await writeJsonAtomic(settingsPath, next);
  return { backup: nextBackup, applied, changed: true };
}

/**
 * 关闭代理时仅还原仍由本插件写入的 Magpie 字段，不覆盖用户后续的手工修改。
 */
export async function restoreMagpieSettings(config, configDir = magpieConfigDir()) {
  const settingsPath = magpieSettingsPath(configDir);
  if (!existsSync(settingsPath)) return { restored: false };
  const current = await readMagpieSettingsStrict(configDir);
  const next = { ...current };
  const backup = config.magpieBackup;
  if (backup) {
    const owned = backup.owned && typeof backup.owned === "object" ? backup.owned : null;
    for (const key of BACKUP_FIELDS) {
      const currentValue = normalizedField(current[key]);
      if (owned) {
        const marker = owned[key];
        if (!marker || currentValue !== normalizedField(marker.written)) continue;
      } else {
        const scope = config.scopes?.[Object.keys(SCOPE_FIELDS).find((name) => SCOPE_FIELDS[name] === key)];
        if (!scope || scope.mode === "keep") continue;
        if (scope.mode === "target" && scope.target?.kind === "node") {
          if (!(isManagedRef(currentValue) && currentValue.startsWith("@mp_node_")) && !/^http:\/\/127\.0\.0\.1:\d+$/.test(currentValue)) continue;
        } else {
          let expected = "";
          try {
            const externalById = new Map((config.externalProxies || []).map((e) => [e.id, e]));
            expected = resolveScopeDesired(config, scope, { mainPort: config.proxyPort, dedicatedPorts: new Map() }, externalById, []);
          } catch {
            continue;
          }
          if (currentValue !== normalizedField(expected)) continue;
        }
      }
      setOrDelete(next, key, backup[key]);
    }
  } else {
    const ownUrl = `http://127.0.0.1:${config.proxyPort}`;
    for (const key of BACKUP_FIELDS) {
      const val = String(next[key] || "");
      if (isManagedRef(val) || val === ownUrl || /^http:\/\/mp-(?:main|n-[0-9a-f]+):[^@]+@127\.0\.0\.1:\d+$/.test(val)) {
        delete next[key];
      }
    }
  }

  if (Array.isArray(current.proxies)) {
    const kept = current.proxies.filter((p) => p && !String(p.id || "").startsWith(MANAGED_PROXY_PREFIX));
    if (kept.length > 0) next.proxies = kept;
    else delete next.proxies;
  }
  if (next.proxyNames && typeof next.proxyNames === "object" && !Array.isArray(next.proxyNames)) {
    const names = { ...next.proxyNames };
    for (const key of Object.keys(names)) if (key.startsWith(MANAGED_PROXY_PREFIX)) delete names[key];
    if (Object.keys(names).length > 0) next.proxyNames = names;
    else delete next.proxyNames;
  }
  if (sameJson(current, next)) return { restored: true, changed: false };
  await writeJsonAtomic(settingsPath, next);
  return { restored: true, changed: true };
}

/**
 * 从 Magpie settings.json 读取用户字体设置，生成 CSS 变量（与 page-chat 保持一致）。
 */
export async function readMagpieFontCss(configDir = magpieConfigDir()) {
  const UI_FALLBACK =
    '-apple-system, BlinkMacSystemFont, "Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", "PingFang SC", system-ui, sans-serif';
  const CODE_FALLBACK = 'ui-monospace, "SF Mono", Menlo, Consolas, monospace';
  const quote = (s) => '"' + String(s).replace(/["\\\x00-\x1f]/g, "") + '"';
  const parts = [];
  try {
    const s = JSON.parse(await readFile(magpieSettingsPath(configDir), "utf8"));
    const has = (f) => f && typeof f.family === "string" && f.family.trim();
    if (has(s.uiFont)) {
      parts.push(`--font: ${quote(s.uiFont.family)}, ${UI_FALLBACK};`);
    }
    if (has(s.codeFont)) {
      parts.push(`--code: ${quote(s.codeFont.family)}, ${CODE_FALLBACK};`);
    }
  } catch {
    return "";
  }
  return parts.length ? `:root { ${parts.join(" ")} }` : "";
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function sameJson(a, b) {
  return canonicalJson(a) === canonicalJson(b);
}

function isManagedRef(val) {
  return String(val || "").trim().startsWith(`@${MANAGED_PROXY_PREFIX}`);
}

function setOrDelete(obj, key, value) {
  const s = String(value ?? "").trim();
  if (s) obj[key] = s;
  else delete obj[key];
}
