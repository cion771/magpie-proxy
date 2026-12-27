// 路径解析与原子文件写入工具（零依赖，兼容 Bun 与 Node.js）。
// 插件自身的数据存在 Magpie 配置目录下的 magpie-proxy/ 中，与 Magpie 其它插件保持一致。

import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
export const PLUGIN_ROOT = join(here, "..");

/**
 * 解析 Magpie 的配置目录（默认 ~/.config/magpie，可通过环境变量或参数覆盖）。
 */
export function magpieConfigDir(overrideDir = "") {
  if (overrideDir) return overrideDir;
  if (process.env.MAGPIE_PROXY_CONFIG_DIR) return process.env.MAGPIE_PROXY_CONFIG_DIR;
  if (process.env.MAGPIE_CONFIG_DIR) return process.env.MAGPIE_CONFIG_DIR;
  if (process.env.XDG_CONFIG_HOME) return join(process.env.XDG_CONFIG_HOME, "magpie");
  return join(homedir(), ".config", "magpie");
}

/**
 * 插件自己的数据目录：<magpieConfigDir>/magpie-proxy
 */
export function pluginDataDir(configDir = magpieConfigDir()) {
  const dir = join(configDir, "magpie-proxy");
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return dir;
}

export function subscriptionsDir(configDir = magpieConfigDir()) {
  const dir = join(pluginDataDir(configDir), "subscriptions");
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return dir;
}

export function runtimeDir(configDir = magpieConfigDir()) {
  const dir = join(pluginDataDir(configDir), "runtime");
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return dir;
}

export function binDir(configDir = magpieConfigDir()) {
  const dir = join(pluginDataDir(configDir), "bin");
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  return dir;
}

export function pluginVersion() {
  try {
    return JSON.parse(readFileSync(join(PLUGIN_ROOT, "package.json"), "utf8")).version || "0.1.0";
  } catch {
    return "0.1.0";
  }
}

export async function readJsonFile(filePath, fallback = null) {
  try {
    return JSON.parse(await readFile(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

/**
 * 原子写入文本文件：先写同目录临时文件再 rename，避免并发读写产生半截文件。
 */
export async function writeAtomic(filePath, content) {
  await mkdir(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`;
  try {
    await writeFile(tmp, content, "utf8");
    await rename(tmp, filePath);
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

export async function writeJsonAtomic(filePath, data) {
  await writeAtomic(filePath, JSON.stringify(data, null, 2) + "\n");
}
