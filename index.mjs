// Magpie Proxy 插件入口（由 Magpie 的 Bun 插件宿主加载）。
// 仅在 127.0.0.1 起本地控制服务与本地代理引擎，并只写入 Magpie 自己的 settings.json，绝不修改系统代理。

import { startServer } from "./lib/server.mjs";
import { DEFAULT_UI_PORT } from "./lib/store.mjs";

let startedPromise = null;
let activeHandle = null;
let cleanupRegistered = false;

function registerCleanup() {
  if (cleanupRegistered) return;
  cleanupRegistered = true;
  const shutdown = () => {
    const h = activeHandle;
    activeHandle = null;
    if (h) {
      h.close().catch(() => {});
    }
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
  process.once("beforeExit", shutdown);
}

export async function ensureStarted(options = {}) {
  if (activeHandle) return activeHandle;
  if (startedPromise) return startedPromise;

  registerCleanup();
  const port = Number(options?.port);
  const proxyPort = Number(options?.proxyPort);
  const resolvedOptions = {
    port: Number.isInteger(port) && port > 0 ? port : DEFAULT_UI_PORT,
    ...(Number.isInteger(proxyPort) && proxyPort >= 1024 ? { proxyPort } : {}),
    ...(typeof options?.mihomoPath === "string" && options.mihomoPath.trim()
      ? { mihomoPath: options.mihomoPath.trim() }
      : {}),
  };

  startedPromise = (async () => {
    let lastErr = null;
    // Magpie 重启宿主时旧进程释放端口可能需要几百毫秒，这里做短暂重试避免误报失败
    for (let attempt = 0; attempt < 8; attempt++) {
      try {
        const handle = await startServer({
          port: resolvedOptions.port,
          options: resolvedOptions,
        });
        activeHandle = handle;
        console.log(`[magpie-proxy] UI listening on http://127.0.0.1:${handle.port}`);
        return handle;
      } catch (err) {
        lastErr = err;
        if (err?.code === "EADDRINUSE" && attempt < 7) {
          await new Promise((r) => setTimeout(r, 350));
          continue;
        }
        break;
      }
    }
    startedPromise = null;
    console.error("[magpie-proxy] failed to start:", lastErr?.message || lastErr);
    return null;
  })();

  return startedPromise;
}

export default {
  id: "magpie-proxy",
  server: async (_input, options) => {
    await ensureStarted(options);
    return {};
  },
};
