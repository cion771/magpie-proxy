// 独立运行入口（可用于本地开发调试或无桌面窗口模式：`node serve.mjs` / `bun serve.mjs`）。

import { startServer } from "./lib/server.mjs";
import { DEFAULT_UI_PORT } from "./lib/store.mjs";

const port = Number(process.env.MAGPIE_PROXY_UI_PORT || DEFAULT_UI_PORT);
const handle = await startServer({ port });

console.log(`Magpie Proxy 管理界面已启动：http://127.0.0.1:${handle.port}`);
console.log("按 Ctrl+C 停止服务（停止时不会改动系统代理）。");

const stop = async () => {
  await handle.close();
  process.exit(0);
};
process.once("SIGINT", stop);
process.once("SIGTERM", stop);
