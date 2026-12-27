// 轻量异步网关钩子：
// 作用是当用户以托盘方式启动 Magpie、尚未打开「代理」页面就发起首个模型请求时，
// 提前触发 Bun 插件宿主加载并拉起本地代理引擎。本钩子绝不读取或改写任何请求内容。

import { ensureStarted } from "./index.mjs";

export async function onRequest(_body, ctx) {
  try {
    await ensureStarted(ctx?.options || {});
  } catch {
    // 失败时 fail-open，绝不阻断用户的正常请求
  }
  return undefined;
}
