# Magpie Proxy 插件开发交接文档

- **项目名称**：`magpie-proxy`（Magpie 专属代理插件）
- **当前版本**：`v0.1.4`（2026-12-27）
- **源码目录**：`E:\md\Antigravity\代理\magpie-proxy`
- **发布压缩包**：`E:\md\Antigravity\代理\release\magpie-proxy-v0.1.4-win64.zip`（含已解压的 `bin\mihomo.exe`）
- **运行依赖**：零外部 npm 依赖；同时兼容 Magpie 内置 Bun 插件宿主与本机 Node.js（用于测试和独立启动）
- **目标宿主版本**：Magpie `>=0.1.2000`（本机实测安装版本 `0.1.6157`）

---

## 1. 核心需求与设计红线

用户目标：**「为 Magpie 写一个代理插件，只代理 Magpie 内的网络连接」**，且需具备：
1. **双上游引擎**：支持订阅/多协议节点（内置 `mihomo` 核心）+ 外部 HTTP/HTTPS/SOCKS5 代理（无 `mihomo` 时自动切纯 JS 轻量分流兜底）。
2. **完整分流控制**：总开关 + 按用途分流（模型 API / 插件下载 / 自动更新 / 同步备份）+ 按域名/供应商规则分流 + 同步到 Magpie 命名代理列表（供单个供应商/账号单独选用）。

### 不可突破的隔离红线
- **绝不修改系统代理**：不碰 Windows 注册表 `Internet Settings`、不写全局环境变量、不安装/启动 WinDivert 或 TUN（运行时 YAML 显式 `tun: { enable: false }`）。
- **仅监听本地回环**：所有管理端口与代理端口严格绑定 `127.0.0.1`（`allow-lan: false`、`bind-address: 127.0.0.1`）。
- **仅写入 Magpie 自身配置**：只原子修改 `~/.config/magpie/settings.json` 中的 `proxy`、`pluginProxy`、`updateProxy`、`syncProxy`、`proxies`（仅管理 `mp_` 前缀条目）与 `proxyNames`，原样保留其他所有字段及用户自建命名代理；首次接管前保存 `magpieBackup`，关闭总开关时精准还原。

---

## 2. 总体架构与文件清单

```text
Magpie 桌面端 / magpie web
  ├── 侧边栏「代理」页 (iframe sandbox="allow-scripts")
  │     └── page/index.html + page/boot.js
  │           └── 导航至 http://127.0.0.1:13488/?theme=...&tokens=...
  │               (magpie web 环境下优先导航至 window.magpie.service)
  └── Bun 插件宿主 (internal/plugin/host.js)
        ├── index.mjs (OpenCode v1 server 入口 → 启动 lib/server.mjs)
        ├── hooks.mjs (轻量 onRequest 钩子 → 首个模型请求即拉起引擎，返回 undefined)
        └── lib/engine.mjs (统一编排器)
              ├── lib/mihomo.mjs      → 127.0.0.1:17890 (主分流 mixed) + 独立节点端口 + REST 测速
              ├── lib/lite-proxy.mjs  → 无 mihomo 时的纯 JS HTTP/CONNECT 分流兜底
              └── lib/magpie-sync.mjs → 原子读写 ~/.config/magpie/settings.json，只读 providers.json
```

### 文件职责表

| 文件 | 职责 |
|---|---|
| `package.json` | Magpie 插件清单：`magpie.page`（含 `service.port: 13488`）、`magpie.hooks`、`magpie.options`、`keywords` 含 `magpie-page`（避免被当成供应商插件） |
| `index.mjs` | Bun 宿主入口，实现 `ensureStarted()`（含 `EADDRINUSE` 重试、进程退出信号优雅回收子进程） |
| `hooks.mjs` | 异步网关钩子，仅在首次请求时唤醒本地服务，fail-open，绝不读取/修改请求体 |
| `serve.mjs` | 独立运行脚本（`node serve.mjs` / `bun serve.mjs`），用于脱离 Magpie 本地调试 |
| `page/index.html`, `page/boot.js`, `page/icon.svg` | 沙箱带路页：通过 `magpie.ready` 读取明暗主题与 CSS 令牌、读取 `magpie.options.port` 与 `magpie.service`，跳转至本地服务 |
| `lib/paths.mjs` | Magpie 配置目录（`MAGPIE_PROXY_CONFIG_DIR` / `MAGPIE_CONFIG_DIR` / `XDG_CONFIG_HOME` / `~/.config/magpie`）与原子写入 `writeAtomic` |
| `lib/store.mjs` | 插件配置模型、归一化、默认国内 AI 供应商直连规则、常见海内外供应商预设模板 `PROVIDER_RULE_PRESETS` |
| `lib/yaml.mjs` | 零依赖 YAML 解析/安全序列化（Bun 下优先 `Bun.YAML.parse`，Node/异常语法回退容错解析器；含 `extractClashProxiesSection` 抽取大型配置 `proxies:` 区块） |
| `lib/subscription.mjs` | 远程订阅拉取（支持可选 `proxyUrl` 与 3xx 重定向）及多格式解析（Clash YAML、独立 YAML 节点数组、JSON、Base64、VLESS/VMess(含 Shadowrocket)/Trojan/SS(含 obfs)/SSR/Hysteria2/Hysteria1/TUIC/AnyTLS/SOCKS5/HTTP） |
| `lib/mihomo.mjs` | `mihomo` 二进制自动探测/解压、运行时 YAML 生成（主监听 + 独立监听 + 随机 `secret`）、进程生命周期、热切换 `MAGPIE_MAIN` 与 REST 延迟测速 |
| `lib/lite-proxy.mjs` | 纯 JS HTTP/CONNECT 本地分流代理（支持 HTTP Basic 认证与 SOCKS5 RFC 1928 域名透传）及外部代理测速 |
| `lib/magpie-sync.mjs` | 安全接管与还原 Magpie `settings.json`，同步符合 `checkProxies()` 规则的 `mp_*` 命名代理，只读 `providers.json` 与字体配置 |
| `lib/engine.mjs` | 引擎编排器（串行锁 `opLock`、mihomo/lite 自动选择、订阅与外部代理 CRUD、并发测速、连通性自检） |
| `lib/server.mjs` | 本地 HTTP 管理服务（Host/Origin/跨宿主重启保持稳定的持久化口令校验、CSP、`/api/*` REST 路由、静态资源与版本号防缓存注入） |
| `ui/index.html`, `ui/app.css`, `ui/app.js` | 5 分区前端管理界面（总览与用途、订阅与节点、外部代理、分流规则、设置与日志），标题旁展示版本号 `v0.1.3` |
| `bin/mihomo.exe` | 已内嵌的 `mihomo v1.19.34` Windows x64 二进制（61,192,704 字节，源自工作区 `FlowGate/src-tauri/assets/mihomo.exe.gz`） |
| `安装到Magpie.cmd` / `卸载Magpie代理插件.cmd` | Windows 一键安装/卸载脚本（调用 `magpie plugin add/rm`） |
| `test/*.test.mjs` | 3 份自动化测试文件（共 32 项用例，使用 Node 内置 `node:test`） |

---

## 3. Magpie 插件机制与已踩坑汇总（后续开发必读）

以下是对照 `yetone/magpie` 源码与实际联调确认过的硬约束，**任何修改都不得违背**：

1. **`sandbox="allow-scripts"` 没有 `allow-forms`**（`v0.1.2` 核心修复）
   - Magpie 桌面端插件页运行在 `<iframe sandbox="allow-scripts">` 中，**严禁在 `ui/index.html` 中使用 `<form>` 或 `<button type="submit">`**，否则 WebView2 / Chromium 会直接静默拦截提交事件导致按钮点不动。
   - 统一使用 `<div>` + `<button type="button">` + `click` 事件（已有单元测试断言防回归）。
2. **`sandbox="allow-scripts"` 为透明源 (`Origin: null`)**（`v0.1.1` 核心修复）
   - `Content-Security-Policy` **严禁**包含 `default-src 'self'`、`script-src 'self'` 或 `connect-src 'self'`（`'self'` 无法匹配 opaque origin，会拦截脚本加载与 `fetch`）。
   - 当前仅下发 `Content-Security-Policy: frame-ancestors * wails:`（兼容 Windows `http://wails.localhost`、macOS/Linux `wails://localhost` 与 `magpie web`）。
   - `index.html` **不带 CORS 头**并注入跨宿主重启保持稳定的持久化 `TOKEN`（见第 7 条）；`/api/*` 校验 `Host` 白名单 + `Origin`（仅允许无 Origin、`null` 或自身）+ `x-magpie-proxy-token`；其他静态资源（`app.js`、`app.css`、`/api/fonts.css`）必须带 `access-control-allow-origin: *`。
3. **所有前端路径必须为相对路径**
   - 在 `magpie web` 模式下，页面通过 `/_magpie/plugin/<token>/_magpie/service/` 反向代理访问，因此 `ui/app.js` 中所有 `fetch("api/...")` 和 `ui/index.html` 中的资源引用**禁止以 `/` 开头**。
4. **严格遵守 Magpie `NamedProxy` 校验规则（`internal/settings/proxies.go`）**
   - `id` 仅允许 `[a-z0-9_-]`，长度 ≤ 40（本插件统一使用 `mp_` 前缀）。
   - `name` 在整个 `proxies` 数组中必须**大小写不敏感唯一**（`magpie-sync.mjs` 已做自动 `(2)` 后缀去重）。
   - `url` 中**不得内嵌 `user:pass@`**，认证信息必须拆到 `user` / `pass` 独立字段。
5. **端口避让**
   - 本机 `127.0.0.1:3488` 已被其他程序占用，默认管理端口定为 **`13488`**，默认混合代理端口定为 **`17890`**。
6. **本地路径插件生效与缓存**
   - `magpie plugin add <本地目录>` 直接引用该目录路径（不复制）。
   - 修改 `ui/*` 静态文件后刷新/重进页面即生效（`app.css?v=...` / `app.js?v=...` 带版本号防 WebView2 缓存）；修改 `lib/*.mjs` / `index.mjs` / `hooks.mjs` 后，需在 Magpie「插件」页**关闭再重新开启** `magpie-proxy`（或重启 Magpie）让 Bun 宿主重新加载。
   - **特别注意**：`E:\md\Antigravity\代理\release\magpie-proxy` 存在一个 `2026/12/20 01:00` 解压的旧目录副本！如果用户是通过该目录安装到 Magpie 的，需要确认 Magpie 实际指向的路径（`magpie plugin list`），避免改了源码目录但 Magpie 跑着旧副本。
7. **Magpie 在代理设置变化时会替换插件宿主，管理口令必须跨进程稳定**（`v0.1.3` 核心修复）
   - 开启/关闭代理会改写 `settings.json` 的 `proxy`/`pluginProxy`。Magpie 检测到宿主代理变化后立即替换 Bun 插件宿主（日志：`plugin: the proxy moved ... a new host takes over`），新宿主在启动时重新加载本插件并再次监听 `13488`。
   - 若管理口令按进程随机生成，已经打开的页面仍持有旧口令，下一次 `POST /api/toggle` 会被新宿主判 401 并显示 `Missing or invalid token`。现由 `lib/server.mjs` 的 `resolveUiToken()` 把 256 位随机口令持久化到 `~/.config/magpie/magpie-proxy/ui-token`（0600 权限，`wx` 独占创建，多宿主并发冷启动读到同一值）。**不要改回每进程随机**；需要强制轮换时删除该文件即可。
   - 重启后的宿主 `engine.init()` 会因 `config.enabled=true` 再次执行 `applyLocked()`：`applyToMagpieSettings()`/`restoreMagpieSettings()` 已做规范化深比较，内容未变不再写盘，避免无谓触发 Magpie 重载；还原时同时清理本插件写入的 `mp_*` `proxyNames`。
   - 前端 `mutateAcrossHostRestart()` 为开关/还原做对账：原请求在响应前被切断时，轮询公开的 `api/ping` 等新宿主就绪，再用 `api/state` 确认目标状态是否已生效，未生效才重试一次；`api()` 遇到 401 会带 `#mp-auth-retry` 标记自动刷新一次以重新领取口令（带防循环保护）。

---

## 4. 数据与配置文件路径

- **Magpie 主配置（受控读写）**：`~/.config/magpie/settings.json`（首次接管前另存 `settings.json.magpie-proxy.bak`）
- **Magpie 供应商列表（只读）**：`~/.config/magpie/providers.json`
- **插件主配置**：`~/.config/magpie/magpie-proxy/config.json`
- **管理界面口令**：`~/.config/magpie/magpie-proxy/ui-token`（256 位随机十六进制，跨宿主重启复用；删除后下次启动自动轮换）
- **订阅节点持久化**：`~/.config/magpie/magpie-proxy/subscriptions/<subId>.json`
- **Mihomo 运行时配置**：`~/.config/magpie/magpie-proxy/runtime/mihomo-runtime.yaml`
- **Mihomo 二进制查找顺序**：
  1. `config.mihomoPath`（用户自定义）
  2. `<pluginRoot>/bin/mihomo.exe`（当前已内置，命中来源 `plugin-bin`）
  3. `~/.config/magpie/magpie-proxy/bin/mihomo.exe`
  4. `<pluginRoot>/assets/mihomo.exe.gz` 或 `../FlowGate/src-tauri/assets/mihomo.exe.gz`（自动解压）
  5. 系统 `PATH` 中的 `mihomo` / `clash-meta`

---

## 5. 版本历史

| 版本 | 日期 | 主要变更 |
|---|---|---|
| `v0.1.0` | 2026-12-20 | 初始版本：完成插件框架、Mihomo + 纯 JS 双引擎、订阅解析、按用途/域名分流、Magpie 命名代理同步、侧边栏 UI 及 10 项测试 |
| `v0.1.1` | 2026-12-20 | 修复沙箱透明源下 CSP `script-src/connect-src 'self'` 拦截问题；增强 Clash 大 YAML 区块抽取与 Shadowrocket VMess / SSR / AnyTLS / Hysteria1 解析；新增拉取代理输入框与本地文件导入 |
| `v0.1.2` | 2026-12-20 | 修复 Magpie `sandbox="allow-scripts"` 无 `allow-forms` 导致 `<form>` / `type="submit"` 按钮无法点击的问题；页面标题栏显式展示版本号 `v0.1.2` 并加静态资源防缓存版本号；新增防回归测试 |
| `v0.1.4` | 2026-12-27 | 修复实际出口与保存值不一致：禁用内核恢复旧选择，核对并展示实际出口、切换失败回滚；内核异常退出按 1/2/4 秒恢复并复用专用端口；管理端先占端口再初始化，等待宿主恢复上限提升至 60 秒；节点/规则/用途/星标引用失效时阻止隐式直连，订阅与端口更新失败保留旧配置和监听；按字段追踪接管归属，保护用户修改及旧备份迁移；新增 19 项隔离回归与边界测试 |
| `v0.1.3` | 2026-12-21 | 修复开启/关闭代理时 Magpie 替换插件宿主导致管理口令轮换、页面报 `Missing or invalid token` 的问题：口令持久化到 `ui-token` 跨重启复用；Magpie 设置写入幂等并清理 `mp_*` `proxyNames` 残留；前端增加宿主重启对账重试与 401 自动刷新一次；新增 2 项回归测试（共 13 项） |

---

## 6. 开发、测试与发版操作

### 运行自动化测试
```powershell
node --test 'E:\md\Antigravity\代理\magpie-proxy\test\*.test.mjs'
```
当前状态：**32/32 全部通过**（含真实 Mihomo 缓存隔离重启、内核异常恢复、事务回滚与字段归属迁移）（含真实 `mihomo.exe` 拉起、随机 `secret` 鉴权、热切换节点与干净退出；轻量纯 JS 代理端到端 CONNECT 分流；Magpie `settings.json` 接管/还原与幂等写入；管理口令跨宿主重启复用与删除后轮换；沙箱 CSP 与无 `<form>` 断言）。

### 本地独立调试（脱离 Magpie）
```powershell
node 'E:\md\Antigravity\代理\magpie-proxy\serve.mjs'
# 浏览器打开 http://127.0.0.1:13488
```

### 版本递增与打包规范（用户明确要求每次改动更新版本号）
1. 递增 `package.json` 中的 `version`（例如 `0.1.2` → `0.1.3`），UI 徽章与资源防缓存参数会自动读取该版本号。
2. 运行全套 `node --test` 与 `node --check ui/app.js`。
3. 重新打包带版本号的便携压缩包（清理旧版 zip）：
   ```powershell
   $ProgressPreference = 'SilentlyContinue'
   Compress-Archive -Path 'E:\md\Antigravity\代理\magpie-proxy' `
     -DestinationPath 'E:\md\Antigravity\代理\release\magpie-proxy-v0.1.3-win64.zip' `
     -CompressionLevel Optimal -Force
   ```

---

## 7. 待跟进与后续可优化事项

1. **待用户侧实机验收（高优先级）**：
   - 确认用户 Magpie 中实际加载的是 `v0.1.3`（页面左上角可见 `v0.1.3` 徽章；从源码目录 `magpie-proxy\安装到Magpie.cmd` 安装，勿使用 `release\magpie-proxy` 旧解压副本）。
   - 在真实 Magpie 桌面窗口内验证：① 点击总开关开启/关闭不再出现 `Missing or invalid token`（Magpie 重启插件宿主后旧页面仍可继续操作）；② 节点测速与热切换；③ 开启总开关后验证 Magpie 请求走代理而本机浏览器/系统代理完全不受影响；④ 关闭开关后 Magpie 配置准确还原且无 `mp_*` 残留。
2. **潜在边界问题**：
   - 某些机场的 `proxy-providers` 远程配置目前会给出提示让用户直接导入 provider 链接，后续可支持自动解析并拉取 `proxy-providers.*.url`。
   - `magpie plugin` 在 CLI 命令（如 `magpie plugin update`）运行时可能会给插件分配临时 `options.port`，若此时桌面端已在运行，两个宿主同时启动对 `proxyPort` 的竞争可进一步通过 PID/锁文件做只读旁路保护。
3. **后续功能演进方向**：
   - 订阅定时自动更新与失败重试；
   - 代理组（自动测速 `url-test` / 故障转移 `fallback`）支持；
   - 实时连接与分流命中日志面板（通过 mihomo `/connections` WebSocket/REST 拉取）。
