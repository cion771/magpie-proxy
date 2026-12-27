# Magpie Proxy — Magpie 专属代理插件

只代理 **Magpie 内部网络连接** 的专用代理插件，绝不修改操作系统代理、不改动环境变量、不开启 TUN 虚拟网卡，不会影响电脑上的其他软件。

## 核心能力

- **严格隔离（仅限 Magpie 内部）**
  - 本地代理仅绑定 `127.0.0.1`（`allow-lan: false`、`tun.enable: false`）。
  - 仅原子更新 Magpie 自身的 `~/.config/magpie/settings.json`（`proxy` / `pluginProxy` / `updateProxy` / `syncProxy` / `proxies`），完整保留原有设置与用户自建命名代理。
  - 首次开启时自动备份原代理配置，关闭总开关或点击「停用并还原原设置」即可精准还原。
- **双引擎支持（Mihomo 内核 + 纯 JS 轻量兜底）**
  - **订阅 / 多协议节点（Mihomo）**：支持导入 Clash YAML 订阅、Base64 订阅及 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://` / `hy2://`、`tuic://`、`socks5://`、`http://` 链接；支持单节点与批量延迟测速、零断连热切换主出口。
  - **外部 HTTP / HTTPS / SOCKS5 代理**：可直接接入已有本地或远程代理端口；即使本机无 `mihomo` 二进制，内置纯 JS 轻量分流引擎也能独立提供按域名/用途分流。
- **完整分流控制**
  - **按用途分流**：独立配置「模型与 API 请求 (`proxy`)」「插件与内核下载 (`pluginProxy`)」「Magpie 自动更新 (`updateProxy`)」「配置同步与备份 (`syncProxy`)」。
  - **按域名 / 供应商分流**：内置常见海内外 AI 供应商规则模板，并自动读取 Magpie 已配置供应商一键添加规则（支持 `DOMAIN-SUFFIX` / `DOMAIN` / `DOMAIN-KEYWORD` / `IP-CIDR`，动作支持 `走主代理` / `直连` / `指定出口` / `拒绝`）。
  - **同步到 Magpie 命名代理**：自动将分流主入口、外部代理和星标订阅节点同步为 `mp_*` 命名代理，可直接在 Magpie「供应商设置」或「账号设置」里单独指定节点。
- **稳定运行与配置保护**
  - 启动、内核恢复和节点切换时核对实际选中出口，界面区分「实际使用」与「已保存」；切换失败保留原出口。
  - 内核意外退出时自动恢复并优先复用专用端口；节点、订阅或规则引用失效时阻止静默直连，保留上次有效配置。
  - 按字段记录接管归属，关闭或解除接管时只还原仍由插件写入的值，不覆盖用户后来修改的 Magpie 代理设置。
- **原生融入 Magpie**
  - 在 Magpie 侧边栏新增「代理」页面，自动继承 Magpie 明暗主题与字体，兼容桌面客户端与 `magpie web`。
  - 自带轻量无侵入 `hooks.mjs`，托盘启动 Magpie 后无需先打开页面，首个模型请求到来时即可自动拉起本地代理服务。

## 安装到 Magpie

```powershell
magpie plugin add E:\md\Antigravity\代理\magpie-proxy
```

安装后在 Magpie 左侧边栏打开 **「代理」** 页面即可使用。

### Mihomo 二进制自动发现顺序

1. 插件设置中指定的 `mihomoPath`
2. 插件目录下的 `bin/mihomo.exe`（或 macOS/Linux 下的 `bin/mihomo`）
3. 插件数据目录 `~/.config/magpie/magpie-proxy/bin/mihomo.exe`
4. 插件 `assets/mihomo.exe.gz` 或同工作区 `../FlowGate/src-tauri/assets/mihomo.exe.gz`（首次自动解压）
5. 系统 `PATH` 中的 `mihomo` / `clash-meta`

### 插件选项（可选）

```powershell
magpie plugin options magpie-proxy '{"port":13488,"proxyPort":17890,"mihomoPath":""}'
```

## 本地独立调试与测试

```powershell
# 运行全套单元测试与端到端隔离测试
npm test

# 独立启动管理界面（默认 http://127.0.0.1:13488）
npm start
```
