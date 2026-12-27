# Magpie Proxy

只代理 **Magpie 内部网络连接** 的专属代理插件。不修改系统代理、不改动环境变量、不开启 TUN，不影响电脑上的其他软件。

## 主要功能

- **严格隔离，安全可靠**
  - 本地代理仅监听 `127.0.0.1`（关闭 `allow-lan` 与 TUN），所有代理请求均需认证。
  - 只修改 Magpie 自身的 `settings.json`，开启前自动备份，关闭或卸载时按归属精准还原，不覆盖用户手动修改的设置。
- **单端口 `IN-USER` 共享网关**
  - 主分流入口、星标节点、指定用途节点和内部探测共用同一本地端口，通过用户名（`mp-main` / `mp-n-*`）路由隔离，避免端口膨胀。
  - 自动将主入口、外部代理和星标节点同步为 Magpie 命名代理（`mp_*`），可在供应商或账号设置里直接下拉选用。
- **防本机 TUN 回环**
  - 支持自动探测并绑定物理出站网卡（`interface-name`），显式配置 DNS（`redir-host`），避免与本机 Clash / Mihomo TUN 冲突或回环。
- **多协议订阅与双引擎**
  - 支持导入 Clash YAML 订阅、Base64 订阅、本地配置文件，以及 `vless`、`vmess`、`trojan`、`ss`、`ssr`、`hysteria2`、`hysteria`、`tuic`、`anytls`、`socks5`、`http` 链接。
  - 支持接入外部 HTTP / HTTPS / SOCKS5 代理；无 `mihomo` 时可自动回退到内置轻量 JS 分流引擎。
- **按用途与域名分流**
  - 独立配置模型请求（`proxy`）、插件下载（`pluginProxy`）、自动更新（`updateProxy`）和同步备份（`syncProxy`）。
  - 内置海内外常见 AI 服务分流预设，支持按域名后缀、精确域名、关键词和 IP 段自定义规则。
- **出口 IP 核验与业务级探测**
  - 测速时同步核验节点真实公网出口 IPv4 与地区（过滤 `198.18.0.0/15` fake-ip 及内网段），同订阅下相同出口 IP 的多协议节点可自动合并为 `url-test` 组。
  - 内置 ChatGPT / Claude / Gemini 连通性探测与高风控关键词过滤，支持可选的自动故障转移（关闭 / 仅同区 / 允许跨区）。
- **实时流量监控**
  - 内置「流量监控」页面，实时展示累计上传/下载、当前网速、活跃连接、出站节点流量排行与最近连接记录，支持筛选与清零。

## 安装方法

### 方式一：Windows 一键安装（推荐）

1. 从 [GitHub Releases](https://github.com/cion771/magpie-proxy/releases) 下载最新的 `magpie-proxy-v*-win64.zip`（已内置 `bin/mihomo.exe`，开箱即用）。
2. 解压到本地固定目录。
3. 双击运行目录中的 `安装到Magpie.cmd`。
4. 打开 Magpie，在左侧边栏点击 **「代理」**，导入订阅并开启右上角总开关即可。

### 方式二：命令行安装（源码版）

1. 下载 `magpie-proxy-v*-source.zip` 并解压，或克隆本仓库：
   ```powershell
   git clone https://github.com/cion771/magpie-proxy.git
   ```
2. 执行安装命令：
   ```powershell
   magpie plugin add <插件目录路径>
   ```
3. 如需使用订阅节点，请自行将官方 `mihomo.exe`（macOS/Linux 为 `mihomo`）放入以下任一位置，或在插件「设置与日志」中手动指定路径：
   - 插件目录下的 `bin/mihomo.exe`
   - 数据目录 `~/.config/magpie/magpie-proxy/bin/mihomo.exe`
   - 系统 `PATH`

### 卸载

卸载前建议先在插件页面点击 **「停用并还原原设置」**，然后运行 `卸载Magpie代理插件.cmd` 或执行：

```powershell
magpie plugin remove magpie-proxy
```
