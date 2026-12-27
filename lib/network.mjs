// 出站物理网卡探测工具：避免本机开启 Clash/Mihomo/V2RayN TUN 模式时产生套娃串流或回环断网。

import { spawnSync } from "node:child_process";
import os from "node:os";

export const TUN_IF_RE =
  /(mihomo|clash|meta|sing|tun|tap|wintun|wireguard|loopback|虚拟|回环|vmware|virtualbox|hyper-v|vethernet|bluestacks|vpn|radmin|zerotier|tailscale|openvpn|hamachi|vgate|utun)/i;

let cachedPhysNic = { at: 0, name: "" };
let cachedIfaceList = { at: 0, list: [] };

/**
 * 枚举当前活跃网卡（Windows 返回物理与虚拟/TUN 网卡，其他平台返回非回环 IPv4 网卡）。
 */
export function listNetworkInterfaces(maxAgeMs = 60000) {
  const now = Date.now();
  if (maxAgeMs > 0 && cachedIfaceList.at && now - cachedIfaceList.at < maxAgeMs && cachedIfaceList.list.length > 0) {
    return cachedIfaceList.list;
  }

  if (process.platform === "win32") {
    const ps =
      "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " +
      "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { " +
      "$ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty IPAddress); " +
      "[PSCustomObject]@{ name=$_.Name; desc=$_.InterfaceDescription; physical=[bool]$_.HardwareInterface; ip=$ip } " +
      "} | ConvertTo-Json -Compress";
    try {
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 8000,
      });
      const raw = (r.stdout || "").trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        const arr = Array.isArray(parsed) ? parsed : [parsed];
        const list = arr
          .filter((x) => x && x.name)
          .map((x) => {
            const name = String(x.name);
            const desc = String(x.desc || "");
            const isTun = !x.physical || TUN_IF_RE.test(`${name} ${desc}`);
            return {
              name,
              desc,
              physical: Boolean(x.physical) && !isTun,
              ip: String(x.ip || ""),
              isTun,
            };
          })
          .sort((a, b) => Number(b.physical) - Number(a.physical) || a.name.localeCompare(b.name));
        cachedIfaceList = { at: now, list };
        return list;
      }
    } catch {
      // ignore probe failure and return cached/empty list
    }
    return cachedIfaceList.list.length > 0 ? cachedIfaceList.list : [];
  }

  const ifaces = os.networkInterfaces();
  const out = [];
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!Array.isArray(addrs)) continue;
    const v4 = addrs.find((a) => a.family === "IPv4" && !a.internal);
    if (!v4) continue;
    const isTun = TUN_IF_RE.test(name);
    out.push({
      name,
      desc: name,
      physical: !isTun,
      ip: v4.address,
      isTun,
    });
  }
  const sorted = out.sort((a, b) => Number(b.physical) - Number(a.physical) || a.name.localeCompare(b.name));
  cachedIfaceList = { at: now, list: sorted };
  return sorted;
}

/**
 * 自动探测最优物理默认出站网卡名（排除虚拟网卡与 TUN 设备）。
 */
export function detectPhysicalInterface(maxAgeMs = 300000) {
  const now = Date.now();
  if (maxAgeMs > 0 && cachedPhysNic.at && now - cachedPhysNic.at < maxAgeMs) {
    return cachedPhysNic.name;
  }

  let name = "";
  if (process.platform === "win32") {
    const psScript =
      "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " +
      "$p=@{}; Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { $p[[int]$_.ifIndex] = $_.Name }; " +
      "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | " +
      "Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | " +
      "ForEach-Object { if ($p.ContainsKey([int]$_.InterfaceIndex)) { $p[[int]$_.InterfaceIndex]; break } }";
    try {
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psScript], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 8000,
      });
      name = (r.stdout || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0] || "";
    } catch {
      name = "";
    }
  } else {
    const phys = listNetworkInterfaces(maxAgeMs).find((x) => x.physical);
    name = phys ? phys.name : "";
  }

  if (name && TUN_IF_RE.test(name)) name = "";
  cachedPhysNic = { at: now, name };
  return name;
}

/**
 * 根据插件配置解析最终生效的出站网卡。
 * deps 可注入 detectPhysicalInterface 便于单元测试。
 */
export function resolveOutboundInterface(config, deps = {}) {
  const mode = config?.interfaceMode === "manual" || config?.interfaceMode === "none" ? config.interfaceMode : "auto";
  const manual = String(config?.interfaceName || "").trim();
  if (mode === "none") {
    return { name: "", mode: "none", label: "不绑定网卡（跟随系统默认路由）" };
  }
  if (mode === "manual" && manual) {
    return { name: manual, mode: "manual", label: manual };
  }
  const detect = typeof deps.detectPhysicalInterface === "function" ? deps.detectPhysicalInterface : detectPhysicalInterface;
  const autoName = String(detect() || "").trim();
  return {
    name: autoName,
    mode: "auto",
    label: autoName ? `${autoName}（自动物理网卡）` : "自动检测（未找到物理网卡）",
  };
}
