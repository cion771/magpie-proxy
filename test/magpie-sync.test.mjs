import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  applyToMagpieSettings,
  MANAGED_PROXY_PREFIX,
  readMagpieSettings,
  restoreMagpieSettings,
} from "../lib/magpie-sync.mjs";
import { targetKey } from "../lib/mihomo.mjs";
import { defaultConfig } from "../lib/store.mjs";

test("接管与还原 Magpie settings.json：完整保留其他字段与用户命名代理，并符合 checkProxies 规范", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-sync-"));
  try {
    // 预置一份逼真的用户 Magpie settings.json
    const originalSettings = {
      theme: "dark",
      lang: "zh",
      githubToken: "ghp_secret_keep_me",
      proxy: "http://127.0.0.1:7890",
      pluginProxy: "direct",
      syncProxy: "socks5://127.0.0.1:1080",
      proxies: [
        {
          id: "px_user_own",
          name: "Magpie Proxy · 公司代理",
          url: "http://corp.local:8080",
          user: "alice",
          pass: "secret-pass",
        },
      ],
    };
    await writeFile(join(dir, "settings.json"), JSON.stringify(originalSettings, null, 2), "utf8");

    const cfg = defaultConfig();
    cfg.enabled = true;
    cfg.proxyPort = 17890;
    cfg.syncNamedProxies = true;
    cfg.externalProxies = [
      {
        id: "ext_corp",
        name: "公司代理", // 故意制造与用户已有代理的命名冲突，测试自动去重
        protocol: "http",
        host: "10.0.0.5",
        port: 8888,
        username: "u1",
        password: "p1",
        syncToMagpie: true,
      },
    ];
    cfg.pinnedNodes = [{ subId: "sub_1", nodeName: "日本 01" }];
    cfg.scopes = {
      api: { mode: "follow", target: null },
      plugin: { mode: "target", target: { kind: "node", subId: "sub_1", nodeName: "日本 01" } },
      update: { mode: "direct", target: null },
      sync: { mode: "keep", target: null },
    };

    const nodeKey = targetKey({ kind: "node", subId: "sub_1", nodeName: "日本 01" });
    const routeUsers = new Map([[nodeKey, "mp-n-abc1234567"]]);

    const { backup } = await applyToMagpieSettings(cfg, { mainPort: 17890, gatewayPassword: cfg.gatewayPassword, routeUsers }, dir);
    assert.equal(backup.proxy, "http://127.0.0.1:7890");
    assert.equal(backup.pluginProxy, "direct");
    assert.equal(backup.syncProxy, "socks5://127.0.0.1:1080");

    const afterApply = await readMagpieSettings(dir);
    // 1. 其他设置毫发无损
    assert.equal(afterApply.theme, "dark");
    assert.equal(afterApply.githubToken, "ghp_secret_keep_me");
    // 2. 按用途分流精确写入
    assert.equal(afterApply.proxy, "@mp_main");
    assert.equal(afterApply.updateProxy, "direct");
    assert.equal(afterApply.syncProxy, "socks5://127.0.0.1:1080"); // keep 保留原值
    assert.ok(afterApply.pluginProxy.startsWith("@mp_node_"));

    // 3. 命名代理保留用户原有条目 + 新增的 mp_* 条目全部满足 Magpie checkProxies 规则
    assert.equal(afterApply.proxies.length, 4);
    const userEntry = afterApply.proxies.find((p) => p.id === "px_user_own");
    assert.equal(userEntry.pass, "secret-pass");

    const namesLower = new Set();
    for (const p of afterApply.proxies) {
      assert.match(p.id, /^[a-z0-9_-]{1,40}$/);
      assert.ok(!namesLower.has(p.name.toLowerCase()), `重复代理名称: ${p.name}`);
      namesLower.add(p.name.toLowerCase());
      const u = new URL(p.url);
      assert.equal(u.username, "", "NamedProxy.url 不得内嵌用户名");
      assert.equal(u.password, "", "NamedProxy.url 不得内嵌密码");
    }

    const mainSynced = afterApply.proxies.find((p) => p.id === "mp_main");
    assert.equal(mainSynced.url, "http://127.0.0.1:17890");
    assert.equal(mainSynced.user, "mp-main");
    assert.equal(mainSynced.pass, cfg.gatewayPassword);

    const nodeSynced = afterApply.proxies.find((p) => p.id.startsWith("mp_node_"));
    assert.equal(nodeSynced.url, "http://127.0.0.1:17890");
    assert.equal(nodeSynced.user, "mp-n-abc1234567");
    assert.equal(nodeSynced.pass, cfg.gatewayPassword);

    const extSynced = afterApply.proxies.find((p) => p.id.startsWith("mp_ext_"));
    assert.equal(extSynced.name, "Magpie Proxy · 公司代理 (2)");
    assert.equal(extSynced.user, "u1");
    assert.equal(extSynced.pass, "p1");

    // 4. 关闭并还原：恢复原始代理值，清除失效的 mp_* 命名代理，保留用户自有命名代理
    await restoreMagpieSettings({ ...cfg, magpieBackup: backup }, dir);
    const afterRestore = await readMagpieSettings(dir);
    assert.equal(afterRestore.proxy, "http://127.0.0.1:7890");
    assert.equal(afterRestore.pluginProxy, "direct");
    assert.equal(afterRestore.updateProxy, undefined);
    assert.equal(afterRestore.syncProxy, "socks5://127.0.0.1:1080");
    assert.equal(afterRestore.proxies.length, 1);
    assert.equal(afterRestore.proxies[0].id, "px_user_own");
    assert.ok(!afterRestore.proxies.some((p) => p.id.startsWith(MANAGED_PROXY_PREFIX)));
    assert.ok(!Object.keys(afterRestore.proxyNames || {}).some((k) => k.startsWith(MANAGED_PROXY_PREFIX)));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Magpie 设置写入幂等：内容未变不重写文件，还原清理插件托管残留并保留用户 proxyNames", async () => {
  const dir = await mkdtemp(join(tmpdir(), "magpie-proxy-sync-idem-"));
  try {
    const original = {
      theme: "dark",
      proxy: "http://127.0.0.1:7890",
      proxyNames: {
        mp_main: "旧版本残留的托管名称",
        px_user_own: "用户自己的代理",
      },
      proxies: [
        { id: "px_user_own", name: "用户自己的代理", url: "http://corp.local:8080" },
      ],
    };
    const settingsPath = join(dir, "settings.json");
    await writeFile(settingsPath, JSON.stringify(original, null, 2), "utf8");

    const cfg = defaultConfig();
    cfg.enabled = true;
    cfg.proxyPort = 17890;
    cfg.syncNamedProxies = true;
    const runtime = { mainPort: 17890, dedicatedPorts: new Map() };

    const first = await applyToMagpieSettings(cfg, runtime, dir);
    assert.equal(first.changed, true);
    const appliedText = await readFile(settingsPath, "utf8");

    const second = await applyToMagpieSettings({ ...cfg, magpieBackup: first.backup }, runtime, dir);
    assert.equal(second.changed, false, "内容相同的重复应用不应再次写盘");
    assert.equal(await readFile(settingsPath, "utf8"), appliedText);

    const restored = await restoreMagpieSettings({ ...cfg, magpieBackup: first.backup }, dir);
    assert.equal(restored.changed, true);
    const afterRestore = await readMagpieSettings(dir);
    assert.equal(afterRestore.proxy, "http://127.0.0.1:7890");
    assert.equal(afterRestore.pluginProxy, undefined);
    assert.equal(afterRestore.proxyNames.mp_main, undefined);
    assert.equal(afterRestore.proxyNames.px_user_own, "用户自己的代理");
    assert.deepEqual(afterRestore.proxies.map((p) => p.id), ["px_user_own"]);

    const restoredAgain = await restoreMagpieSettings({ ...cfg, magpieBackup: first.backup }, dir);
    assert.equal(restoredAgain.changed, false, "已还原状态下再次还原不应写盘");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
