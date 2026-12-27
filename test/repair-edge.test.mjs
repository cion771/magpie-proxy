import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { applyToMagpieSettings, readMagpieSettings, restoreMagpieSettings } from '../lib/magpie-sync.mjs';
import { findFreePort, locateMihomoBinary, MihomoRunner } from '../lib/mihomo.mjs';
import { startServer, TOKEN_HEADER } from '../lib/server.mjs';
import { defaultConfig, normalizeConfig } from '../lib/store.mjs';
import { saveSubscriptionProxies } from '../lib/subscription.mjs';

const tmp = suffix => mkdtemp(join(tmpdir(), `mp-${suffix}-`));

test('真实 Mihomo 重启后不会沿用缓存中上一次选择的节点', async t => {
  const dir = await tmp('cache');
  const runner = new MihomoRunner(dir);
  t.after(async () => { await runner.stop(); await rm(dir, { recursive: true, force: true }); });
  const bin = await locateMihomoBinary('', dir);
  assert.ok(bin.path, '测试机应存在 Mihomo 内核');
  await saveSubscriptionProxies('sub_cache', [
    { name: 'Node A', type: 'socks5', server: '127.0.0.1', port: 20301 },
    { name: 'Node B', type: 'socks5', server: '127.0.0.1', port: 20302 },
  ], dir);
  const cfg = normalizeConfig({ ...defaultConfig(), proxyPort: await findFreePort(),
    subscriptions: [{ id: 'sub_cache', name: 'cache', url: '', updatedAt: 1, nodeNames: ['Node A', 'Node B'] }],
    mainTarget: { kind: 'node', subId: 'sub_cache', nodeName: 'Node A' } });
  await runner.start(cfg, { preferredPorts: new Map([[`${'node:sub_cache'}\0Node A`, await findFreePort()]]) });
  assert.equal((await runner.currentMainTarget()).nodeName, 'Node A');
  assert.equal(await runner.selectMainOutbound({ kind: 'node', subId: 'sub_cache', nodeName: 'Node B' }), true);
  assert.equal((await runner.currentMainTarget()).nodeName, 'Node B');
  await runner.stop();
  const restarted = await runner.start(cfg);
  assert.equal((await runner.currentMainTarget()).nodeName, 'Node A');
  assert.equal(restarted.doc.profile['store-selected'], false);
});

test('停止时保留用户后来改写的受管字段，仅恢复仍等于插件写入值的字段', async t => {
  const dir = await tmp('owned');
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, 'settings.json'), JSON.stringify({ proxy: 'http://127.0.0.1:7999', pluginProxy: 'http://127.0.0.1:7998', syncProxy: 'http://127.0.0.1:7997' }));
  const cfg = normalizeConfig({ ...defaultConfig(), proxyPort: 17890 });
  const runtime = { mainPort: 17890, dedicatedPorts: new Map() };
  const first = await applyToMagpieSettings(cfg, runtime, dir);
  const current = await readMagpieSettings(dir);
  current.proxy = 'http://127.0.0.1:17777';
  await writeFile(join(dir, 'settings.json'), JSON.stringify(current));
  await restoreMagpieSettings({ ...cfg, magpieBackup: first.backup }, dir);
  const restored = await readMagpieSettings(dir);
  assert.equal(restored.proxy, 'http://127.0.0.1:17777');
  assert.equal(restored.pluginProxy, 'http://127.0.0.1:7998');
  assert.equal(restored.syncProxy, 'http://127.0.0.1:7997');
});

test('从接管切换为 keep 只释放本插件写入的字段并记住释放状态', async t => {
  const dir = await tmp('release');
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, 'settings.json'), JSON.stringify({ proxy: 'http://127.0.0.1:7999' }));
  const cfg = normalizeConfig({ ...defaultConfig(), proxyPort: 17890 });
  const runtime = { mainPort: 17890, dedicatedPorts: new Map() };
  const first = await applyToMagpieSettings(cfg, runtime, dir);
  assert.equal((await readMagpieSettings(dir)).proxy, '@mp_main');
  const keepCfg = { ...cfg, magpieBackup: first.backup, scopes: { ...cfg.scopes, api: { mode: 'keep', target: null } } };
  const second = await applyToMagpieSettings(keepCfg, runtime, dir);
  assert.equal((await readMagpieSettings(dir)).proxy, 'http://127.0.0.1:7999');
  assert.equal(second.backup.owned.proxy, undefined);
  const settings = await readMagpieSettings(dir);
  settings.proxy = 'http://127.0.0.1:18888';
  await writeFile(join(dir, 'settings.json'), JSON.stringify(settings));
  await restoreMagpieSettings({ ...keepCfg, magpieBackup: second.backup }, dir);
  assert.equal((await readMagpieSettings(dir)).proxy, 'http://127.0.0.1:18888');
});

test('旧备份仅还原能确认由本插件接管的字段', async t => {
  const dir = await tmp('legacy');
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, 'settings.json'), JSON.stringify({ proxy: '@mp_main', pluginProxy: 'http://127.0.0.1:17776', syncProxy: 'http://127.0.0.1:7997' }));
  const cfg = normalizeConfig({ ...defaultConfig(), proxyPort: 17890, magpieBackup: {
    proxy: 'http://127.0.0.1:7890', pluginProxy: '', updateProxy: '', syncProxy: 'http://127.0.0.1:7997', capturedAt: 1,
  } });
  await restoreMagpieSettings(cfg, dir);
  const restored = await readMagpieSettings(dir);
  assert.equal(restored.proxy, 'http://127.0.0.1:7890');
  assert.equal(restored.pluginProxy, 'http://127.0.0.1:17776');
  assert.equal(restored.syncProxy, 'http://127.0.0.1:7997');
});

test('Magpie 设置损坏时拒绝写入且原文件逐字不变', async t => {
  const dir = await tmp('invalid-settings');
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, 'settings.json'), '{invalid');
  const cfg = normalizeConfig(defaultConfig());
  await assert.rejects(() => applyToMagpieSettings(cfg, { mainPort: 17890, dedicatedPorts: new Map() }, dir), /JSON/);
  await assert.rejects(() => restoreMagpieSettings({ ...cfg, magpieBackup: { proxy: 'x', owned: {} } }, dir), /JSON/);
  assert.equal(await readFile(join(dir, 'settings.json'), 'utf8'), '{invalid');
});

test('无效出口配置明确报错，不默认为直连', () => {
  assert.throws(() => normalizeConfig({ ...defaultConfig(), mainTarget: { kind: 'external', id: '' } }), /出口/);
  assert.throws(() => normalizeConfig({ ...defaultConfig(), scopes: { ...defaultConfig().scopes, api: { mode: 'target', target: null } } }), /出口/);
  assert.throws(() => normalizeConfig({ ...defaultConfig(), rules: [{ type: 'domain', pattern: 'example.test', action: 'target', target: {} }] }), /出口/);
});

test('服务初始化期间返回未就绪，完成后才健康', async t => {
  const dir = await tmp('startup');
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const engine = { init: async () => { await gate; }, shutdown: async () => {}, getState: async () => ({}) };
  const uiPort = await findFreePort();
  const starting = startServer({ configDir: dir, port: uiPort, engine });
  try {
    await delay(60);
    const early = await fetch(`http://127.0.0.1:${uiPort}/api/ping`);
    assert.equal(early.status, 503);
    assert.equal((await early.json()).ok, false);
    release();
    const handle = await starting;
    t.after(async () => { await handle.close(); await rm(dir, { recursive: true, force: true }); });
    const response = await fetch(`http://127.0.0.1:${handle.port}/api/ping`);
    assert.equal(response.status, 200);
    assert.equal((await response.json()).ok, true);
  } catch (err) {
    release();
    await starting.catch(() => {});
    throw err;
  }
});

test('Mihomo 更新失败回滚时恢复原主出口与专用监听端口', async t => {
  const { ProxyEngine } = await import('../lib/engine.mjs');
  const { saveConfig } = await import('../lib/store.mjs');
  const dir = await tmp('mihomo-rollback');
  const engine = new ProxyEngine({ configDir: dir });
  t.after(async () => { await engine.shutdown(); await rm(dir, { recursive: true, force: true }); });
  const proxyPort = await findFreePort();
  const node = { kind: 'node', subId: 'sub_rb', nodeName: 'A' };
  await saveSubscriptionProxies(node.subId, [{ name: 'A', type: 'socks5', server: '127.0.0.1', port: 20311 }], dir);
  await saveConfig({ ...defaultConfig(), proxyPort, mainTarget: node,
    subscriptions: [{ id: node.subId, name: 'rb', url: '', updatedAt: 1, nodeNames: ['A'] }], pinnedNodes: [node] }, dir);
  const before = await engine.toggle(true);
  assert.equal(before.runtime.running, true);
  assert.equal(Object.keys(before.runtime.dedicatedPorts).length, 1);
  const blocker = createTcpServer();
  await new Promise(resolve => blocker.listen(0, '127.0.0.1', resolve));
  t.after(() => blocker.close());
  await assert.rejects(engine.updatePatch({ proxyPort: blocker.address().port }));
  const after = await engine.getState();
  assert.equal(after.runtime.running, true);
  assert.equal(after.config.proxyPort, proxyPort);
  assert.deepEqual(after.runtime.dedicatedPorts, before.runtime.dedicatedPorts);
  assert.equal(after.runtime.targetSynced, true);
  assert.equal(after.magpie.proxy, '@mp_main');
  assert.equal((await readFile(join(dir, 'magpie-proxy', 'config.json'), 'utf8')).includes(`"proxyPort": ${blocker.address().port}`), false);
});

test('管理页展示真实出口、保留未知选择并以足够时间等待宿主恢复', async t => {
  const ui = await readFile(new URL('../ui/app.js', import.meta.url), 'utf8');
  assert.match(ui, /runtime\.actualMainTarget/);
  assert.match(ui, /当前保存的出口不可用，请重新选择/);
  assert.match(ui, /waitForService\(timeoutMs = 60000\)/);
  assert.match(ui, /if \(!val\) return null;/);
  assert.match(ui, /实际出口尚未确认/);
  assert.doesNotMatch(ui, /fetch\("api\/ping", \{ cache: "no-store" \}\)/);
});
