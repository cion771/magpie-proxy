import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { ProxyEngine } from '../lib/engine.mjs';
import { buildMihomoRuntimePlan, findFreePort } from '../lib/mihomo.mjs';
import { applyToMagpieSettings, readMagpieSettings, restoreMagpieSettings } from '../lib/magpie-sync.mjs';
import { configFilePath, defaultConfig, loadConfig, normalizeConfig, saveConfig } from '../lib/store.mjs';
import { loadSubscriptionProxies, saveSubscriptionProxies } from '../lib/subscription.mjs';
import { matchDomainRules } from '../lib/lite-proxy.mjs';

const primary = {kind:'external',id:'one'};
const secondary = {kind:'external',id:'two'};
const direct = {kind:'direct'};
const node = {kind:'node',subId:'sub_test',nodeName:'old'};
const ext = [primary, secondary].map(({id},i)=>({id,name:id,protocol:'http',host:'127.0.0.1',port:20101+i}));
async function setup(t, overrides={}, forceLite=false) {
  const dir = await mkdtemp(join(tmpdir(), 'mp-recovery-'));
  const engine = new ProxyEngine({configDir:dir, options:{forceLite}});
  t.after(async()=>{await engine.shutdown(); await rm(dir,{recursive:true,force:true});});
  await saveConfig({...defaultConfig(), proxyPort:await findFreePort(), externalProxies:ext, mainTarget:primary, ...overrides}, dir);
  return engine;
}
async function waitFor(check, timeout=4500) {
  const deadline=Date.now()+timeout;
  while (!check() && Date.now()<deadline) await delay(35);
  assert.ok(check(), '未在期限内恢复');
}

test('回归：缓存中的旧选择不会覆盖配置主出口', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'mp-plan-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const cfg=normalizeConfig({...defaultConfig(),externalProxies:ext,mainTarget:primary});
  const plan=await buildMihomoRuntimePlan(cfg,{configDir:dir});
  assert.equal(plan.doc.profile?.['store-selected'],false);
});

test('回归：缺失的主出口和启用规则目标拒绝隐式降级', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'mp-ref-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const missing={kind:'node',subId:'gone',nodeName:'removed'};
  const cfg=normalizeConfig({...defaultConfig(),mainTarget:missing});
  await assert.rejects(()=>buildMihomoRuntimePlan(cfg,{configDir:dir}),/主出口/);
  const cfg2=normalizeConfig({...defaultConfig(),rules:[{type:'domain',pattern:'example.test',action:'target',target:missing,enabled:true}]});
  await assert.rejects(()=>buildMihomoRuntimePlan(cfg2,{configDir:dir}),/规则/);
});

test('回归：实际出口与保存值不一致时状态如实报告，切换异常不丢原出口', async t => {
  const e=await setup(t);
  const state=await e.toggle(true);
  assert.deepEqual(state.runtime.actualMainTarget,primary);
  assert.equal(state.runtime.targetSynced,true);
  const real=e.mihomo.selectMainOutbound.bind(e.mihomo);
  await real(secondary);
  const mismatch=await e.getState();
  assert.deepEqual(mismatch.runtime.actualMainTarget,secondary);
  assert.equal(mismatch.runtime.targetSynced,false);
  await e.selectMainTarget(primary);
  e.mihomo.selectMainOutbound=async target=>{
    const result=await real(target);
    if(target.id==='two') throw Error('控制响应丢失');
    return result;
  };
  await assert.rejects(e.selectMainTarget(secondary),/控制响应丢失/);
  assert.deepEqual((await loadConfig(e.configDir)).mainTarget,primary);
  assert.deepEqual(await e.mihomo.currentMainTarget(),primary);
  e.mihomo.selectMainOutbound=real;
  const after=await e.selectMainTarget(secondary);
  assert.equal(after.runtime.targetSynced,true);
  assert.equal(after.runtime.pid,state.runtime.pid);
  assert.deepEqual((await loadConfig(e.configDir)).mainTarget,secondary);
});

test('回归：轻量模式主出口直连时导入订阅失败应保留原监听和配置', async t => {
  const e=await setup(t,{mainTarget:direct,mihomoPath:join(tmpdir(),'mp-not-installed.exe')},true);
  await e.toggle(true);
  await assert.rejects(e.importSubscription({content:'socks5://127.0.0.1:20001#new'}),/mihomo|内核/);
  assert.equal(e.lite.running,true);
  assert.equal((await e.getState()).magpie.proxy,'@mp_main');
  assert.deepEqual((await loadConfig(e.configDir)).mainTarget,direct);
  assert.equal((await loadConfig(e.configDir)).subscriptions.length,0);
});

test('回归：删除仍被主出口或规则引用的外部代理和订阅应拒绝', async t => {
  const e=await setup(t);
  await e.importSubscription({content:'socks5://127.0.0.1:20001#old'});
  await assert.rejects(e.removeExternalProxy('one'),/主出口/);
  const sub=e.config.subscriptions[0];
  const target={...node,subId:sub.id};
  await e.updatePatch({rules:[{type:'domain',pattern:'example.test',action:'target',target,enabled:true}]});
  await assert.rejects(e.removeSubscription(sub.id),/规则/);
  assert.equal((await loadSubscriptionProxies(sub.id,e.configDir)).length,1);
  assert.equal(e.config.externalProxies.length,2);
});

test('回归：拒绝覆盖仍属于 keep 模式的 Magpie 同步代理', async t => {
  const dir=await mkdtemp(join(tmpdir(),'mp-keep-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  await writeFile(join(dir,'settings.json'),JSON.stringify({proxy:'http://127.0.0.1:7999',syncProxy:'http://127.0.0.1:12001'}));
  const cfg=normalizeConfig({...defaultConfig(),proxyPort:17890});
  const runtime={mainPort:17890,dedicatedPorts:new Map()};
  const first=await applyToMagpieSettings(cfg,runtime,dir);
  const applied=await readMagpieSettings(dir);
  applied.syncProxy='http://127.0.0.1:12002';
  await writeFile(join(dir,'settings.json'),JSON.stringify(applied));
  await applyToMagpieSettings({...cfg,magpieBackup:first.backup},runtime,dir);
  assert.equal((await readMagpieSettings(dir)).syncProxy,'http://127.0.0.1:12002');
  await restoreMagpieSettings({...cfg,magpieBackup:first.backup},dir);
  const restored=await readMagpieSettings(dir);
  assert.equal(restored.proxy,'http://127.0.0.1:7999');
  assert.equal(restored.syncProxy,'http://127.0.0.1:12002');
});

test('回归：内核崩溃自动恢复同端口，手动关闭后不再启动', async t => {
  const e=await setup(t,{mainTarget:node,subscriptions:[{id:node.subId,nodeNames:['old']}],pinnedNodes:[node]});
  await saveSubscriptionProxies(node.subId,[{name:'old',type:'socks5',server:'127.0.0.1',port:20003}],e.configDir);
  const first=await e.toggle(true);
  const started=Date.now();
  e.mihomo.child.kill();
  await waitFor(()=>e.mihomo.pid && e.mihomo.pid!==first.runtime.pid && !e.recovering);
  const second=await e.getState();
  t.diagnostic(`内核恢复用时 ${Date.now()-started} ms`);
  assert.equal(second.runtime.running,true);
  assert.equal(second.runtime.targetSynced,true);
  assert.deepEqual(second.runtime.dedicatedPorts,first.runtime.dedicatedPorts);
  e.mihomo.child.kill();
  await waitFor(()=>e.recovering);
  await e.toggle(false);
  await delay(1150);
  assert.equal(e.mihomo.running,false);
  assert.equal((await e.getState()).runtime.recovering,false);
});

test('回归：候选端口冲突时回滚原监听、代理配置与保存值', async t => {
  const e=await setup(t,{},true);
  const first=await e.toggle(true);
  const blocker=createTcpServer();
  await new Promise(resolve=>blocker.listen(0,'127.0.0.1',resolve));
  t.after(()=>blocker.close());
  await assert.rejects(e.updatePatch({proxyPort:blocker.address().port}));
  assert.equal(e.lite.running,true);
  assert.equal(e.lite.port,first.config.proxyPort);
  assert.equal((await loadConfig(e.configDir)).proxyPort,first.config.proxyPort);
  assert.equal((await e.getState()).magpie.proxy,'@mp_main');
});

test('回归：损坏配置时状态可读且写操作不覆盖文件', async t => {
  const e=await setup(t);
  const file=configFilePath(e.configDir);
  await writeFile(file,'{bad json');
  const state=await e.getState();
  assert.ok(state.runtime.lastError);
  await assert.rejects(e.toggle(true));
  assert.equal(await readFile(file,'utf8'),'{bad json');
});

test('回归：Mihomo 管理端口被占用时不初始化引擎', async t => {
  const dir=await mkdtemp(join(tmpdir(),'mp-port-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const {startServer}=await import('../lib/server.mjs');
  const blocker=createTcpServer();
  await new Promise(resolve=>blocker.listen(0,'127.0.0.1',resolve));
  t.after(()=>blocker.close());
  let inits=0;
  await assert.rejects(()=>startServer({configDir:dir,port:blocker.address().port,engine:{init:async()=>{inits++;},shutdown:async()=>{},getState:async()=>({})}}),/EADDRINUSE/);
  assert.equal(inits,0);
});
