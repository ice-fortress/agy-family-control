import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalStateDatabase, normalizeOfficialQuotaBuckets, FamilyControlRuntime,
  isRemoteHost, runHealthDoctor, computeAccountBlindId, deriveFamilyKeys, generateDeviceEd25519KeyPair,
  InMemoryVaultProvider, LocalConfigSchema, PERSONAL_BYPASS_ACCOUNT } from '../src/index.ts';

function sandbox(t: TestContext) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fc-boundary-'));

  return dir;
}

test('CLI id/name and legitimate zero are parsed, missing fraction is unknown', () => {
  const result = normalizeOfficialQuotaBuckets({command:{data:{groups:[{buckets:[
    {id:'gemini-5h', name:'Gemini', remaining_fraction:0, reset_time:'2030-02-01T00:00:00Z'},
    {bucket_id:'unknown-5h'}, {bucketId:'invalid', remainingFraction: NaN},
  ]}]}}});
  assert.deepEqual(result.map(b=>[b.bucketId,b.displayName,b.remainingPpm]), [['gemini-5h','Gemini',0]]);
});

test('no grace before enrollment and latest 120 samples are chronological', t => {
  const db = new LocalStateDatabase(sandbox(t));
  t.after(()=>{db.close(); fs.rmSync(path.dirname(db.dbPath),{recursive:true,force:true});});
  db.recordAccountTimelineTransition('a'.repeat(64), 100000);
  assert.equal(db.resolveAccountAtTimestamp(70000,'a'.repeat(64)), PERSONAL_BYPASS_ACCOUNT);
  for (let i=1; i<=140; i++) db.recordQuotaSamplePoint({bucketId:'pool',sampledAtMs:i,remainingPpm:i,resetAtMs:null});
  const recent = db.queryRecentQuotaSamples('pool', 1, 120);
  assert.deepEqual([recent[0].sampledAtMs, recent.at(-1)?.sampledAtMs], [21,140]);
});

async function fixture(t: TestContext, remote=false, authenticated=true) {
  const dir = sandbox(t);
  const familyId = randomUUID();
  const keys = await deriveFamilyKeys('synthetic-test-only', familyId);
  const vault = new InMemoryVaultProvider();
  const kp = await generateDeviceEd25519KeyPair();
  vault.saveFamilyVault(familyId,{kMasterRaw: keys.kMasterRaw,ed25519PrivateKeyPkcs8: kp.privateKeyPkcs8Bytes,createdAtMs: Date.now()});
  const emails = ['a@example.test','b@example.test','c@example.test','d@example.test'];
  const ids = await Promise.all(emails.map(email=>computeAccountBlindId(keys.kBlind,email)));
  const config = LocalConfigSchema.parse({schemaVersion:2, familyId, deviceId:randomUUID(), hubApiBaseUrl:'https://hub.example.test',knownFamilyAccountBlindIds:ids.slice(0,2),personalAccountBlindIds:[ids[2]]});
  fs.writeFileSync(path.join(dir,'config.json'),JSON.stringify(config));
  fs.mkdirSync(path.join(dir,'Antigravity'));
  const state = {index:0, tier:"", status:200, pulseStatus:400, quota:0.92, failQuota:false, calls:[] as string[], pulses:[] as any[], delay:null as null|Promise<void>};
  function login(index:number) {
    state.index=index;
    fs.writeFileSync(path.join(dir,'Antigravity','app_storage.json'),JSON.stringify({'agy.onboarding.lastLoginUsername':emails[index]}));
  }
  if (!remote) login(0);
  const env:NodeJS.ProcessEnv={ANTIGRAVITY_LS_ADDRESS:'127.0.0.1:48888', ...(authenticated ? {ANTIGRAVITY_CSRF_TOKEN:'fixture'} : {}), ...(remote ? {SSH_CONNECTION:'test'} : {})};
  const rt = new FamilyControlRuntime({pluginDataDir:dir,userHomeDir:dir,appDataDir:dir,localAppDataDir:dir,vaultProvider:vault,
    env,
    fetchImpl: async (input,init)=>{
      const url = new URL(String(input));
      if (url.hostname==='127.0.0.1') {
        if(url.pathname.includes('GetUserStatus')) return Response.json({userStatus:{email:emails[state.index],userTier:{id:state.tier}}});
        if(url.pathname.includes('RetrieveUserQuotaSummary')) return Response.json({response:{groups:[{buckets:[{bucketId:'gemini-5h',remainingFraction:state.quota}]}]}},{status:state.failQuota?503:200});
        return Response.json({});
      }
      state.calls.push(url.pathname);
      if(url.pathname.endsWith("/enroll")) return Response.json({ok:true});
      if(url.pathname.endsWith("/roster") && url.hostname === "hub.example.test") {
        return Response.json({familyId,serverTimeMs:Date.now(),policyRevision:1,reconciliation:[],recentViolations:[],
          unmonitoredAnalysis:null,members:[{accountBlindId:ids[0],role:"admin",accessPolicy:"authorized",status:"active",
          pluginInstalled:true,activeStatus:"installed_online",e2eeProfileBlob:null,lastSeenMs:Date.now(),integrityStatus:"verified",
          clientVersion:null,todayUsage:{stepsCount:7,totalTokens:700,costMicroUsd:10},liveWindowUsedPct:12}]});
      }
      const body = JSON.parse(String(init?.body||'{}'));
      if(url.pathname.endsWith('/identity-probe')) {
        assert.deepEqual(Object.keys(body),['accountBlindId']);
        if(state.delay) await state.delay;
        return Response.json({ok:true,accountMatched:true,accessPolicy:body.accountBlindId===ids[1]?'restricted':'authorized',serverTimeMs:Date.now()},{status:state.status});
      }
      if(url.pathname.endsWith('/pulse')) state.pulses.push(body);
      return Response.json({error:'unavailable'},{status:state.pulseStatus});
    }});
  t.after(()=>{rt.close();fs.rmSync(dir,{recursive:true,force:true});});
  return {rt, state, login, ids, dir, config, vault, env};
}

for (const status of [401,403,404,429,503]) test(`unconfirmed ${status} only sends identity probes`,async t=>{
  const {rt,state,login}=await fixture(t);
  state.status=status; login(3);
  const s=await rt.refreshNow();
  assert.ok(state.calls.length>0);
  assert.ok(state.calls.every(p=>p.endsWith('/identity-probe')),state.calls.join(','));
  assert.equal(s.pendingSwitch,true);
  assert.equal(await rt.getFamilyRoster(),null);
  assert.equal(state.pulses.length,0);
});

test('known accounts recheck policy, keep independent samples, and personal mode cannot read roster',async t=>{
  const {rt,state,login}=await fixture(t);
  assert.equal((await rt.refreshNow()).mode,'authorized_family');
  login(1); state.quota=0.17;
  const next=await rt.refreshNow();
  assert.equal(next.mode,'restricted_family');
  assert.ok(!next.spikeAlert);
  login(2); state.calls=[];
  assert.equal((await rt.refreshNow()).mode,'personal_bypass');
  assert.equal(await rt.getFamilyRoster(), null);
  assert.deepEqual(state.calls,[]);
});

test('personal and second-family logins keep the original authorized roster read-only',async t=>{
  const {rt,login,config,state,ids}=await fixture(t);
  assert.equal((await rt.refreshNow()).mode,'authorized_family');
  const next = {familyId:randomUUID(),endpointUrl:'https://second.example.test',
    familyPasskey:'synthetic-second-passphrase',enrollmentCode:'synthetic-enrollment-code'};
  await assert.rejects(rt.enrollFamilyHub(next), /unbound account/);
  login(2);
  assert.equal((await rt.refreshNow()).mode,'personal_bypass');
  state.calls=[];
  const saved=await rt.getReadOnlyFamilies();
  assert.equal(saved[0]?.members[0]?.todayUsage.stepsCount,7);
  assert.deepEqual(state.calls, ['/api/v1/agent/roster']);
  assert.equal((await rt.getSnapshot()).activeAccountBlindId,null);
  const second=await rt.enrollFamilyHub(next);
  assert.equal(second.enrolled,true);
  assert.notEqual(second.deviceId,config.deviceId);
  assert.equal(rt.loadOrCreateConfig().familyId,next.familyId);
  const other = await rt.getSnapshot();
  assert.equal(other.mode,'authorized_family');
  assert.notEqual(other.activeAccountBlindId,ids[0]);
  assert.equal((await rt.getReadOnlyFamilies())[0]?.familyId,config.familyId);
  assert.equal((await rt.getSnapshot()).activeAccountBlindId,other.activeAccountBlindId);
  login(0);
  const restored=await rt.refreshNow();
  assert.equal(restored.activeAccountBlindId,ids[0]);
  assert.equal(rt.loadOrCreateConfig().deviceId,config.deviceId);
  assert.equal(restored.stateTamperDetected,false);
  assert.equal((await rt.getReadOnlyFamilies())[0]?.unavailable,true);
  login(2);
  const returned=await rt.refreshNow();
  assert.equal(returned.activeAccountBlindId,other.activeAccountBlindId);
  assert.equal(returned.stateTamperDetected,false);
  assert.equal(rt.loadOrCreateConfig().deviceId,second.deviceId);
  await rt.selfEraseAndLeaveFamily({forceLocalOnly:true});
  assert.equal(rt.loadOrCreateConfig().familyId,config.familyId);
  login(0);
  assert.equal((await rt.refreshNow()).activeAccountBlindId,ids[0]);
});

test('failed RPC keeps old timestamp and does not resubmit quota',async t=>{
  const {rt,state}=await fixture(t);
  const s=await rt.refreshNow();
  assert.equal(s.buckets[0]?.remainingPpm,920000);
  state.failQuota=true;
  const next=await rt.refreshNow();
  assert.equal(next.quotaUpdatedAtMs,s.quotaUpdatedAtMs);
  assert.equal(next.buckets[0]?.remainingPpm,920000);
  assert.equal(state.pulses.at(-1)?.quotaSample,null);
});

test('A → B → C ignores a delayed probe even when B is a known seat',async t=>{
  const {rt,state,login}=await fixture(t);
  await rt.refreshNow();
  state.calls=[];
  state.pulses=[];
  let release!:()=>void;
  state.delay = new Promise<void>(resolve=>{release=resolve;});
  login(1);
  const old = rt.refreshNow();
  for(let n=0;!state.calls.length && n<200;n++) await new Promise(r=>setTimeout(r,5));
  assert.ok(state.calls.length);
  login(2);
  await rt.refreshNow();
  release();
  await old;
  assert.equal((await rt.getSnapshot()).mode,'personal_bypass');
  assert.equal(rt.readActiveIdentitySnapshot()?.mode,'personal_bypass');
  assert.equal(state.pulses.length,0);
});

test('conflict, sign-out and missing binding material stop all family traffic',async t=>{
  const {rt,state,login,dir,config,vault}=await fixture(t);
  await rt.refreshNow();
  state.calls=[];
  state.index=1;
  assert.equal((await rt.refreshNow()).identityError,'identity_mismatch');
  assert.equal(await rt.startRealtimeWs(),false);
  login(-1);
  const out=await rt.refreshNow();
  assert.equal(out.mode,'signed_out');
  assert.deepEqual(out.buckets,[]);
  assert.equal(out.quotaUpdatedAtMs,0);
  login(0);
  vault.deleteFamilyVault(config.familyId!);
  const missing=new FamilyControlRuntime({pluginDataDir:dir,appDataDir:dir,localAppDataDir:dir,userHomeDir:dir,
    vaultProvider:vault,env:{ANTIGRAVITY_LS_ADDRESS:'127.0.0.1:40885',ANTIGRAVITY_CSRF_TOKEN:'fixture'},
    fetchImpl:async input=>{
      assert.equal(new URL(String(input)).hostname,'127.0.0.1');
      return Response.json({userStatus:{email:'a@example.test'}});
    }});
  try { assert.equal((await missing.refreshNow()).identityError,'binding_key_missing'); }
  finally {missing.close();}
  assert.deepEqual(state.calls,[]);
});

test('revoked pulse clears access, blocks reads, and supports subsequent re-verification',async t=>{
  const {rt,state}=await fixture(t);
  state.pulseStatus=403;
  const revoked=await rt.refreshNow();
  assert.equal(revoked.pendingSwitch,true);
  assert.equal(revoked.syncHealth?.authRevoked,true);
  assert.equal(revoked.activeAccountBlindId,null);
  state.calls=[];
  assert.equal(await rt.getFamilyRoster(),null);
  assert.deepEqual(await rt.listGrantsDecrypted(),[]);
  assert.deepEqual(state.calls,[]);
  state.pulseStatus=400;
  assert.equal((await rt.refreshNow()).mode,'authorized_family');
  assert.equal(state.calls[0], '/api/v1/agent/identity-probe');
});

test('headless host confirms LS login, samples and isolates account switches without desktop storage',async t=>{
  const {rt,state,ids}=await fixture(t,true);
  const first=await rt.refreshNow();
  assert.equal(first.mode,'authorized_family');
  assert.equal(first.activeAccountBlindId, ids[0]);
  assert.equal(first.buckets[0]?.remainingPpm,920000);
  assert.equal(state.pulses.length,1);
  assert.ok(await rt.getFamilyRoster());
  state.index=2;
  assert.equal(await rt.getFamilyRoster(),null);
  assert.equal((await rt.refreshNow()).mode,'personal_bypass');
  assert.equal(state.pulses.length,1);
});
test('address-only remote session cannot claim an identity or publish usage',async t=>{
  const {rt,state}=await fixture(t,true,false);
  const snap=await rt.refreshNow();
  assert.equal(snap.identityError,'remote_ls_auth_missing');
  assert.equal(snap.pendingSwitch,true);
  assert.equal(state.calls.length,0);
});

test('Remote-SSH without an advertised address stays isolated and explains the missing connection',async t=>{
  const {rt,state,env,dir}=await fixture(t,true,false);
  delete env.ANTIGRAVITY_LS_ADDRESS;
  for (const signal of ['SSH_CONNECTION','ANTIGRAVITY_LS_VERSION','SSH_CLIENT']) {
    for (const key of Object.keys(env)) delete env[key];
    env[signal]=signal==='ANTIGRAVITY_LS_VERSION'?'hub-2.41.1':'fixture';
    const snap=await rt.refreshNow();
    assert.equal(snap.identityError,'remote_ls_auth_missing');
    assert.equal(snap.pendingSwitch,true);
    assert.equal(snap.quotaUpdatedAtMs,0);
    assert.equal(snap.activeAccountBlindId,null);
    assert.deepEqual(snap.buckets,[]);
    const report=await rt.checkSwitchSafety({locale:'en'});
    assert.equal(report.status,'unknown');
    assert.match(report.blockers.join(' '),/remote_ls_auth_missing/);
  }
  const doctor=await runHealthDoctor({pluginDataDir:dir,userHomeDir:dir,env,
    checkCloudConnectivity:false,checkSafetyLogs:false});
  assert.match(doctor.redactedDiagnosticsJson,/remote_ls_auth_missing/);
  assert.ok(!doctor.redactedDiagnosticsJson.includes('fixture'));
  assert.equal(state.calls.length,0);
});

test('a headless Linux Hub directory is a remote signal only on Linux without a display',t=>{
  const home=sandbox(t);
  t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
  const opts={env:{},userHomeDir:home};
  assert.equal(isRemoteHost(opts,'linux'),false);
  fs.mkdirSync(path.join(home,'.antigravity-hub-server'));
  assert.equal(isRemoteHost(opts,'linux'),true);
  assert.equal(isRemoteHost(opts,'win32'),false);
  for (const env of [{DISPLAY:':0'},{WAYLAND_DISPLAY:'wayland-0'}]) {
    assert.equal(isRemoteHost({...opts,env},'linux'),false);
  }
});

test('a private Linux launcher handoff works without LS variables and fails closed on expiry or mismatch',
  {skip:process.platform!=='linux'},async t=>{
  const {rt,state,env,dir,ids}=await fixture(t,true,false);
  for(const key of Object.keys(env)) delete env[key];
  fs.mkdirSync(path.join(dir,'.antigravity-hub-server'));
  env.XDG_RUNTIME_DIR=dir;
  const parent=path.join(dir,'agy-family-control');
  fs.mkdirSync(parent,{mode:0o700});
  const file=path.join(parent,'remote-ls.json');
  const valid={pid:process.pid,lsVersion:'hub-2.41.1',address:'127.0.0.1:48888',csrfToken:'fixture',expiresAtMs:Date.now()+60000};
  const write=(overrides={})=>fs.writeFileSync(file,JSON.stringify({...valid,...overrides}),{mode:0o600});
  write();
  const snap=await rt.refreshNow();
  assert.equal(snap.mode,'authorized_family');
  assert.equal(snap.activeAccountBlindId,ids[0]);
  assert.equal(snap.buckets[0]?.remainingPpm,920000);
  assert.equal(state.pulses.length,1);
  assert.ok(!fs.readFileSync(path.join(dir,'quota-state.json'),'utf8').includes('fixture'));
  const reject=async ()=>{
    const result=await rt.refreshNow();
    assert.equal(result.identityError,'remote_ls_auth_missing');
    assert.equal(result.pendingSwitch,true);
    assert.equal(state.pulses.length,1);
  };
  env.ANTIGRAVITY_LS_ADDRESS='127.0.0.1:49999';
  await reject();
  delete env.ANTIGRAVITY_LS_ADDRESS;
  for (const invalid of [{address:'https://example.test:443'}, {expiresAtMs:1}, {pid:0}, {csrfToken:''}]) {
    write(invalid);
    await reject();
  }
  write();
  fs.chmodSync(file,0o644);
  await reject();
  fs.chmodSync(file,0o600);
  fs.renameSync(file,file+'.target');
  fs.symlinkSync(file+'.target',file);
  await reject();
});

test('an unreachable remote LS with both fields is distinct from missing authentication',async t=>{
  const {rt,state,env}=await fixture(t,true);
  env.ANTIGRAVITY_LS_ADDRESS='https://example.test:443';
  assert.equal((await rt.refreshNow()).identityError,'ls_unavailable');
  assert.equal(state.calls.length,0);
});

test('isolated live validation rejects Pro and unknown subscription identities before probing', async t => {
  const initial = { ...process.env };
  t.after(() => { process.env = initial; });
  process.env.AGY_FC_OFFICE_PROFILE = '1';
  process.env.AGY_FC_OFFICE_DEVICE_SLOT = 'desktop';
  const { rt, state } = await fixture(t);
  for (const tier of ['', 'pro']) {
    state.tier = tier;
    const snapshot = await rt.refreshNow();
    assert.equal(snapshot.activeAccountBlindId, null);
    assert.equal(state.calls.length, 0);
  }
  state.tier = 'g1-ultra-tier';
  assert.equal((await rt.refreshNow()).mode, 'authorized_family');
  assert.equal(state.pulses.length, 1);
});
