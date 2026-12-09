'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {createCriticalCase,discoverCriticalCases,normalizeClockStart,resolveT0,exploitabilitySignals,buildMilestones}=require('../src/routes/critical-advisories');

test('critical case creation enforces CVSS 9.0 threshold and matches inventory',()=>{
 const db={inventory:[{id:'inv-1',product:'Console',component:'Node.js',version:'20.1',teamId:'team-a',spocId:'user-a'}],onPremInventory:[],criticalAdvisories:[]};
 assert.throws(()=>createCriticalCase({advisory:{cve:'CVE-2026-1',cvss:8.9},db,crypto}),/CVSS 9.0 or higher/);
 const result=createCriticalCase({advisory:{cve:'CVE-2026-2',component:'Node.js',cvss:9.8,epss:0.45,kev:true},db,user:{id:'admin'},crypto});
 assert.equal(result.created,true);
 assert.equal(result.item.products.length,1);
 assert.equal(result.item.teamId,'team-a');
 assert.equal(result.item.assignedTo,'user-a');
 assert.equal(result.item.highExploitability,true);
 assert.equal(result.item.milestones.length,8);
});

test('critical case creation is idempotent by CVE',()=>{
 const db={inventory:[],onPremInventory:[],criticalAdvisories:[]};
 const advisory={cve:'CVE-2026-3',component:'OpenSSL',cvss:9.1};
 assert.equal(createCriticalCase({advisory,db,crypto}).created,true);
 assert.equal(createCriticalCase({advisory,db,crypto}).created,false);
 assert.equal(db.criticalAdvisories.length,1);
});

test('high exploitability is true when any playbook signal is present',()=>{
 assert.equal(exploitabilitySignals({epss:0.1}).high,true);
 assert.equal(exploitabilitySignals({kev:true}).high,true);
 assert.equal(exploitabilitySignals({vendorExploited:true}).high,true);
 assert.equal(exploitabilitySignals({publicExploit:true}).high,true);
 assert.equal(exploitabilitySignals({epss:0.099,kev:false}).high,false);
});

test('overnight T0 starts at 08:00 in the configured timezone',()=>{
 const result=normalizeClockStart('2026-12-09T01:00:00.000Z','Asia/Kolkata');
 const local=new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Kolkata',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(new Date(result));
 assert.equal(local,'08:00');
});

test('critical clock milestones are calculated from normalized T0',()=>{
 const start='2026-12-09T08:00:00.000Z';
 const milestones=buildMilestones(start);
 assert.equal(milestones[0].dueAt,'2026-12-09T08:30:00.000Z');
 assert.equal(milestones[2].dueAt,'2026-12-09T09:00:00.000Z');
 assert.equal(milestones[7].dueAt,'2026-12-12T08:00:00.000Z');
});

test('automatic discovery creates only qualifying CVSS cases and remains idempotent',()=>{
 const db={advisories:[
  {id:'adv-1',cve:'CVE-2026-10',component:'OpenSSL',cvss:9.2,epss:0.2},
  {id:'adv-2',cve:'CVE-2026-11',component:'NGINX',cvss:8.9,epss:0.9}
 ],inventory:[],onPremInventory:[],criticalAdvisories:[]};
 const first=discoverCriticalCases({db,crypto});
 assert.equal(first.scanned,1);
 assert.equal(first.created,1);
 const second=discoverCriticalCases({db,crypto});
 assert.equal(second.created,0);
 assert.equal(second.existing,1);
 assert.equal(db.criticalAdvisories.length,1);
});
