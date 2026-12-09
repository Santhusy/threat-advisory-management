'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {normalizeCriticalProducts,upsertCriticalProduct,buildOnPremEmailDraft,buildPublicAdvisoryStage,updateManualCommunication,parentWorkflowStatus}=require('../src/services/critical-advisory-workflow');

test('Critical Advisory product catalogue stores names only and prevents duplicates',()=>{
 const first=upsertCriticalProduct([], {name:'SureMDM'}, {now:'2026-12-09T00:00:00Z',crypto});
 assert.equal(first.created,true);
 assert.deepEqual(Object.keys(first.item).sort(),['active','createdAt','id','name','updatedAt']);
 assert.throws(()=>upsertCriticalProduct(first.products,{name:'suremdm'},{now:'2026-12-09T00:00:00Z',crypto}),/already exists/);
 assert.deepEqual(normalizeCriticalProducts([...first.products,{name:'SureMDM'}]).map(row=>row.name),['SureMDM']);
});

test('On-premises email draft requires affected track and tested fixed version',()=>{
 const item={cve:'CVE-2026-1000',cvss:9.8,component:'OpenSSL',publicAdvisoryId:'42G-2026-001',saasStatus:'Affected',onPremComponentType:'customer-managed'};
 const track={deployment:'On-premise',impactStatus:'Affected',affectedVersions:'5.0-5.1',fixedVersion:'5.2',products:[{product:'Device Manager'}]};
 assert.throws(()=>buildOnPremEmailDraft({item,track:{...track,fixedVersion:''},payload:{},now:'2026-12-09T00:00:00Z'}),/fixed On-premise/);
 assert.throws(()=>buildOnPremEmailDraft({item,track:{...track,status:'Resolved'},payload:{},now:'2026-12-09T00:00:00Z'}),/currently affected/);
 assert.throws(()=>buildOnPremEmailDraft({item,track,payload:{},now:'2026-12-09T00:00:00Z'}),/fixed component version/);
 const draft=buildOnPremEmailDraft({item,track,payload:{downloadLink:'https://vendor.example/download',restartVerification:'Restart service',fixedComponentVersion:'3.2.1'},now:'2026-12-09T00:00:00Z'});
 assert.match(draft.subject,/Device Manager/);
 assert.match(draft.body,/CVE-2026-1000/);
 assert.match(draft.body,/5.2/);
 assert.match(draft.body,/3.2.1/);
 assert.doesNotMatch(draft.body,/Cloud customers do not need/);
 assert.equal(draft.status,'Draft Prepared');
 assert.equal(draft.sentAt,null);
});

test('bundled component email directs customers to the fixed product release only',()=>{
 const item={cve:'CVE-2026-1003',cvss:9.8,component:'OpenSSL',onPremComponentType:'bundled'};
 const track={deployment:'On-premise',impactStatus:'Affected',affectedVersions:'5.0',fixedVersion:'5.2',products:[{product:'Device Manager'}]};
 const draft=buildOnPremEmailDraft({item,track,payload:{},now:'2026-12-09T00:00:00Z'});
 assert.match(draft.body,/Upgrade Device Manager On-premise to fixed version 5.2/);
 assert.doesNotMatch(draft.body,/customer-managed component/);
});
test('Cloud no-action statement is included only after Cloud is confirmed safe',()=>{
 const item={cve:'CVE-2026-1001',cvss:9.1,component:'OpenSSL',saasStatus:'Resolved'};
 const track={deployment:'On-premise',impactStatus:'Affected',fixedVersion:'2.0'};
 const draft=buildOnPremEmailDraft({item,track,payload:{},now:'2026-12-09T00:00:00Z'});
 assert.match(draft.body,/Cloud customers do not need to take any action/);
});

test('manual communication completion records actor, time and evidence without sending mail',()=>{
 const track={deployment:'On-premise',communicationDraft:{status:'Draft Prepared'}};
 updateManualCommunication(track,{status:'Completed',manualSendConfirmed:true,evidence:'Ticket 123',comments:'Sent externally'},'Analyst','2026-12-09T01:00:00Z');
 assert.equal(track.communicationDraft.sentBy,'Analyst');
 assert.equal(track.communicationDraft.sentAt,'2026-12-09T01:00:00Z');
 assert.equal(track.communicationDraft.evidence,'Ticket 123');
 assert.equal(track.communicationStatus,'Completed');
 assert.deepEqual(track.communicationDraft.playbookSteps.map(step=>step.status),['Completed','Completed','Completed']);
 assert.throws(()=>updateManualCommunication({deployment:'SaaS',communicationDraft:{}},{status:'Completed',manualSendConfirmed:true,evidence:'x'},'Admin','now'),/only for On-premise/);
 assert.throws(()=>updateManualCommunication({deployment:'On-premise',communicationDraft:{status:'Draft Prepared'}},{status:'Completed',evidence:'Ticket'},'Admin','now'),/Confirm that the email was manually sent/);
 assert.throws(()=>updateManualCommunication({deployment:'On-premise',communicationDraft:{status:'Draft Prepared'}},{status:'Completed',manualSendConfirmed:true},'Admin','now'),/evidence is required/);
});

test('parent advisory remains open until both deployment tracks are resolved or not affected',()=>{
 const item={cve:'CVE-2026-1002',component:'OpenSSL',cvss:9.8,severity:'Critical',clockStartAt:'2026-12-09T00:00:00.000Z',t0At:'2026-12-09T00:00:00.000Z'};
 assert.equal(parentWorkflowStatus([{deployment:'SaaS',status:'Resolved'},{deployment:'On-premise',status:'Affected'}]),'Partially Resolved');
 assert.equal(parentWorkflowStatus([{deployment:'SaaS',status:'Resolved'},{deployment:'On-premise',status:'Resolved'}]),'Resolved');
 assert.equal(parentWorkflowStatus([{deployment:'SaaS',status:'Not Affected'},{deployment:'On-premise',status:'Not Affected'}]),'Not Affected');
 assert.equal(parentWorkflowStatus([{deployment:'SaaS',status:'Resolved (Cloud)'},{deployment:'On-premise',status:'Fix Available (On-premise)'}]),'Partially Resolved');
 assert.equal(parentWorkflowStatus([{deployment:'SaaS',status:'Resolved (Cloud)'},{deployment:'On-premise',status:'Resolved'}]),'Resolved');
 const finalNotAffected=buildPublicAdvisoryStage({item,tracks:[{deployment:'SaaS',status:'Not Affected'},{deployment:'On-premise',status:'Not Affected'}],productName:'Device Manager',now:'2026-12-09T05:00:00.000Z'});
 assert.equal(finalNotAffected.status,'Not Affected');
 const finalResolved=buildPublicAdvisoryStage({item,tracks:[{deployment:'SaaS',status:'Resolved (Cloud)',fixedVersion:'2.1'},{deployment:'On-premise',status:'Resolved',fixedVersion:'5.2'}],productName:'Device Manager',now:'2026-12-09T05:00:00.000Z'});
 assert.equal(finalResolved.status,'Resolved');
});

test('public advisory stages reflect independent Cloud and On-premises progress and the six-hour target',()=>{
 const item={cve:'CVE-2026-1002',component:'OpenSSL',cvss:9.8,severity:'Critical',clockStartAt:'2026-12-09T00:00:00.000Z',t0At:'2026-12-09T00:00:00.000Z'};
 const investigation=buildPublicAdvisoryStage({item,tracks:[{deployment:'SaaS',status:'Under Investigation'}],productName:'Device Manager',now:'2026-12-09T01:00:00.000Z'});
 assert.equal(investigation.status,'Under Investigation');
 assert.equal(investigation.stage1DueAt,'2026-12-09T06:00:00.000Z');
 assert.equal(investigation.stage1TATStatus,'Within target');
 const cloudResolved=buildPublicAdvisoryStage({item,tracks:[{deployment:'SaaS',status:'Resolved (Cloud)',updatedAt:'2026-12-09T02:00:00.000Z'},{deployment:'On-premise',status:'Affected',affectedVersions:'5.0'}],productName:'Device Manager',now:'2026-12-09T03:00:00.000Z'});
 assert.equal(cloudResolved.status,'Affected / Resolved (Cloud)');
 assert.match(cloudResolved.explanation,/SaaS deployment has been fixed/);
 const onPremFix=buildPublicAdvisoryStage({item,tracks:[{deployment:'SaaS',status:'Resolved (Cloud)'},{deployment:'On-premise',status:'Fix Available (On-premise)',fixedVersion:'5.2',affectedVersions:'5.0',communicationStatus:'Completed'}],productName:'Device Manager',now:'2026-12-09T04:00:00.000Z'});
 assert.equal(onPremFix.status,'Fix Available (On-premise)');
 const saasStillAffected=buildPublicAdvisoryStage({item,tracks:[{deployment:'SaaS',status:'Affected',impactStatus:'Affected',affectedVersions:'2.0'},{deployment:'On-premise',status:'Resolved',impactStatus:'Resolved',fixedVersion:'5.2'}],productName:'Device Manager',now:'2026-12-09T05:00:00.000Z'});
 assert.equal(saasStillAffected.status,'Affected');
 assert.match(saasStillAffected.explanation,/2.0/);
 assert.match(onPremFix.explanation,/Customers have been sent upgrade instructions/);
});

test('public advisory draft keeps SaaS impact visible when On-premises has a fix available',()=>{
 const item={cve:'CVE-2026-88888',component:'OpenSSL',cvss:9.8,severity:'Critical',clockStartAt:'2026-12-09T00:00:00.000Z',t0At:'2026-12-09T00:00:00.000Z'};
 const result=buildPublicAdvisoryStage({
  item,
  tracks:[
   {deployment:'SaaS',status:'Affected',impactStatus:'Affected',affectedVersions:'2.0-2.1'},
   {deployment:'On-premise',status:'Fix Available (On-premise)',impactStatus:'Affected',affectedVersions:'5.0',fixedVersion:'5.2'}
  ],
  productName:'Device Manager',
  now:'2026-12-09T05:00:00Z'
 });
 assert.equal(result.status,'Affected');
 assert.match(result.explanation,/SaaS \/ Cloud/);
 assert.match(result.explanation,/fixed On-premises version is available/);
 assert.match(result.affectedProductsVersions,/SaaS \/ Cloud: affected/);
 assert.match(result.fixedVersion,/5.2/);
});
