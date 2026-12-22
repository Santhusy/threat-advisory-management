'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {handleCriticalAdvisoryRoutes}=require('../src/routes/critical-advisories');

function harness({db,path,method='GET',payload={},user,teams=[],crossTeam=true,teamIds=['team-a']}){
 let response;
 const actor=user||{id:'admin-1',role:'admin',displayName:'Admin'};
 const handled=handleCriticalAdvisoryRoutes({
  req:{method},res:{},u:{pathname:path},a:{user:actor},
  body:async()=>payload,
  send:(_res,status,data)=>{response={status,data};return true;},
  requireRole:()=>true,db,teams,users:[],crypto,saveDb:()=>{},
  isCrossTeamUser:()=>crossTeam,userTeamSet:()=>new Set(teamIds)
 });
 return Promise.resolve(handled).then(handled=>({handled,...response}));
}

test('Critical Advisory Product Management API creates, edits and deactivates name-only products',async()=>{
 const db={criticalAdvisorySettings:{products:[]}};
 const created=await harness({db,path:'/api/critical-advisory-products',method:'POST',payload:{name:'Device Manager',description:'ignored'}});
 assert.equal(created.status,201);
 assert.equal(created.data.item.name,'Device Manager');
 assert.deepEqual(Object.keys(created.data.item).sort(),['active','createdAt','id','name','updatedAt']);
 const id=created.data.item.id;
 const edited=await harness({db,path:'/api/critical-advisory-products/'+id,method:'PUT',payload:{name:'Device Manager Plus'}});
 assert.equal(edited.status,200);
 assert.equal(edited.data.item.name,'Device Manager Plus');
 const removed=await harness({db,path:'/api/critical-advisory-products/'+id,method:'DELETE'});
 assert.equal(removed.status,200);
 assert.equal(removed.data.item.active,false);
});

test('On-premises workflow creates a draft and records manual communication without sending email',async()=>{
 const track={id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',impactStatus:'Affected',status:'Affected',affectedVersions:'5.0-5.1',fixedVersion:'5.2',products:[{product:'Device Manager'}]};
 const item={id:'case-1',cve:'CVE-2026-12345',component:'OpenSSL',cvss:9.8,publicAdvisoryId:'42G-2026-001',saasStatus:'Affected',deploymentTracks:[track],products:[],events:[]};
 const db={criticalAdvisories:[item],criticalAdvisorySettings:{products:[{id:'p1',name:'Device Manager',active:true}]}};
 const initial=await harness({db,path:'/api/critical-advisories/case-1/workflow/email-draft',method:'POST',payload:{stepId:'initial-notification',deployment:'On-premise',teamId:'team-a',productName:'Device Manager'}});
 assert.equal(initial.status,200);
 assert.match(initial.data.track.communicationPlaybook.steps[0].draft.body,/CVE-2026-12345/);
 assert.equal(initial.data.track.communicationPlaybook.steps[0].draft.status,'Draft Ready');
 const initialSent=await harness({db,path:'/api/critical-advisories/case-1/workflow/communication',method:'POST',payload:{stepId:'initial-notification',deployment:'On-premise',teamId:'team-a',manualSendConfirmed:true,evidence:'Ticket 122'}});
 assert.equal(initialSent.status,200);
 const draft=await harness({db,path:'/api/critical-advisories/case-1/workflow/email-draft',method:'POST',payload:{stepId:'fix-availability',deployment:'On-premise',teamId:'team-a',productName:'Device Manager',fixedVersion:'5.2',downloadLink:'https://example.com/download'}});
 assert.equal(draft.status,200);
 assert.match(draft.data.track.communicationDraft.body,/CVE-2026-12345/);
 assert.equal(draft.data.track.communicationDraft.sentAt,null);
 assert.match(draft.data.track.communicationDraft.body,/Device Manager/);
 assert.doesNotMatch(draft.data.track.communicationDraft.body,/Cloud customers do not need/);
 const completed=await harness({db,path:'/api/critical-advisories/case-1/workflow/communication',method:'POST',payload:{stepId:'fix-availability',deployment:'On-premise',teamId:'team-a',manualSendConfirmed:true,evidence:'Ticket 123'}});
 assert.equal(completed.status,200);
 assert.equal(completed.data.track.communicationStatus,'In Progress');
 assert.equal(completed.data.track.communicationDraft.status,'Completed');
 assert.equal(completed.data.track.communicationDraft.evidence,'Ticket 123');
 assert.equal(completed.data.track.communicationDraft.sentBy,'Admin');
});


test('TAT milestone endpoint records completion actor, timestamp and notes',async()=>{
 const track={id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',status:'Affected'};
 const milestone={id:'engineering-assessment',label:'Engineering impact assessment',owner:'Engineering SPOC',dueAt:'2026-12-09T03:00:00.000Z',status:'Pending',completedAt:null,completedBy:'',notes:''};
 const item={id:'case-tat',cve:'CVE-2026-77777',deploymentTracks:[track],milestones:[milestone],events:[]};
 const db={criticalAdvisories:[item]};
 const result=await harness({db,path:'/api/critical-advisories/case-tat/workflow/milestone',method:'POST',payload:{deployment:'On-premise',teamId:'team-a',milestoneId:'engineering-assessment',status:'Completed',notes:'Engineering confirmed impact'}});
 assert.equal(result.status,200);
 assert.equal(milestone.status,'Completed');
 assert.equal(milestone.completedBy,'Admin');
 assert.ok(milestone.completedAt);
 assert.equal(milestone.notes,'Engineering confirmed impact');
});
test('deployment-specific TAT milestones cannot be updated from another deployment track',async()=>{
 const track={id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',status:'Affected'};
 const milestone={id:'saas-fix',label:'SaaS fix deployed and verified',deployment:'Cloud',status:'Pending',dueAt:'2026-12-12T08:00:00.000Z'};
 const item={id:'case-tat-scope',cve:'CVE-2026-77888',deploymentTracks:[track],milestones:[milestone],events:[]};
 const db={criticalAdvisories:[item]};
 const result=await harness({db,path:'/api/critical-advisories/case-tat-scope/workflow/milestone',method:'POST',payload:{deployment:'On-premise',teamId:'team-a',milestoneId:'saas-fix',status:'Completed'}});
 assert.equal(result.status,403);
});

test('Admin advisory ID settings expose existing sequence and prevent counter rollback',async()=>{
 const db={criticalAdvisories:[{publicAdvisoryId:'42G-2026-006'}],criticalAdvisorySettings:{lastIssuedNumberByYear:{}}};
 const preview=await harness({db,path:'/api/critical-advisory-settings'});
 assert.equal(preview.status,200);
 assert.equal(preview.data.lastIssuedNumber,6);
 assert.equal(preview.data.sequenceConfirmed,false);
 const rollback=await harness({db,path:'/api/critical-advisory-settings',method:'PUT',payload:{lastIssuedNumber:5}});
 assert.equal(rollback.status,409);
 const saved=await harness({db,path:'/api/critical-advisory-settings',method:'PUT',payload:{lastIssuedNumber:6}});
 assert.equal(saved.status,200);
 assert.equal(saved.data.nextAdvisoryId,'42G-2026-007');
});
test('SaaS deployment cannot generate customer email drafts',async()=>{
 const track={id:'SaaS::team-a',deployment:'SaaS',teamId:'team-a',impactStatus:'Affected',status:'Affected',fixedVersion:'2.0'};
 const item={id:'case-2',cve:'CVE-2026-54321',component:'OpenSSL',cvss:9.5,deploymentTracks:[track],events:[]};
 const db={criticalAdvisories:[item],criticalAdvisorySettings:{products:[{id:'p1',name:'Device Manager',active:true}]}};
 const result=await harness({db,path:'/api/critical-advisories/case-2/workflow/email-draft',method:'POST',payload:{deployment:'SaaS',teamId:'team-a',productName:'Device Manager'}});
 assert.equal(result.status,409);
 assert.match(result.data.error,/not generated for SaaS/);
});

test('SaaS resolution does not close a parent advisory while On-premises remains affected',async()=>{
 const tracks=[
  {id:'SaaS::team-a',deployment:'SaaS',teamId:'team-a',impactStatus:'Affected',status:'Affected',fixedVersion:''},
  {id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',impactStatus:'Affected',status:'Affected',fixedVersion:'5.2'}
 ];
 const item={id:'case-3',cve:'CVE-2026-33333',component:'OpenSSL',cvss:9.2,deploymentTracks:tracks,events:[]};
 const db={criticalAdvisories:[item]};
 const result=await harness({db,path:'/api/critical-advisories/case-3/workflow/stage',method:'POST',payload:{deployment:'SaaS',teamId:'team-a',status:'Resolved (Cloud)',fixedVersion:'2.1'}});
 assert.equal(result.status,200);
 assert.equal(item.status,'Partially Affected');
 assert.equal(item.saasStatus,'Resolved (Cloud)');
 assert.equal(item.onPremStatus,'Affected');
 const resolved=await harness({db,path:'/api/critical-advisories/case-3/workflow/stage',method:'POST',payload:{deployment:'On-premise',teamId:'team-a',status:'Resolved',fixedVersion:'5.2'}});
 assert.equal(resolved.status,200);
 assert.equal(item.onPremStatus,'Resolved');
 assert.equal(item.status,'Resolved');
 assert.equal(tracks[1].impactStatus,'Resolved');
});

test('public advisory draft fields can be edited without an approval or publish action',async()=>{
 const track={id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',impactStatus:'Affected',status:'Affected'};
 const item={id:'case-4',cve:'CVE-2026-44444',component:'OpenSSL',cvss:9.8,deploymentTracks:[track],events:[],playbookAdvisoryDraft:{status:'Under Investigation',explanation:'Initial draft',customerAction:'None'}};
 const db={criticalAdvisories:[item]};
 const result=await harness({db,path:'/api/critical-advisories/case-4/workflow/public-draft',method:'PUT',payload:{deployment:'On-premise',teamId:'team-a',explanation:'Updated factual summary',customerAction:'Upgrade when fixed version is available'}});
 assert.equal(result.status,200);
 assert.equal(item.playbookAdvisoryDraft.explanation,'Updated factual summary');
 assert.equal(item.playbookAdvisoryDraft.customerAction,'Upgrade when fixed version is available');
 assert.equal(item.publication?.published,undefined);
 assert.ok(item.events.some(event=>event.type==='Public advisory draft edited'));
});

test('legacy approval, publication and case-level email actions are retired',async()=>{
 const item={id:'case-legacy',cve:'CVE-2026-55555',deploymentTracks:[{id:'onprem-a',deployment:'On-premise',teamId:'team-a',status:'Affected'}],events:[]};
 const db={criticalAdvisories:[item]};
 for(const [path,method] of [
  ['/api/critical-advisories/case-legacy/approvals','POST'],
  ['/api/critical-advisories/case-legacy/advisory/publish','POST'],
  ['/api/critical-advisories/case-legacy/approver-assignments','PUT'],
  ['/api/critical-advisories/case-legacy/onprem-email/draft','POST'],
  ['/api/critical-advisories/case-legacy/onprem-email/art-check','POST'],
  ['/api/critical-advisories/case-legacy/onprem-email/mark-sent','POST']
 ]) {
  const result=await harness({db,path,method,payload:{}});
  assert.equal(result.status,410,path);
 }
});


test('three-step On-premises communication API gates each draft and records each manual send independently',async()=>{
 const track={id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',impactStatus:'Affected',status:'Affected',affectedVersions:'5.0-5.1',products:[{product:'Device Manager'}]};
 const item={id:'case-playbook',cve:'CVE-2026-33330',component:'OpenSSL',cvss:9.8,severity:'Critical',deploymentTracks:[track],events:[]};
 const db={criticalAdvisories:[item],criticalAdvisorySettings:{products:[{id:'p1',name:'Device Manager',active:true}]}};
 const initial=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/email-draft',method:'POST',payload:{stepId:'initial-notification',deployment:'On-premise',teamId:'team-a',productName:'Device Manager'}});
 assert.equal(initial.status,200);
 assert.match(initial.data.track.communicationPlaybook.steps[0].draft.body,/CVE-2026-33330/);
 const prematureFix=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/email-draft',method:'POST',payload:{stepId:'fix-availability',deployment:'On-premise',teamId:'team-a',productName:'Device Manager',fixedVersion:'5.2'}});
 assert.equal(prematureFix.status,400);
 assert.match(prematureFix.data.error,/Complete the initial customer notification/);
 const sentInitial=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/communication',method:'POST',payload:{stepId:'initial-notification',deployment:'On-premise',teamId:'team-a',manualSendConfirmed:true,evidence:'Mail ticket 100'}});
 assert.equal(sentInitial.status,200);
 assert.equal(sentInitial.data.track.communicationPlaybook.steps[0].status,'Completed');
 const fix=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/email-draft',method:'POST',payload:{stepId:'fix-availability',deployment:'On-premise',teamId:'team-a',productName:'Device Manager',fixedVersion:'5.2'}});
 assert.equal(fix.status,200);
 assert.equal(fix.data.track.fixedVersion,'5.2');
 const sentFix=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/communication',method:'POST',payload:{stepId:'fix-availability',deployment:'On-premise',teamId:'team-a',manualSendConfirmed:true,evidence:'Mail ticket 101'}});
 assert.equal(sentFix.status,200);
 const prematureFinal=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/email-draft',method:'POST',payload:{stepId:'final-resolution',deployment:'On-premise',teamId:'team-a',productName:'Device Manager'}});
 assert.equal(prematureFinal.status,400);
 assert.match(prematureFinal.data.error,/Resolve the On-premises track/);
 const resolved=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/stage',method:'POST',payload:{deployment:'On-premise',teamId:'team-a',status:'Resolved',fixedVersion:'5.2',validationEvidence:'QA-123 validated'}});
 assert.equal(resolved.status,200);
 const finalDraft=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/email-draft',method:'POST',payload:{stepId:'final-resolution',deployment:'On-premise',teamId:'team-a',productName:'Device Manager'}});
 assert.equal(finalDraft.status,200);
 assert.match(finalDraft.data.track.communicationPlaybook.steps[2].draft.body,/QA-123 validated/);
 const sentFinal=await harness({db,path:'/api/critical-advisories/case-playbook/workflow/communication',method:'POST',payload:{stepId:'final-resolution',deployment:'On-premise',teamId:'team-a',manualSendConfirmed:true,evidence:'Mail ticket 102'}});
 assert.equal(sentFinal.status,200);
 assert.equal(sentFinal.data.track.communicationStatus,'Completed');
 assert.equal(sentFinal.data.track.communicationPlaybook.steps.every(step=>step.status==='Completed'),true);
});


test('ordinary users can access only tracks whose exact team has Critical Advisory entitlement',async()=>{
 const teams=[
  {id:'team-a',criticalAdvisoryAccess:true},
  {id:'team-b',criticalAdvisoryAccess:false}
 ];
 const tracks=[
  {id:'On-premise::team-a',deployment:'On-premise',teamId:'team-a',status:'Affected'},
  {id:'On-premise::team-b',deployment:'On-premise',teamId:'team-b',status:'Affected'}
 ];
 const item={
  id:'case-mixed-entitlement',cve:'CVE-2026-99991',deploymentTracks:tracks,
  products:[{source:'inventory',inventoryItemId:'inventory-a',teamId:'team-a',deployment:'On-premise'}],
  events:[{id:'event-a',teamId:'team-a'},{id:'event-b',teamId:'team-b'}],milestones:[]
 };
 const db={criticalAdvisories:[item],inventory:[{id:'inventory-a',deployment:'On-premise',teamId:'team-a'}]};
 const user={id:'user-mixed',role:'analyst',teamIds:['team-a','team-b'],displayName:'Mixed-team analyst'};
 const options={db,path:'/api/critical-advisories/case-mixed-entitlement/workflow/stage',method:'POST',user,teams,crossTeam:false,teamIds:user.teamIds};
 const denied=await harness({...options,payload:{deployment:'On-premise',teamId:'team-b',status:'Affected'}});
 assert.equal(denied.status,403);
 assert.equal(tracks[1].status,'Affected');
 const allowed=await harness({...options,payload:{deployment:'On-premise',teamId:'team-a',status:'Affected'}});
 assert.equal(allowed.status,200);
 assert.deepEqual(allowed.data.item.deploymentTracks.map(track=>track.teamId),['team-a']);
 assert.deepEqual(allowed.data.item.products.map(product=>product.teamId),['team-a']);
 assert.ok(allowed.data.item.events.every(event=>!event.teamId||event.teamId==='team-a'));
});
