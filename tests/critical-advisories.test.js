'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const {createCriticalCase,refreshCriticalCase,discoverCriticalCases,criticalAdvisorySourceUrl,normalizeClockStart,resolveT0,normalizeEpss,exploitabilitySignals,buildMilestones,nextMondayAtNine,nextPublicAdvisoryId,makeAdvisoryDraft,allApprovalsApproved,priorApprovalsComplete,distinctEmailApprovers,onPremEmailReadyToSend,cloudFixMilestoneComplete,inventoryMatches,isCriticalRiskEligible,handleCriticalAdvisoryRoutes}=require('../src/routes/critical-advisories');


test('critical advisory source URL resolves the original feed reference and rejects unsafe schemes',()=>{
 const advisories=[{cve:'CVE-2026-SOURCE',url:'javascript:alert(1)',references:[{url:'https://vendor.example/security/CVE-2026-SOURCE'}]}];
 assert.equal(criticalAdvisorySourceUrl({cve:'CVE-2026-SOURCE'},advisories),'https://vendor.example/security/CVE-2026-SOURCE');
 assert.equal(criticalAdvisorySourceUrl({cve:'CVE-2026-MISSING'},advisories),'');
 assert.equal(criticalAdvisorySourceUrl({cve:'CVE-2026-80325'},[]),'https://www.cve.org/CVERecord?id=CVE-2026-80325');
 assert.equal(criticalAdvisorySourceUrl({cve:'CVE-2026-SOURCE',sourceUrl:'https://nvd.nist.gov/vuln/detail/CVE-2026-SOURCE'},advisories),'https://nvd.nist.gov/vuln/detail/CVE-2026-SOURCE');
});

test('dedicated critical risk threshold calculates risk priority independently of inventory-based module eligibility',()=>{
 const settings={cvssThreshold:9,severity:'Critical'};
 assert.equal(isCriticalRiskEligible({cvss:9,severity:'Critical'},settings),true);
 assert.equal(isCriticalRiskEligible({cvss:9.8,reportedSeverity:'Critical',severity:'Critical'},settings),true);
 assert.equal(isCriticalRiskEligible({cvss:8.9,severity:'Critical'},settings),false);
 assert.equal(isCriticalRiskEligible({cvss:9.9,severity:'High'},settings),false);
 assert.equal(isCriticalRiskEligible({cvss:10,severity:'Medium'},settings),false);
 assert.equal(isCriticalRiskEligible({cvss:null,severity:'Critical'},settings),false);
 assert.equal(isCriticalRiskEligible({cvss:9.2,severity:'Critical'},{cvssThreshold:9.5,severity:'Critical'}),false);
});

test('critical case stores source-reported severity separately from computed severity',()=>{
 const db={inventory:[{id:'inv-severity',product:'Gateway',component:'OpenSSL',deployment:'SaaS',teamId:'team-a'}],onPremInventory:[],criticalAdvisories:[]};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-SEVERITY',component:'OpenSSL',cvss:9.4,severity:'Critical'},db,crypto});
 assert.equal(result.item.severity,'Critical');
 assert.equal(result.item.reportedSeverity,'Critical');
});

test('new critical cases immediately receive a Stage 1 public advisory draft and six-hour TAT',()=>{
 const db={inventory:[{id:'inv-stage1',product:'Device Manager',component:'OpenSSL',version:'3.2',deployment:'Both',teamId:'team-a'}],onPremInventory:[],criticalAdvisories:[],criticalAdvisorySettings:{lastIssuedNumberByYear:{2026:0}}};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-STAGE1',component:'OpenSSL',cvss:9.8},db,crypto,now:'2026-12-09T00:00:00.000Z',timeZone:'Asia/Kolkata'});
 assert.equal(result.item.publicAdvisoryId,'42G-2026-001');
 assert.equal(result.item.playbookAdvisoryDraft.status,'Under Investigation');
 assert.equal(result.item.playbookAdvisoryDraft.stage1DueAt,'2026-12-09T08:30:00.000Z');
 assert.equal(result.item.playbookAdvisoryDraft.stage1TATStatus,'Within target');
 assert.equal(db.criticalAdvisorySettings.lastIssuedNumberByYear[2026],1);
});

test('new critical cases still get a Stage 1 draft when the advisory ID sequence awaits Admin confirmation',()=>{
 const db={inventory:[{id:'inv-stage1-no-seq',product:'Device Manager',component:'OpenSSL',version:'3.2',deployment:'SaaS',teamId:'team-a'}],onPremInventory:[],criticalAdvisories:[],criticalAdvisorySettings:{products:[]}};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-STAGE1-PENDING',component:'OpenSSL',cvss:9.8},db,crypto,now:'2026-12-09T00:00:00.000Z',timeZone:'Asia/Kolkata'});
 assert.equal(result.item.publicAdvisoryId,'');
 assert.equal(result.item.playbookAdvisoryDraft.status,'Under Investigation');
 assert.equal(result.item.playbookAdvisoryDraft.advisoryId,'Pending advisory ID allocation');
 assert.equal(result.item.playbookAdvisoryDraft.stage1DueAt,'2026-12-09T08:30:00.000Z');
});

test('existing critical cases are backfilled with Stage 1 drafts during discovery refresh',()=>{
 const existing={id:'existing-stage1',cve:'CVE-2026-EXISTING-STAGE1',component:'OpenSSL',cvss:9.8,severity:'Critical',reportedAt:'2026-12-09T00:00:00.000Z',t0At:'2026-12-09T00:00:00.000Z',clockStartAt:'2026-12-09T00:00:00.000Z',products:[{inventoryItemId:'inv-existing-stage1',product:'Device Manager',component:'OpenSSL',version:'3.2',deployment:'SaaS',teamId:'team-a',spocId:'spoc-a',source:'inventory'}],deploymentTracks:[{id:'SaaS::team-a',deployment:'SaaS',teamId:'team-a',assignedTo:'spoc-a',inventoryItemIds:['inv-existing-stage1'],products:[],status:'Under Investigation',impactStatus:'Suspected',affectedVersions:'3.2'}],events:[]};
 const db={inventory:[{id:'inv-existing-stage1',product:'Device Manager',component:'OpenSSL',version:'3.2',deployment:'SaaS',teamId:'team-a',spocId:'spoc-a'}],onPremInventory:[],criticalAdvisories:[existing],criticalAdvisorySettings:{lastIssuedNumberByYear:{2026:4}}};
 const changed=refreshCriticalCase(existing,{cve:existing.cve,component:'OpenSSL'}, {db,crypto,now:'2026-12-09T01:00:00.000Z',timeZone:'Asia/Kolkata'});
 assert.equal(changed,true);
 assert.equal(existing.publicAdvisoryId,'42G-2026-005');
 assert.equal(existing.playbookAdvisoryDraft.status,'Under Investigation');
 assert.equal(existing.playbookAdvisoryDraft.stage1DueAt,'2026-12-09T06:00:00.000Z');
 assert.equal(db.criticalAdvisorySettings.lastIssuedNumberByYear[2026],5);
});

test('critical case creation is inventory-driven regardless of CVSS score',()=>{
 const db={inventory:[{id:'inv-1',product:'Console',component:'Node.js',version:'20.1',deployment:'SaaS',teamId:'team-a',spocId:'user-a'}],onPremInventory:[],criticalAdvisories:[]};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-1',component:'Node.js',cvss:4.2,epss:0.01,kev:false},db,user:{id:'admin'},crypto});
 assert.equal(result.created,true);
 assert.equal(result.item.products.length,1);
 assert.equal(result.item.teamId,'team-a');
 assert.equal(result.item.assignedTo,'user-a');
 assert.equal(result.item.highExploitability,false);
 assert.equal(result.item.deploymentTracks.length,1);
 assert.equal(result.item.deploymentTracks[0].deployment,'SaaS');
 assert.equal(result.item.deploymentTracks[0].assignedTo,'user-a');
 assert.equal(Object.hasOwn(result.item,'warRoomStatus'),false);
 assert.equal(Object.hasOwn(result.item,'milestones'),true);
 assert.ok(result.item.milestones.some(step=>step.id==='engineering-assessment'));
});

test('inventory components marked Both create independent SaaS and On-premise tracks',()=>{
 const db={inventory:[{id:'inv-both',product:'Gateway',component:'OpenSSL',version:'3.2',deployment:'Both',teamId:'team-a',spocId:'user-a'}],onPremInventory:[],criticalAdvisories:[]};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-BOTH',component:'OpenSSL',cvss:9.8},db,crypto});
 assert.deepEqual(result.item.deploymentTracks.map(track=>track.deployment).sort(),['On-premise','SaaS']);
 assert.equal(result.item.deploymentTracks.find(track=>track.deployment==='SaaS').products[0].inventoryItemId,'inv-both');
 assert.equal(result.item.deploymentTracks.find(track=>track.deployment==='On-premise').products[0].inventoryItemId,'inv-both');
 assert.equal(result.item.products.length,2);
});

test('Both inventory supports independent SaaS and On-premise teams and SPOCs',()=>{
 const db={inventory:[{
  id:'inv-both-independent',product:'Gateway',component:'OpenSSL',version:'3.2',deployment:'Both',
  teamId:'legacy-team',spocId:'legacy-spoc',
  saasTeamId:'team-saas',saasSpocId:'spoc-saas',
  onPremTeamId:'team-onprem',onPremSpocId:'spoc-onprem'
 }],onPremInventory:[],criticalAdvisories:[]};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-BOTH-OWNERS',component:'OpenSSL',cvss:1.2},db,crypto});
 const saas=result.item.deploymentTracks.find(track=>track.deployment==='SaaS');
 const onPrem=result.item.deploymentTracks.find(track=>track.deployment==='On-premise');
 assert.equal(saas.teamId,'team-saas');
 assert.equal(saas.assignedTo,'spoc-saas');
 assert.equal(onPrem.teamId,'team-onprem');
 assert.equal(onPrem.assignedTo,'spoc-onprem');
 assert.deepEqual(result.item.teamIds.sort(),['team-onprem','team-saas']);
 assert.equal(saas.products[0].inventoryItemId,'inv-both-independent');
 assert.equal(onPrem.products[0].inventoryItemId,'inv-both-independent');
});

test('critical case creation is idempotent by CVE when eligible inventory matches',()=>{
 const db={inventory:[{id:'inv-idem',component:'OpenSSL',deployment:'SaaS',teamId:'team-a'}],onPremInventory:[],criticalAdvisories:[]};
 const advisory={cve:'CVE-2026-3',component:'OpenSSL',cvss:9.1};
 assert.equal(createCriticalCase({advisory,db,crypto}).created,true);
 assert.equal(createCriticalCase({advisory,db,crypto}).created,false);
 assert.equal(db.criticalAdvisories.length,1);
});


test('components without SaaS or On-premise inventory scope are excluded',()=>{
 const db={inventory:[
  {id:'missing-scope',component:'Exchange Server',teamId:'team-a'},
  {id:'unknown-scope',component:'Exchange Server',deployment:'Unknown',teamId:'team-b'},
  {id:'other-scope',component:'Exchange Server',deployment:'Lab',teamId:'team-c'}
 ],onPremInventory:[],criticalAdvisories:[]};
 assert.deepEqual(inventoryMatches(db,{component:'Exchange Server'}),[]);
 const result=discoverCriticalCases({db:{...db,advisories:[{cve:'CVE-2026-EX',component:'Exchange Server',cvss:10}]},crypto});
 assert.equal(result.created,0);
 assert.equal(result.unmatched,1);
});

test('None deployment inventory remains recorded but is excluded from Critical Advisory Management',()=>{
 const db={inventory:[{id:'inv-none',component:'Exchange Server',deployment:'None',teamId:'team-general'}],onPremInventory:[],criticalAdvisories:[],advisories:[{cve:'CVE-2026-NONE',component:'Exchange Server',cvss:10}]};
 assert.deepEqual(inventoryMatches(db,{component:'Exchange Server'}),[]);
 const result=discoverCriticalCases({db,crypto});
 assert.equal(result.created,0);
 assert.equal(result.unmatched,1);
 assert.equal(db.criticalAdvisories.length,0);
});

test('normal advisory discovery safely handles an empty inventory without creating critical cases',()=>{
 const db={advisories:[{cve:'CVE-2026-EMPTY',component:'OpenSSL',cvss:10}],inventory:[],onPremInventory:[],criticalAdvisories:[]};
 const result=discoverCriticalCases({db,crypto});
 assert.equal(result.scanned,1);
 assert.equal(result.created,0);
 assert.equal(result.unmatched,1);
 assert.equal(db.criticalAdvisories.length,0);
});

test('same CVE creates independent ownership tracks for multiple teams in one deployment',()=>{
 const db={inventory:[
  {id:'exchange-saas-it',component:'Exchange Server',deployment:'SaaS',teamId:'it',spocId:'it-spoc'},
  {id:'exchange-saas-app',component:'Exchange Server',deployment:'SaaS',teamId:'app',spocId:'app-spoc'},
  {id:'exchange-onprem-prod',component:'Exchange Server',deployment:'On-premise',teamId:'xyz',spocId:'xyz-spoc'}
 ],onPremInventory:[],criticalAdvisories:[]};
 const result=createCriticalCase({advisory:{cve:'CVE-2026-EXCHANGE',component:'Exchange Server',cvss:2.1},db,crypto});
 assert.equal(result.item.products.length,3);
 assert.deepEqual(result.item.deploymentTracks.map(track=>track.id).sort(),['On-premise::xyz','SaaS::app','SaaS::it']);
 assert.equal(result.item.deploymentTracks.find(track=>track.id==='SaaS::it').products[0].inventoryItemId,'exchange-saas-it');
 assert.equal(result.item.deploymentTracks.find(track=>track.id==='SaaS::app').products[0].inventoryItemId,'exchange-saas-app');
});



test('a case loses its inventory ownership tracks when its component is changed to an ineligible scope',()=>{
 const db={inventory:[{id:'inv-scope-change',component:'Exchange Server',deployment:'SaaS',teamId:'team-a',spocId:'spoc-a'}],onPremInventory:[],criticalAdvisories:[],advisories:[]};
 const advisory={cve:'CVE-2026-SCOPE',component:'Exchange Server',cvss:9.9};
 const created=createCriticalCase({advisory,db,crypto});
 db.inventory[0].deployment='Unknown';
 db.advisories=[advisory];
 const result=discoverCriticalCases({db,crypto});
 assert.equal(result.updated,1);
 assert.equal(created.item.products.length,0);
 assert.equal(created.item.deploymentTracks.length,0);
 assert.deepEqual(created.item.teamIds,[]);
});

test('inventory ownership changes synchronize the existing CVE track to the new team and SPOC',()=>{
 const db={inventory:[{id:'inv-owner-change',component:'Exchange Server',deployment:'SaaS',teamId:'team-old',spocId:'spoc-old'}],onPremInventory:[],criticalAdvisories:[],advisories:[]};
 const advisory={cve:'CVE-2026-OWNER',component:'Exchange Server',cvss:5.4};
 const created=createCriticalCase({advisory,db,crypto});
 assert.equal(created.item.deploymentTracks[0].teamId,'team-old');
 db.inventory[0].teamId='team-new';
 db.inventory[0].spocId='spoc-new';
 db.advisories=[advisory];
 const refreshed=discoverCriticalCases({db,crypto});
 assert.equal(refreshed.updated,1);
 assert.deepEqual(created.item.teamIds,['team-new']);
 assert.equal(created.item.deploymentTracks.length,1);
 assert.equal(created.item.deploymentTracks[0].teamId,'team-new');
 assert.equal(created.item.deploymentTracks[0].assignedTo,'spoc-new');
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

test('automatic discovery creates inventory-matched cases regardless of CVSS and remains idempotent',()=>{
 const db={advisories:[
  {id:'adv-1',cve:'CVE-2026-10',component:'OpenSSL',cvss:9.2,epss:0.2},
  {id:'adv-2',cve:'CVE-2026-11',component:'NGINX',cvss:9.4,epss:0.9},
  {id:'adv-3',cve:'CVE-2026-12',component:'Node.js',cvss:8.9,epss:0.9}
 ],inventory:[{id:'inv-1',product:'Console',component:'OpenSSL',version:'3.0',deployment:'SaaS',teamId:'team-a',spocId:'user-a'}],onPremInventory:[],criticalAdvisories:[]};
 db.inventory[0].deployment='SaaS';
 const first=discoverCriticalCases({db,crypto});
 assert.equal(first.scanned,3);
 assert.equal(first.created,1);
 assert.equal(first.unmatched,2);
 assert.equal(db.criticalAdvisories.length,1);
 assert.equal(db.criticalAdvisories[0].teamId,'team-a');
 assert.equal(db.criticalAdvisories[0].assignedTo,'user-a');
 const second=discoverCriticalCases({db,crypto});
 assert.equal(second.created,0);
 assert.equal(second.existing,1);
 assert.equal(second.unmatched,2);
 assert.equal(db.criticalAdvisories.length,1);
});

test('unmatched advisory is automatically converted to a case when inventory is later added',()=>{
 const db={advisories:[{id:'adv-4',cve:'CVE-2026-13',component:'NGINX',cvss:9.7}],inventory:[],onPremInventory:[],criticalAdvisories:[]};
 assert.equal(discoverCriticalCases({db,crypto}).unmatched,1);
 assert.equal(db.criticalAdvisories.length,0);
 db.inventory.push({id:'inv-2',product:'Gateway',component:'NGINX',deployment:'On-premise',teamId:'team-b',spocId:'user-b'});
 const result=discoverCriticalCases({db,crypto});
 assert.equal(result.created,1);
 assert.equal(db.criticalAdvisories[0].teamId,'team-b');
 assert.equal(db.criticalAdvisories[0].assignedTo,'user-b');
});

test('adding inventory later synchronizes an existing manually created critical advisory',()=>{
 const db={advisories:[],inventory:[{id:'inv-new',product:'Gateway',component:'OpenSSL',version:'3.2',deployment:'Both',teamId:'team-a',spocId:'user-a'}],onPremInventory:[],criticalAdvisories:[{id:'case-manual',cve:'CVE-2026-MANUAL',component:'OpenSSL',cvss:9.8,epss:null,kev:false,vendorExploited:false,publicExploit:false,highExploitability:false,deployment:'Unknown',teamIds:[],teamId:'',assignedTo:'',products:[],deploymentTracks:[],events:[],updatedAt:'2026-12-09T00:00:00.000Z'}]};
 const result=discoverCriticalCases({db,crypto});
 assert.equal(result.updated,1);
 assert.deepEqual(db.criticalAdvisories[0].deploymentTracks.map(track=>track.deployment).sort(),['On-premise','SaaS']);
 assert.equal(db.criticalAdvisories[0].products.length,2);
});

test('EPSS accepts decimal and percentage formats',()=>{
 assert.equal(normalizeEpss(0.45),0.45);
 assert.equal(normalizeEpss('45%'),0.45);
 assert.equal(normalizeEpss(45),0.45);
 assert.equal(normalizeEpss('2%'),0.02);
 assert.equal(normalizeEpss('unknown'),null);
 assert.equal(exploitabilitySignals({epss:'10%'}).high,true);
});

test('low-exploitability and on-premise scenarios receive their own milestones',()=>{
 const start='2026-12-09T02:30:00.000Z';
 const low=buildMilestones(start,false,{deployment:'Cloud',highExploitability:false,timeZone:'Asia/Kolkata'});
 assert.ok(low.some(step=>step.id==='low-exploitability-fix'&&step.dueAt==='2026-12-23T02:30:00.000Z'));
 assert.ok(low.some(step=>step.id==='kev-weekly-recheck'));
 const bundled=buildMilestones(start,false,{deployment:'On-premise',highExploitability:true,onPremComponentType:'bundled'});
 assert.equal(bundled.find(step=>step.id==='onprem-patch-ready').dueAt,'2026-12-16T02:30:00.000Z');
 const managed=buildMilestones(start,false,{deployment:'On-premise',highExploitability:true,onPremComponentType:'customer-managed'});
 assert.equal(managed.find(step=>step.id==='customer-managed-compatibility').dueAt,'2026-12-09T05:30:00.000Z');
 assert.ok(!managed.some(step=>step.id==='onprem-patch-ready'));
 const unknown=buildMilestones(start,false,{deployment:'On-premise',highExploitability:true,onPremComponentType:'unknown'});
 assert.ok(unknown.some(step=>step.id==='classify-onprem-component'));
});

test('weekly KEV review is scheduled for the next Monday at 09:00 local time',()=>{
 const due=nextMondayAtNine('2026-12-09T02:30:00.000Z','Asia/Kolkata');
 const parts=new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Kolkata',weekday:'long',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(new Date(due));
 assert.equal(parts,'Monday 09:00');
});

test('public advisory template excludes internal notes and approval requires both reviewers',()=>{
 const item={publicAdvisoryId:'42G-2026-004',cve:'CVE-2026-1234',component:'OpenSSL',cvss:9.8,createdAt:'2026-12-09T00:00:00.000Z',products:[{product:'SureMDM',version:'20',deployment:'Cloud'}],internalNotes:'SECRET INTERNAL EXPLOIT DETAILS',workaround:'Restrict access'};
 const draft=makeAdvisoryDraft(item,'Under Investigation',{deploymentScope:'Cloud'},'2026-12-09T01:00:00.000Z');
 assert.equal(draft.advisoryId,'42G-2026-004');
 assert.equal(draft.status,'Under Investigation');
 assert.equal(draft.issueDate,'12/09/2026');
 assert.equal(draft.updatedOn,'12/09/2026');
 assert.equal(draft.explanation.includes('SECRET'),false);
 const caseItem={publication:{approvals:{productOwner:{decision:'Approved'},marketing:{decision:'Approved'}}}};
 assert.equal(allApprovalsApproved(caseItem,'advisory'),true);
 caseItem.publication.approvals.marketing.decision='Rejected';
 assert.equal(allApprovalsApproved(caseItem,'advisory'),false);
});

test('public advisory IDs increment within the year',()=>{
 const db={criticalAdvisories:[{publicAdvisoryId:'42G-2026-004'},{publicAdvisoryId:'42G-2025-099'}],criticalAdvisorySettings:{lastIssuedNumberByYear:{2026:0}}};
 assert.equal(nextPublicAdvisoryId(db,new Date('2026-12-09T00:00:00.000Z')),'42G-2026-005');
 assert.equal(nextPublicAdvisoryId({criticalAdvisories:[],criticalAdvisorySettings:{lastIssuedNumberByYear:{2027:0}}},new Date('2027-01-01T00:00:00.000Z')),'42G-2027-001');
 assert.equal(nextPublicAdvisoryId({criticalAdvisories:[],criticalAdvisorySettings:{lastIssuedNumberByYear:{2027:0}}},new Date('2026-12-31T20:00:00.000Z'),'Asia/Kolkata'),'42G-2027-001');
});

test('low-exploitability cases defer public page stages while preserving the 14-day fix',()=>{
 const steps=buildMilestones('2026-12-09T02:30:00.000Z',true,{deployment:'Cloud',highExploitability:false,timeZone:'Asia/Kolkata'});
 for(const id of ['under-investigation','impact-status','saas-mitigation','saas-fix'])assert.equal(steps.find(step=>step.id===id).status,'Not applicable');
 assert.equal(steps.find(step=>step.id==='low-exploitability-fix').dueAt,'2026-12-23T02:30:00.000Z');
});

test('public advisory products are scoped to the deployment being published',()=>{
 const item={publicAdvisoryId:'42G-2026-001',cve:'CVE-2026-5555',component:'Node.js',cvss:9.8,createdAt:'2026-12-09T00:00:00.000Z',products:[{product:'SureMDM Cloud',version:'1',deployment:'Cloud'},{product:'SureMDM On-premise',version:'2',deployment:'On-premise'}]};
 const draft=makeAdvisoryDraft(item,'Affected',{deploymentScope:'Cloud'},'2026-12-09T01:00:00.000Z');
 assert.equal(draft.products,'SureMDM Cloud 1 Cloud');
 assert.equal(draft.customerAction,'No customer action required at this time.');
});

test('on-premise email approval requires all four reviewers',()=>{
 const item={onPremEmail:{approvals:{engineeringSPOCHead:{decision:'Approved'},productHead:{decision:'Approved'},marketing:{decision:'Approved'},legal:{decision:'Rejected'}}}};
 assert.equal(allApprovalsApproved(item,'onprem-email'),false);
 item.onPremEmail.approvals.legal.decision='Approved';
 assert.equal(allApprovalsApproved(item,'onprem-email'),true);
});

test('automatic discovery refreshes existing EPSS and KEV data and upgrades the response path',()=>{
 const db={inventory:[{id:'inv-cloud',product:'SureMDM',component:'Node.js',version:'20.1',deployment:'SaaS',teamId:'team-cloud'}],onPremInventory:[],criticalAdvisories:[],advisories:[]};
 const initial={cve:'CVE-2026-9000',component:'Node.js',cvss:9.8,epss:0.02,kev:false,deployment:'Cloud'};
 const created=createCriticalCase({advisory:initial,db,crypto});
 assert.equal(created.item.highExploitability,false);
 assert.equal(created.item.responsePath,'Standard response (P2 priority)');
 assert.equal(Object.hasOwn(created.item,'warRoomStatus'),false);
 db.advisories=[{...initial,epss:'45%',kev:true}];
 db.inventory.push({id:'inv-onprem',product:'SureMDM On-premise',component:'Node.js',version:'20.1',scope:'onprem',teamId:'team-onprem'});
 const refreshed=discoverCriticalCases({db,crypto});
 assert.equal(refreshed.updated,1);
 assert.equal(created.item.epss,0.45);
 assert.equal(created.item.kev,true);
 assert.equal(created.item.highExploitability,true);
 assert.equal(created.item.responsePath,'Full critical response');
 assert.equal(Object.hasOwn(created.item,'warRoomStatus'),false);
 assert.equal(created.item.deployment,'Both');
 assert.deepEqual(created.item.deploymentTracks.map(track=>track.deployment).sort(),['On-premise','SaaS']);
 assert.ok(created.item.deploymentTracks.some(track=>track.deployment==='On-premise'&&track.teamId==='team-onprem'));
 assert.ok(created.item.products.some(product=>product.inventoryItemId==='inv-onprem'));
 assert.equal(Object.hasOwn(created.item,'milestones'),true);
 assert.ok(created.item.milestones.some(step=>step.id==='under-investigation'));
 assert.ok(created.item.milestones.every(step=>step.status==='Pending'||step.status==='Not applicable'));
 assert.equal(created.item.milestones.find(step=>step.id==='under-investigation').status,'Pending');
 assert.ok(created.item.milestones.some(step=>step.id==='low-exploitability-fix'&&step.status==='Not applicable'));
});

test('public advisory sequence honors the administrator-seeded last issued number',()=>{
 const db={criticalAdvisories:[],criticalAdvisorySettings:{lastIssuedNumberByYear:{2026:3}}};
 assert.equal(nextPublicAdvisoryId(db,new Date('2026-12-09T00:00:00.000Z')),'42G-2026-004');
 assert.equal(db.criticalAdvisorySettings.lastIssuedNumberByYear[2026],4);
 assert.equal(nextPublicAdvisoryId(db,new Date('2026-12-09T00:00:00.000Z')),'42G-2026-005');
});

test('public advisory IDs cannot be allocated before Admin confirms the annual sequence',()=>{
 assert.throws(()=>nextPublicAdvisoryId({criticalAdvisories:[]},new Date('2026-12-09T00:00:00.000Z')),/Admin must confirm/);
});


test('four On-premise approval roles require four distinct assigned users',()=>{
 const {distinctEmailApprovers,onPremEmailReadyToSend}=require('../src/routes/critical-advisories');
 const assignments={engineeringSPOCHead:'u1',productHead:'u2',marketing:'u3',legal:'u4'};
 assert.equal(distinctEmailApprovers(assignments),true);
 assert.equal(distinctEmailApprovers({...assignments,legal:'u3'}),false);
 assert.equal(distinctEmailApprovers({...assignments,legal:''}),true);
 const item={approvalAssignments:assignments,onPremEmail:{artCheckedAt:'2026-12-09T10:00:00.000Z',approvals:{engineeringSPOCHead:{decision:'Approved'},productHead:{decision:'Approved'},marketing:{decision:'Approved'},legal:{decision:'Approved'}}}};
 assert.equal(onPremEmailReadyToSend(item),true);
 item.onPremEmail.artCheckedAt=null;
 assert.equal(onPremEmailReadyToSend(item),false);
});

test('On-premise advisory draft uses the resolved fixed version in customer action text',()=>{
 const item={publicAdvisoryId:'42G-2026-009',cve:'CVE-2026-9999',component:'OpenSSL',cvss:9.8,createdAt:'2026-12-09T00:00:00.000Z',t0At:'2026-12-09T00:00:00.000Z',products:[{product:'SureMDM On-premise',version:'5.0',deployment:'On-premise'}],fixedVersionOnPrem:'5.0.2'};
 const draft=makeAdvisoryDraft(item,'Fix Available (On-premise)',{deploymentScope:'On-premise'},'2026-12-09T01:00:00.000Z');
 assert.equal(draft.fixedVersion,'5.0.2');
 assert.match(draft.customerAction,/5\.0\.2/);
});

test('On-premise customer email requires four distinct reviewers and ART review',()=>{
 const approvals={engineeringSPOCHead:{decision:'Approved'},productHead:{decision:'Approved'},marketing:{decision:'Approved'},legal:{decision:'Approved'}};
 const assignments={engineeringSPOCHead:'u1',productHead:'u2',marketing:'u3',legal:'u4'};
 assert.equal(distinctEmailApprovers(assignments),true);
 assert.equal(onPremEmailReadyToSend({onPremEmail:{artCheckedAt:'2026-12-09T00:00:00Z',approvals},approvalAssignments:assignments}),true);
 assert.equal(distinctEmailApprovers({...assignments,legal:'u3'}),false);
 assert.equal(onPremEmailReadyToSend({onPremEmail:{approvals},approvalAssignments:assignments}),false);
});

test('SaaS resolution requires a recorded fixed version, not a Critical Clock milestone',()=>{
 assert.equal(cloudFixMilestoneComplete({fixedVersionCloud:'2.4.1'}),true);
 assert.equal(cloudFixMilestoneComplete({fixedVersionCloud:''}),false);
});


test('critical advisory inventory mapping uses exact component names and exact aliases',()=>{
 const db={inventory:[{id:'exact',component:'Node.js',deployment:'SaaS',teamId:'team-a',componentAliases:['Node runtime']},{id:'partial',component:'Node.js runtime',deployment:'Unknown',teamId:'team-a'}],onPremInventory:[]};
 assert.deepEqual(inventoryMatches(db,{component:'Node.js'}).map(item=>item.id),['exact']);
 assert.deepEqual(inventoryMatches(db,{component:'Node runtime'}).map(item=>item.id),['exact']);
});


test('On-premise approvals are sequential from Engineering SPOC head through Legal',()=>{
 const item={onPremEmail:{approvals:{engineeringSPOCHead:{decision:'Approved'},productHead:{decision:'Approved'},marketing:{decision:'Approved'},legal:{decision:'Approved'}}}};
 assert.equal(priorApprovalsComplete(item,'onprem-email','engineeringSPOCHead'),true);
 assert.equal(priorApprovalsComplete(item,'onprem-email','productHead'),true);
 delete item.onPremEmail.approvals.productHead;
 assert.equal(priorApprovalsComplete(item,'onprem-email','marketing'),false);
 assert.equal(priorApprovalsComplete(item,'onprem-email','legal'),false);
 item.onPremEmail.approvals.productHead={decision:'Approved'};
 assert.equal(priorApprovalsComplete(item,'onprem-email','marketing'),true);
 assert.equal(priorApprovalsComplete(item,'advisory','marketing'),true);
});

test('Critical Advisory access requires explicit team-level entitlement',()=>{
 const {criticalAdvisoryTeamEntitled,visibleToUser}=require('../src/routes/critical-advisories');
 const teams=[{id:'team-enabled',criticalAdvisoryAccess:true},{id:'team-disabled',criticalAdvisoryAccess:false}];
 assert.equal(criticalAdvisoryTeamEntitled('team-enabled',teams),true);assert.equal(criticalAdvisoryTeamEntitled('team-disabled',teams),false);
 const db={inventory:[{id:'eligible-item',component:'OpenSSL',deployment:'SaaS',teamId:'team-enabled'}]};const item={products:[{source:'inventory',inventoryItemId:'eligible-item',teamId:'team-enabled'}]};
 assert.equal(visibleToUser(item,{teamIds:['team-enabled']},()=>false,user=>new Set(user.teamIds),teams,db),true);
 assert.equal(visibleToUser(item,{teamIds:['team-disabled']},()=>false,user=>new Set(user.teamIds),teams,db),false);
});

test('inventory-owned track team and SPOC cannot be changed through track updates',()=>{
 const {trackOwnershipMutation}=require('../src/routes/critical-advisories');const track={teamId:'team-a',assignedTo:'spoc-a'};
 assert.equal(trackOwnershipMutation({teamId:'team-b'},track),'team');assert.equal(trackOwnershipMutation({assignedTo:'spoc-b'},track),'spoc');assert.equal(trackOwnershipMutation({teamId:'team-a',assignedTo:'spoc-a'},track),'');
});

test('inventory refresh synchronizes a changed SPOC within the same owning team',()=>{
 const db={inventory:[{id:'inv-spoc-sync',component:'OpenSSL',deployment:'SaaS',teamId:'team-a',spocId:'spoc-old'}],onPremInventory:[],criticalAdvisories:[],advisories:[]};const advisory={cve:'CVE-2026-SPOC-SYNC',component:'OpenSSL'};
 const created=createCriticalCase({advisory,db,crypto});db.inventory[0].spocId='spoc-new';db.advisories=[advisory];const refreshed=discoverCriticalCases({db,crypto});
 assert.equal(refreshed.updated,1);assert.equal(created.item.deploymentTracks[0].assignedTo,'spoc-new');assert.equal(created.item.deploymentTracks[0].products[0].spocId,'spoc-new');
});


test('critical advisory collection API accepts the canonical path and a trailing slash',async()=>{
 const db={criticalAdvisories:[],inventory:[],onPremInventory:[]};
 let response;
 const handled=await handleCriticalAdvisoryRoutes({
  req:{method:'GET'},res:{},u:{pathname:'/api/critical-advisories/'},a:{user:{id:'admin',role:'admin'}},
  send:(_res,status,payload)=>{response={status,payload};return true;},
  requireRole:()=>true,db,teams:[],users:[],crypto,
  saveDb:()=>{},isCrossTeamUser:()=>true,userTeamSet:()=>new Set()
 });
 assert.equal(handled,true);
 assert.equal(response.status,200);
 assert.deepEqual(response.payload.items,[]);
});


test('critical advisory matching reuses normal impact scanner aliases for Both inventory',()=>{
 const db={inventory:[{
  id:'chrome-both',product:'Endpoint',component:'Google Chrome',deployment:'Both',
  saasTeamId:'team-saas',saasSpocId:'spoc-saas',onPremTeamId:'team-onprem',onPremSpocId:'spoc-onprem'
 }],onPremInventory:[],criticalAdvisories:[]};
 const advisory={cve:'CVE-2026-CHROME-ALIAS',component:'Chrome',aliases:'Google Chrome',cvss:5.1};
 assert.equal(inventoryMatches(db,advisory).length,2);
 const result=createCriticalCase({advisory,db,crypto});
 assert.equal(result.created,true);
 assert.deepEqual(result.item.deploymentTracks.map(track=>track.deployment).sort(),['On-premise','SaaS']);
 assert.equal(result.item.deploymentTracks.find(track=>track.deployment==='SaaS').teamId,'team-saas');
 assert.equal(result.item.deploymentTracks.find(track=>track.deployment==='On-premise').teamId,'team-onprem');
});

test('critical advisory readiness endpoint reports eligible inventory before case loading',()=>{
 const route=fs.readFileSync('src/routes/critical-advisories.js','utf8');
 assert.match(route,/critical-advisories\/status/);
 assert.match(route,/eligibleInventoryItemIds\(db\)\.size/);
 assert.match(route,/eligibleCaseCount/);
 const frontend=fs.readFileSync('frontend/src/ModulePages.jsx','utf8');
 const start=frontend.indexOf('function CriticalAdvisoryPage');
 const end=frontend.indexOf('\\nfunction ',start+20);
 const page=frontend.slice(start,end<0?undefined:end);
 assert.ok(page.indexOf("api('/api/critical-advisories/status')")<page.indexOf("api('/api/critical-advisories')"));
 assert.match(page,/if\(!status\.ready\)/);
 assert.match(page,/Critical Advisory API route is unavailable \(HTTP 404\)/);
});

test('feed refresh completion triggers discovery against the persisted normal advisory collection',()=>{
 const source=fs.readFileSync('src/server.js','utf8');
 const finishStart=source.indexOf('function finishFeedRefreshStatus');
 const finishEnd=source.indexOf('\n',finishStart);
 assert.ok(finishStart>=0&&finishEnd>finishStart,'feed refresh completion handler should exist');
 assert.match(source.slice(finishStart,finishEnd),/synchronizeCriticalAdvisoriesFromFeed/);
 assert.match(source,/function synchronizeCriticalAdvisoriesFromFeed/);
});


test('Team Management exposes and persists the Critical Advisory team entitlement',()=>{
 const frontend=fs.readFileSync('frontend/src/ModulePages.jsx','utf8');
 const editStart=frontend.indexOf('function editTeam(item');
 const editEnd=frontend.indexOf('async function removeTeam',editStart);
 const handler=frontend.slice(editStart,editEnd);
 assert.match(handler,/criticalAdvisoryAccess: teamForm\.criticalAdvisoryAccess === true/);
 assert.match(frontend,/Enable Critical Advisory Management for this team/);
 assert.match(frontend,/checked=\{teamForm\.criticalAdvisoryAccess === true\}/);
 assert.match(frontend,/criticalAdvisoryAccess: item\.criticalAdvisoryAccess === true/);
});

test('deferred PostgreSQL response marks the route as handled before flush completes',()=>{
 const source=fs.readFileSync('src/server.js','utf8');
 const start=source.indexOf('function send(res,status,payload,headers)');
 const end=source.indexOf('const SESSION_TTL_MS',start);
 const wrapper=source.slice(start,end);
 assert.match(wrapper,/postgresStateStore\.flush\(\)\.then\(/);
 assert.match(wrapper,/return true;/);
 assert.ok(wrapper.indexOf('return true;')>wrapper.indexOf('postgresStateStore.flush()'));
});


test('Critical Advisory collection keeps SaaS / On-premises inventory matches visible below the risk threshold',async()=>{
 const item={id:'low-score-case',cve:'CVE-2026-LOW-SCORE',component:'OpenSSL',cvss:4.2,severity:'Medium',reportedSeverity:'Medium',status:'Under Investigation',
  products:[{inventoryItemId:'eligible-saas',source:'inventory',deployment:'SaaS',teamId:'team-a',product:'Gateway',component:'OpenSSL'}],
  deploymentTracks:[{id:'SaaS::team-a',deployment:'SaaS',teamId:'team-a',assignedTo:'spoc-a',impactStatus:'Suspected',status:'Under Investigation',products:[]}],milestones:[],events:[]};
 const db={criticalAdvisories:[item],inventory:[{id:'eligible-saas',component:'OpenSSL',deployment:'SaaS',teamId:'team-a'}],onPremInventory:[],advisories:[],criticalAdvisoryRiskPrioritization:{cvssThreshold:9,severity:'Critical'}};
 let response;
 const handled=await handleCriticalAdvisoryRoutes({
  req:{method:'GET'},res:{},u:{pathname:'/api/critical-advisories'},a:{user:{id:'admin',role:'admin'}},
  send:(_res,status,payload)=>{response={status,payload};return true;},requireRole:()=>true,db,teams:[],users:[],crypto,
  saveDb:()=>{},isCrossTeamUser:()=>true,userTeamSet:()=>new Set()
 });
 assert.equal(handled,true);
 assert.equal(response.status,200);
 assert.equal(response.payload.items.length,1);
 assert.equal(response.payload.items[0].cve,'CVE-2026-LOW-SCORE');
});
