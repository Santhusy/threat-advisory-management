const {test}=require('node:test');
const { readFrontendSource } = require('./helpers/application-source');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const port=Number(process.env.TEST_PORT||3149);
const dataDir=fs.mkdtempSync(path.join(os.tmpdir(),'tas-smoke-'));
let child,base;
async function wait(){for(let i=0;i<60;i++){try{const r=await fetch(base+'/api/setup-status');if(r.ok)return}catch{}await new Promise(r=>setTimeout(r,150))}throw Error('Server did not start')}
async function post(url,body,token){return fetch(base+url,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(body)})}
test('local app authentication, RBAC, exact matching and CSV template',async(t)=>{
 base=`http://127.0.0.1:${port}`;
 child=spawn(process.execPath,['server.js'],{cwd:path.resolve(__dirname,'..'),env:{...process.env,PORT:String(port),DATA_DIR:dataDir,INITIAL_ADMIN_SETUP_TOKEN:'smoke-test-setup-token'},stdio:'ignore'});
 t.after(()=>{child?.kill();fs.rmSync(dataDir,{recursive:true,force:true})});
 await wait();
 let staticResponse=await fetch(base+'/');assert.equal(staticResponse.status,200);assert.equal(staticResponse.headers.get('cache-control'),'no-store');
 staticResponse=await fetch(base+'/js/01-application-core.js');assert.equal(staticResponse.status,200);assert.match(staticResponse.headers.get('cache-control')||'',/no-cache/);
 let r=await post('/api/setup',{username:'admin',password:'StrongTestPassword123!',displayName:'Admin',setupToken:'smoke-test-setup-token'});assert.equal(r.status,200);let token=(await r.json()).token;
 let seeded=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();
 assert.equal(seeded.inventory.length,0);assert.equal(seeded.onPremInventory.length,0);
 let cfg=await (await fetch(base+'/api/config',{headers:{authorization:'Bearer '+token}})).json();
 assert.equal(cfg.settings.minCvss,9);assert.equal(cfg.settings.lookbackDays,3);assert.equal(cfg.settings.refreshMinutes,15);
 assert.deepEqual(cfg.settings.rssFeeds.map(x=>x.name),['BleepingComputer','The Hacker News','CISA Cybersecurity Advisories']);
 assert.equal(cfg.settings.sourceEnabled.nvd,true);
 assert.equal(cfg.settings.sourceEnabled.cveProgram,true);
 assert.equal(cfg.settings.sourceEnabled.cisaKev,true);
 assert.equal(cfg.settings.sourceEnabled.euvd,true);
 assert.equal(cfg.settings.sourceEnabled.epss,true);
 assert.equal(cfg.settings.useKev,true); assert.equal(cfg.settings.useEuvd,true);
 assert.equal(cfg.settings.includeAllKev,false); assert.equal(cfg.settings.autoPromote,true); assert.equal(cfg.settings.autoScan,true);
 r=await post('/api/teams',{name:'Infrastructure'},token);assert.equal(r.status,200);let team=(await r.json()).team.id;
 r=await post('/api/users',{username:'infra-spoc',password:'StrongSpocPassword123!',role:'analyst',teamIds:[team],isSpoc:true,displayName:'Infrastructure SPOC'},token);assert.equal(r.status,200);let spoc=(await r.json()).user.id;
 r=await post('/api/products',{name:'IT Infrastructure',code:'IT-INFRA',description:'Corporate infrastructure components',teamId:team,spocId:spoc},token);assert.equal(r.status,201);let product=(await r.json()).product;
 let productList=await (await fetch(base+'/api/products',{headers:{authorization:'Bearer '+token}})).json();assert.equal(productList.products[0].name,'IT Infrastructure');
 let initialInventoryView=await (await fetch(base+'/api/inventory-items',{headers:{authorization:'Bearer '+token}})).json();assert.equal(initialInventoryView.inventory.length,0);assert.equal(initialInventoryView.products[0].id,product.id);
 r=await fetch(base+'/api/products/'+product.id,{method:'PUT',headers:{'content-type':'application/json',authorization:'Bearer '+token},body:JSON.stringify({name:'IT Infrastructure',code:'IT-INFRA-01',teamId:team,spocId:spoc,status:'Active'})});assert.equal(r.status,200);
 r=await post('/api/inventory-items',{productId:product.id,items:[{component:'Nginx',version:'1.24.0',usedFor:'Web',environment:'Production'},{component:'OpenSSL',version:'3.0.1',usedFor:'TLS',environment:'Production'}]},token);assert.equal(r.status,201);const inventoryCreateResponse=await r.json();assert.equal(inventoryCreateResponse.imported,2);assert.equal(inventoryCreateResponse.analysisQueued,true);assert.equal(inventoryCreateResponse.analysisJobs.length,2);
 let inventoryAfterCreate=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();let createdItem=inventoryAfterCreate.inventory.find(x=>x.component==='Nginx');assert.ok(createdItem);assert.equal(createdItem.teamId,team);assert.equal(createdItem.spocId,spoc);
 const inventoryModuleView=await (await fetch(base+'/api/inventory-items',{headers:{authorization:'Bearer '+token}})).json();assert.equal(inventoryModuleView.inventory.length,2);assert.equal(inventoryModuleView.products[0].id,product.id);assert.equal(inventoryModuleView.users.some(x=>x.id===spoc),true);
 assert.equal((await (await fetch(base+'/api/products',{headers:{authorization:'Bearer '+token}})).json()).inventoryCounts[product.id],2);
 r=await post('/api/login',{username:'infra-spoc',password:'StrongSpocPassword123!'});assert.equal(r.status,200);const analystToken=(await r.json()).token;
 const analystInventoryViewResponse=await fetch(base+'/api/inventory-items',{headers:{authorization:'Bearer '+analystToken}});assert.equal(analystInventoryViewResponse.status,200);const analystInventoryView=await analystInventoryViewResponse.json();assert.equal(analystInventoryView.inventory.length,2);assert.equal(analystInventoryView.products[0].id,product.id);
 const analystProductManagementResponse=await fetch(base+'/api/products',{headers:{authorization:'Bearer '+analystToken}});assert.equal(analystProductManagementResponse.status,403,'Product Management remains restricted to Admin and Super Admin');
 r=await fetch(base+'/api/inventory-items/'+createdItem.id,{method:'PUT',headers:{'content-type':'application/json',authorization:'Bearer '+token},body:JSON.stringify({productId:product.id,component:'Nginx Web',version:'1.25.0',environment:'Staging'})});assert.equal(r.status,200);const inventoryUpdateResponse=await r.json();assert.equal(inventoryUpdateResponse.analysisQueued,true);assert.equal(inventoryUpdateResponse.analysisJobs.length,1);
 r=await fetch(base+'/api/inventory-items/'+createdItem.id,{method:'DELETE',headers:{authorization:'Bearer '+token}});assert.equal(r.status,200);const inventoryDeleteResponse=await r.json();assert.equal(inventoryDeleteResponse.scanRequired,true);
 r=await fetch(base+'/api/schedule',{headers:{authorization:'Bearer '+token}});assert.equal(r.status,200);let schedule=await r.json();assert.equal(schedule.refreshMinutes,15);
 r=await post('/api/schedule',{refreshMinutes:120,autoRefresh:true},token);assert.equal(r.status,200);schedule=await r.json();assert.equal(schedule.refreshMinutes,120);assert.equal(schedule.autoRefresh,true);let persistedSchedule=await (await fetch(base+'/api/schedule',{headers:{authorization:'Bearer '+token}})).json();assert.equal(persistedSchedule.refreshMinutes,120);assert.equal(persistedSchedule.autoRefresh,true);
 r=await post('/api/config',{refreshMinutes:90,autoRefresh:false},token);assert.equal(r.status,200);let feedCfg=(await r.json()).settings;assert.equal(feedCfg.refreshMinutes,90);assert.equal(feedCfg.autoRefresh,false);assert.equal(feedCfg.nextFeedRun,null);
 r=await post('/api/config',{refreshMinutes:10,autoRefresh:true},token);assert.equal(r.status,400);
 r=await fetch(base+'/api/certin-latest',{headers:{authorization:'Bearer '+token}});assert.equal(r.status,200);assert.ok(Array.isArray((await r.json()).items));
 r=await post('/api/source-catalog',{sourceEnabled:{nvd:false}},token);assert.equal(r.status,200);
 let sourceCatalog=await (await fetch(base+'/api/source-catalog',{headers:{authorization:'Bearer '+token}})).json();assert.equal(sourceCatalog.sources.find(x=>x.id==='nvd').enabled,false);
 r=await post('/api/source-catalog',{sourceEnabled:{nvd:true}},token);assert.equal(r.status,200);sourceCatalog=await (await fetch(base+'/api/source-catalog',{headers:{authorization:'Bearer '+token}})).json();assert.equal(sourceCatalog.sources.find(x=>x.id==='nvd').enabled,true);
 r=await post('/api/data',{inventory:[{id:'i1',product:'IT Infrastructure',component:'OpenSSL',version:'3.0.1',teamId:'',spocId:''}],advisories:[{id:'a1',advisoryId:'TEST-1',cve:'CVE-2026-9999',component:'openssl',cvss:8,affected:'all'},{id:'a2',advisoryId:'TEST-2',cve:'CVE-2026-9998',component:'libOpenSSL',cvss:8,affected:'all'}]},token);assert.equal(r.status,200);
 r=await post('/api/scan',{},token);assert.equal(r.status,200);let results=(await r.json()).results;
 assert.equal(results.find(x=>x.cve==='CVE-2026-9999').verdict,'IMPACTED');assert.equal(results.find(x=>x.cve==='CVE-2026-9999').assignedTo,spoc);
 assert.equal(results.find(x=>x.cve==='CVE-2026-9998').verdict,'NO PRODUCT USES THIS COMPONENT');
 r=await post('/api/users',{username:'viewer',password:'ViewerTestPassword123!',role:'viewer'},token);assert.equal(r.status,200);
 r=await post('/api/login',{username:'viewer',password:'ViewerTestPassword123!'});let viewer=(await r.json()).token;
 r=await fetch(base+'/api/config',{headers:{authorization:'Bearer '+viewer}});assert.equal(r.status,403);
  r=await fetch(base+'/api/products',{headers:{authorization:'Bearer '+viewer}});assert.equal(r.status,403,'Product management lookup must be restricted to Admin and Super Admin');
 r=await fetch(base+'/api/inventory-template',{headers:{authorization:'Bearer '+token}});assert.equal(r.status,200);assert.match(r.headers.get('content-type'),/text\/csv/);
 const csv=Buffer.from('Product,Component,Version,UsedFor,Environment,Owner\nIT Infra,nginx,1.24,Web,Production,infra@example.com').toString('base64');
 r=await post('/api/inventory-upload',{file:csv,teamId:team,productId:product.id,spocId:spoc},token);assert.equal(r.status,201);const uploadResponse=await r.json();assert.equal(uploadResponse.imported,1);assert.equal(uploadResponse.analysisQueued,true);assert.equal(uploadResponse.analysisJobs.length,1);assert.equal(uploadResponse.items.length,1);
 /* impact-scan-cooperative-smoke-v1 */
/* bulk-inventory-async-smoke-v1 */
 /* cve-identity-remediation-regression-v1 */
let afterUpload=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.equal(afterUpload.inventory.find(x=>x.component==='nginx').spocId,spoc);

 // CVE identity is stable across feed refreshes; each inventory product/environment keeps its own impact row.
 const cve='CVE-2026-50001';
 const cveInventory=[
  {id:'asset-a-prod',productId:'product-a',product:'Platform A',component:'OpenSSL',version:'3.0.1',environment:'Production',teamId:team,spocId:spoc},
  {id:'asset-b-prod',productId:'product-b',product:'Platform B',component:'OpenSSL',version:'3.0.1',environment:'Production',teamId:team,spocId:spoc},
  {id:'asset-a-stage',productId:'product-a',product:'Platform A',component:'OpenSSL',version:'3.0.1',environment:'Staging',teamId:team,spocId:spoc}
 ];
 const cveAdvisories=[
  {id:'feed-one',advisoryId:'FEED-CVE-2026-50001',cve,component:'OpenSSL',severity:'High',cvss:8.1,epss:0.2,affected:'all',fixed:'3.0.2'},
  {id:'feed-duplicate',advisoryId:'NVD-CVE-2026-50001',cve,component:'openssl',severity:'Critical',cvss:9.1,epss:0.3,affected:'all',fixed:'3.0.2'}
 ];
 r=await post('/api/data',{inventory:cveInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);
 r=await post('/api/scan',{},token);assert.equal(r.status,200);let cveResults=(await r.json()).results.filter(x=>x.cve===cve);
 assert.equal(cveResults.length,3,'duplicate feed entries merge, but product/environment inventory instances remain separate');
 assert.equal(new Set(cveResults.map(x=>x.trackingKey)).size,3);
 const originalIds=new Set(cveResults.map(x=>x.id));
 r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);
 assert.equal(cveResults.length,3);assert.deepEqual(new Set(cveResults.map(x=>x.id)),originalIds,'daily re-scan must update existing impact records, not create duplicates');
 assert.equal(cveResults[0].cvss,9.1,'latest duplicate CVE metadata should be retained');
 const prodFinding=cveResults.find(x=>x.environment==='Production'&&x.product==='Platform A');assert.ok(prodFinding);
 /* patch-version-verification-regression-v1 */
r=await post('/api/result',{id:prodFinding.id,status:'Patch Applied',notes:'Patch deployed to OpenSSL 3.0.3'},token);assert.equal(r.status,400,'patched version is mandatory');
r=await post('/api/result',{id:prodFinding.id,status:'Patch Applied',patchedVersion:'3.0.1',notes:'Patch deployed'},token);assert.equal(r.status,400,'reported version below vendor fixed version must be rejected');
r=await post('/api/result',{id:prodFinding.id,status:'Verified Patched',patchedVersion:'3.0.3'},token);assert.equal(r.status,400,'users cannot manually mark a finding verified');
r=await post('/api/result',{id:prodFinding.id,status:'Patch Applied',patchedVersion:'3.0.3',notes:'Patch deployed to OpenSSL 3.0.3'},token);assert.equal(r.status,200);
let savedPatch=(await r.json()).result;assert.equal(savedPatch.patchedVersion,'3.0.3');assert.equal(savedPatch.status,'Patch Applied');
r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);
/* inventory-version-auto-update-regression-v1 */
let pendingPatch=cveResults.find(x=>x.id===prodFinding.id);assert.equal(pendingPatch.status,'Verified Patched','the reported version is reflected in inventory and can be verified against the fixed version');assert.equal(pendingPatch.patchedVersion,'3.0.3');
let persistedData=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();const persistedPatch=persistedData.results.find(x=>x.id===prodFinding.id);assert.equal(persistedPatch.patchedVersion,'3.0.3');
const inventoryAfterPatch=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();
const patchedInventoryItem=inventoryAfterPatch.inventory.find(x=>x.id==='asset-a-prod');assert.ok(patchedInventoryItem,'matching Product A production inventory row must exist');assert.equal(patchedInventoryItem.version,'3.0.3','reported patch version must update Product Inventory automatically');
const lastVersionChange=patchedInventoryItem.versionHistory[patchedInventoryItem.versionHistory.length-1];assert.equal(lastVersionChange.previousVersion,'3.0.1');assert.equal(lastVersionChange.newVersion,'3.0.3');assert.equal(lastVersionChange.resultId,prodFinding.id);
assert.equal(inventoryAfterPatch.inventory.find(x=>x.id==='asset-b-prod').version,'3.0.1','same component in another product must not be changed');
assert.equal(inventoryAfterPatch.inventory.find(x=>x.id==='asset-a-stage').version,'3.0.1','same component in another environment must not be changed');
assert.ok(inventoryAfterPatch.auditLog.some(x=>x.resultId===prodFinding.id&&x.event==='Product Inventory version updated'&&x.previousVersion==='3.0.1'&&x.newVersion==='3.0.3'));
const fixedInventory=cveInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.2'}:x);
r=await post('/api/data',{inventory:fixedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);
r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);
const versionMismatch=cveResults.find(x=>x.id===prodFinding.id);assert.equal(versionMismatch.status,'Validation Pending','inventory must reach the team-reported patched version');
const confirmedInventory=fixedInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.3'}:x);
r=await post('/api/data',{inventory:confirmedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);
r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);
const verified=cveResults.find(x=>x.id===prodFinding.id);assert.equal(verified.status,'Verified Patched');assert.equal(verified.version,'3.0.3');assert.equal(verified.verifiedVersion,'3.0.3');assert.equal(verified.patchedVersion,'3.0.3');assert.ok(verified.verifiedAt);
const revertedInventory=confirmedInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.1'}:x);
 r=await post('/api/data',{inventory:revertedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);
 r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);
 const reopened=cveResults.find(x=>x.id===prodFinding.id);assert.equal(reopened.status,'Open');assert.ok(reopened.reopenedAt);
 let latest=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();
 assert.ok(latest.auditLog.some(x=>x.resultId===prodFinding.id&&x.status==='Verified Patched'));
 assert.ok(latest.auditLog.some(x=>x.resultId===prodFinding.id&&x.status==='Open'&&String(x.reason).includes('reopened')));
 const secondCve='CVE-2026-50002',secondAdvisories=[...cveAdvisories,{id:'feed-other-cve',advisoryId:'FEED-CVE-2026-50002',cve:secondCve,component:'OpenSSL',severity:'High',cvss:7.4,epss:0.15,affected:'all',fixed:'3.0.3'}];
 r=await post('/api/data',{inventory:revertedInventory,advisories:secondAdvisories},token);assert.equal(r.status,200);
 r=await post('/api/scan',{},token);const afterSecondCve=(await r.json()).results;
 const secondCveRows=afterSecondCve.filter(x=>x.cve===secondCve),firstCveRows=afterSecondCve.filter(x=>x.cve===cve);
 assert.equal(secondCveRows.length,3,'a different CVE on the same component must create separate findings');
 assert.equal(firstCveRows.length,3);
 assert.ok(!secondCveRows.some(x=>firstCveRows.some(y=>x.id===y.id)));
 // A source with an explicit affected range but no fixed-version field can still be validated by a fresh inventory scan.
 const noFixedCve='CVE-2026-50003',noFixedInventory={id:'asset-c-prod',productId:'product-c',product:'Platform C',component:'Chrome',version:'120.0.0',environment:'Production',teamId:team,spocId:spoc},noFixedAdvisory={id:'feed-no-fixed',advisoryId:noFixedCve,cve:noFixedCve,component:'Chrome',severity:'High',cvss:7.8,affected:'< 120.0.1',fixed:''};
 const rangeInventory=[...revertedInventory,noFixedInventory],rangeAdvisories=[...secondAdvisories,noFixedAdvisory];
 r=await post('/api/data',{inventory:rangeInventory,advisories:rangeAdvisories},token);assert.equal(r.status,200);
 r=await post('/api/scan',{},token);let rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.ok(rangeResult);assert.equal(rangeResult.verdict,'IMPACTED');
 r=await post('/api/result',{id:rangeResult.id,status:'Patch Applied',patchedVersion:'120.0.1',notes:'Chrome updated to 120.0.1'},token);assert.equal(r.status,200);
 let rangeData=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.equal(rangeData.inventory.find(x=>x.id==='asset-c-prod').version,'120.0.1');
 r=await post('/api/scan',{},token);rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.equal(rangeResult.verdict,'NOT AFFECTED');assert.equal(rangeResult.status,'Verified Patched','explicit affected-range exclusion should confirm the patch even when vendor fixed version is missing');
 r=await post('/api/scan',{},token);rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.equal(rangeResult.status,'Verified Patched','repeated impact scans must preserve the verified state');
 const regressedInventory=rangeInventory.map(x=>x.id==='asset-c-prod'?{...x,version:'120.0.0'}:x);
 r=await post('/api/data',{inventory:regressedInventory,advisories:rangeAdvisories},token);assert.equal(r.status,200);
 r=await post('/api/scan',{},token);rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.equal(rangeResult.verdict,'IMPACTED');assert.equal(rangeResult.status,'Open','a version that becomes affected again must reopen the finding');assert.ok(rangeResult.reopenedAt);
 let rangeAudit=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.ok(rangeAudit.auditLog.some(x=>x.resultId===rangeResult.id&&x.status==='Verified Patched'));assert.ok(rangeAudit.auditLog.some(x=>x.resultId===rangeResult.id&&x.status==='Open'));
 assert.equal(rangeAudit.remediationSummary.patched,0,'patched dashboard totals must count only currently verified findings');
 // remediation-rescan-state-v2-regression
});


test('frontend startup flow defines every required authentication bootstrap helper',()=>{
 const html=readFrontendSource();
 for(const fn of ['boot','canEdit','logout','page','pill','table','teamName','paginatedTable','loadCertInLatest'])assert.match(html,new RegExp('function\\s+'+fn+'\\s*\\('),`Missing frontend function: ${fn}`);
 assert.match(html,/await\s+boot\s*\(\s*(?:profile|result\.user)\s*\)/,'Authentication flow must await boot() with the authenticated user profile');
 assert.match(html,/function\s+showAuthenticatedShell\s*\(/,'The authenticated shell must be displayed before dashboard data is fully loaded');
 assert.match(html,/Your session is being retained/,'Transient startup failures must not discard a valid session token');
 assert.ok(html.includes('authBootstrapInProgress=true'));
 assert.ok(html.includes('if(!authBootstrapInProgress)logout(false)'));
 assert.ok(html.includes('Login was accepted, but the next authenticated request was rejected'));
 assert.match(html,/!\['admin','superadmin'\]\.includes\(me\.role\)/,'Admin-only modules must remain restricted to Admin and Super Admin');
 assert.match(html,/id="feedScheduleStatus"/,'Feed schedule status must remain in Feed Configuration');
 assert.match(html,/onclick="saveSources\(\)"/,'Source catalog must expose an explicit Save source settings action');
 assert.match(html,/onclick="saveFeedSchedule\(\)"/,'Feed configuration must expose an explicit Save schedule action');
 assert.match(html,/id="dashboard-live-refresh-script"/,'Open dashboard must refresh after server-side CVE remediation updates');
 assert.match(html,/notification-list/,'Assigned notifications must use responsive cards rather than a clipped wide table');
 assert.match(html,/scrollLeft=0/,'Impact Results must return to the first column after refresh');
 assert.match(html,/Remediation status and notes saved successfully/,'The save action must verify and confirm persisted remediation updates');
 assert.match(html,/patched-version-/,'Impact Results must capture the IT-reported patched version');
 assert.match(html,/patch-version-verification-ui-v1/,'The UI must display patch verification metadata');
});
