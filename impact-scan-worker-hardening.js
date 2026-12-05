'use strict';
const fs=require('node:fs');
const vm=require('node:vm');

function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Impact scan worker hardening failed: '+label);
 return source.replace(before,after);
}

{
 const file='server.js';
 let server=fs.readFileSync(file,'utf8');
 if(!server.includes('impact-scan-worker-thread-v1')){
  const manualRoute="if(req.method==='POST'&&u.pathname==='/api/scan'){if(!requireRole(a,res,['admin','analyst','superadmin']))return;const r=scan();return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt})}";
  const asyncManualRoute=[
   "if(req.method==='POST'&&u.pathname==='/api/scan'){",
   " if(!requireRole(a,res,['admin','analyst','superadmin']))return;",
   " const job=queueImpactScanJob({source:'manual'});",
   " const completed=await waitForImpactScanJob(job.jobId);",
   " if(completed.status!=='Completed')return send(res,500,{error:completed.lastError||'Impact scan failed.',jobId:job.jobId,scanStatus:impactScanStatusSnapshot()});",
   " return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt,jobId:job.jobId});",
   "}"
  ].join('');
  server=replaceOnce(server,manualRoute,asyncManualRoute,'route manual scans through background worker');

  const oldUploadStatus="if(req.method==='GET'&&u.pathname==='/api/inventory-upload/status')return send(res,200,inventoryUploadScanStatus);";
  const newStatusRoutes=[
   "if(req.method==='GET'&&u.pathname==='/api/scan/status')return send(res,200,impactScanStatusSnapshot());",
   "if(req.method==='GET'&&u.pathname==='/api/inventory-upload/status')return send(res,200,impactScanStatusSnapshot());"
  ].join('\n  ');
  server=replaceOnce(server,oldUploadStatus,newStatusRoutes,'expose shared scan status APIs');

  server=replaceOnce(server,
   "db.inventory.push(...added);saveDb();queueInventoryUploadScan(added.length,productMaster.name);",
   "db.inventory.push(...added);saveDb();const scanJob=queueInventoryUploadScan(added.length,productMaster.name);",
   'queue scan after inventory persistence');
  server=replaceOnce(server,
   "return send(res,202,{ok:true,imported:added.length,scanQueued:true,product:productMaster.name,team:team.name,spoc:spoc.displayName});",
   "return send(res,202,{ok:true,imported:added.length,scanQueued:true,jobId:scanJob.jobId,scanStatus:scanJob.status,product:productMaster.name,team:team.name,spoc:spoc.displayName});",
   'return the shared scan job id');

  const runtime=[
   '/* impact-scan-worker-thread-v1 */',
   "const {Worker:ImpactScanWorker}=require('node:worker_threads');",
   "let impactScanWorker=null,impactScanLaunchScheduled=false,impactScanPending=false,impactScanPendingMeta={},impactScanRetryCount=0;",
   "let impactScanWaiters=[];",
   "let impactScanJobStatus={jobId:null,status:'Idle',queued:false,running:false,progress:0,scanned:0,total:0,matches:0,source:'',imported:0,product:'',startedAt:null,lastCompletedAt:null,lastError:''};",
   "function impactScanStatusSnapshot(){return {...impactScanJobStatus}}",
   "function impactScanSourceSignature(){return JSON.stringify({updatedAt:db.updatedAt||'',users,teams,priorityRules:settings.priorityRules||{}})}",
   "function settleImpactScanWaiters(error){const waiters=impactScanWaiters.splice(0);for(const waiter of waiters){if(error)waiter.reject(error);else waiter.resolve(impactScanStatusSnapshot())}}",
   "function waitForImpactScanJob(jobId){if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Completed')return Promise.resolve(impactScanStatusSnapshot());if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Failed')return Promise.resolve(impactScanStatusSnapshot());return new Promise((resolve,reject)=>impactScanWaiters.push({jobId,resolve,reject}))}",
   "function queueInventoryUploadScan(imported,productName){return queueImpactScanJob({source:'inventory-upload',imported,product:productName})}",
   "function queueImpactScanJob(meta={}){",
   " const active=!!impactScanWorker||impactScanLaunchScheduled||impactScanJobStatus.status==='Queued'||impactScanJobStatus.status==='Running';",
   " if(active){if(impactScanWorker||impactScanJobStatus.status==='Running'){impactScanPending=true;impactScanPendingMeta={...impactScanPendingMeta,...meta};impactScanJobStatus={...impactScanJobStatus,queued:true}}else{impactScanJobStatus={...impactScanJobStatus,...meta,queued:true}}return impactScanStatusSnapshot()}",
   " impactScanRetryCount=0;impactScanPending=false;impactScanPendingMeta={};",
   " impactScanJobStatus={...impactScanJobStatus,jobId:crypto.randomUUID(),status:'Queued',queued:true,running:false,progress:0,scanned:0,total:(db.advisories||[]).length,matches:0,source:meta.source||'manual',imported:Number(meta.imported)||0,product:String(meta.product||''),startedAt:null,lastError:''};",
   " scheduleImpactScanWorker();return impactScanStatusSnapshot();",
   "}",
   "function scheduleImpactScanWorker(){if(impactScanWorker||impactScanLaunchScheduled)return;impactScanLaunchScheduled=true;setImmediate(()=>{impactScanLaunchScheduled=false;if(feedRunBusy){setTimeout(scheduleImpactScanWorker,1000);return}startImpactScanWorker()})}",
   "function failImpactScanWorker(error){impactScanWorker=null;impactScanJobStatus={...impactScanJobStatus,status:'Failed',queued:false,running:false,lastError:String(error&&error.message||error||'Impact scan worker failed.'),lastCompletedAt:new Date().toISOString()};settleImpactScanWaiters(new Error(impactScanJobStatus.lastError))}",
   "function startImpactScanWorker(){",
   " if(impactScanWorker)return;",
   " const scanHelpers=[dedupeAdvisoryRecords,legacyResultTrackingKey,resultTrackingKey,norm,assess,isActionableVerdict,verCmp,logAutomaticRemediationChange,appendRemediationAudit,queueAutomaticAffectedEmail,priorityFor,exploitationSignal,getImpactNotificationSettings,queueImpactEmailForUser];",
   " if(scanHelpers.some(fn=>typeof fn!=='function'))return failImpactScanWorker(new Error('Required impact scan worker dependencies are unavailable.'));",
   " let scanSource=scan.toString();",
   " const instrument=(before,after,label)=>{if(!scanSource.includes(before))throw new Error('Could not instrument scan progress: '+label);scanSource=scanSource.replace(before,after)};",
   " try{",
   "  instrument('dedupeAdvisoryRecords();','dedupeAdvisoryRecords();let __scanProcessed=0,__scanMatches=0;','initialize progress');",
   "  instrument('for(const a of db.advisories){','for(const a of db.advisories){parentPort.postMessage({type:\"progress\",scanned:__scanProcessed,total:db.advisories.length,matches:__scanMatches,component:norm(a.component),indexKeys:Array.from(inventoryByComponent.keys()),hitCount:(inventoryByComponent.get(norm(a.component))||[]).length});','advisory progress');",
   "  instrument('const component=norm(a.component),hits=component?(inventoryByComponent.get(component)||[]):[];','const component=norm(a.component),hits=component?(inventoryByComponent.get(component)||[]):[];db.__impactWorkerDiagnostic={component,indexKeys:Array.from(inventoryByComponent.keys()),hitCount:hits.length,inventoryCount:allInventory.length};','component match diagnostics');",
   "  instrument('for(const i of hits){','for(const i of hits){__scanMatches++;if(__scanMatches%250===0)parentPort.postMessage({type:\"progress\",scanned:__scanProcessed,total:db.advisories.length,matches:__scanMatches});','inventory match progress');",
   "  instrument(\"a.scanStatus='Scanned';\",\"__scanProcessed++;if(__scanProcessed%10===0||__scanProcessed===db.advisories.length)parentPort.postMessage({type:\\\"progress\\\",scanned:__scanProcessed,total:db.advisories.length,matches:__scanMatches});a.scanStatus='Scanned';\",'completed advisory progress');",
   " }catch(error){return failImpactScanWorker(error)}",
   " const program=[...scanHelpers.map(fn=>fn.toString()),'function saveDb(){db.updatedAt=new Date().toISOString()}','async function processImpactEmailOutbox(){return}','parentPort.postMessage({type:\"debug\",inventoryCount:db.inventory?.length,onPremInventoryCount:db.onPremInventory?.length,advisoryComponents:(db.advisories||[]).map(x=>x.component),inventoryComponents:(db.inventory||[]).map(x=>x.component),normalizedInventory:(db.inventory||[]).map(x=>norm(x.component))})',scanSource,'parentPort.postMessage({type:\"complete\",data:{results:db.results,advisories:db.advisories,auditLog:db.auditLog,impactEmailOutbox:db.impactEmailOutbox,diagnostics:db.__impactWorkerDiagnostic}});'].join('\\n');",
   " let dbSnapshot,usersSnapshot,teamsSnapshot,settingsSnapshot;try{dbSnapshot=structuredClone(db);usersSnapshot=structuredClone(users);teamsSnapshot=structuredClone(teams);settingsSnapshot=structuredClone(settings)}catch(error){return failImpactScanWorker(new Error('Unable to prepare impact scan snapshot: '+error.message))}",
   " const signature=impactScanSourceSignature();",
   " const workerCode=[\"const {parentPort,workerData}=require('node:worker_threads');\",\"const crypto=require('node:crypto');\",\"try{const run=new Function('db','users','teams','settings','crypto','parentPort',workerData.program);run(workerData.db,workerData.users,workerData.teams,workerData.settings,crypto,parentPort)}catch(error){parentPort.postMessage({type:'error',error:String(error&&error.stack||error)})}\"].join('\\n');",
   " impactScanJobStatus={...impactScanJobStatus,status:'Running',queued:false,running:true,progress:0,scanned:0,total:(db.advisories||[]).length,matches:0,startedAt:new Date().toISOString(),lastError:''};",
   " let settled=false;const worker=new ImpactScanWorker(workerCode,{eval:true,workerData:{program,db:dbSnapshot,users:usersSnapshot,teams:teamsSnapshot,settings:settingsSnapshot}});impactScanWorker=worker;",
   " const fail=error=>{if(settled)return;settled=true;failImpactScanWorker(error)};",
   " worker.on('message',message=>{",
   "  if(settled||impactScanWorker!==worker)return;",
   "  if(message.type==='debugMatch'){impactScanJobStatus={...impactScanJobStatus,diagnostics:{...(impactScanJobStatus.diagnostics||{}),lastMatch:message}};return}",
   "  if(message.type==='debug'){impactScanJobStatus={...impactScanJobStatus,diagnostics:message};return}",
   "  if(message.type==='progress'){const total=Number(message.total)||0,scanned=Number(message.scanned)||0;impactScanJobStatus={...impactScanJobStatus,scanned,total,matches:Number(message.matches)||0,progress:total?Math.min(99,Math.floor(scanned/total*100)):0,diagnostics:{...(impactScanJobStatus.diagnostics||{}),lastProgress:message}};return}",
   "  if(message.type==='error')return fail(new Error(message.error||'Impact scan worker failed.'));",
   "  if(message.type!=='complete'||!message.data)return;",
   "  impactScanJobStatus={...impactScanJobStatus,diagnostics:message.data.diagnostics||impactScanJobStatus.diagnostics};",
   "  console.log('Impact scan worker result:',JSON.stringify({advisories:message.data.advisories?.length,results:message.data.results?.length,firstCves:(message.data.results||[]).slice(0,5).map(x=>x.cve)}));",
   "  const stale=impactScanSourceSignature()!==signature;",
   "  if(stale||impactScanPending){settled=true;impactScanWorker=null;impactScanPending=false;impactScanRetryCount++;if(impactScanRetryCount>5)return failImpactScanWorker(new Error('Inventory, advisories or ownership data kept changing during the scan. Run the impact scan again after updates finish.'));impactScanJobStatus={...impactScanJobStatus,status:'Queued',queued:true,running:false,progress:0,scanned:0,matches:0,lastError:'',source:impactScanPendingMeta.source||impactScanJobStatus.source,imported:Number(impactScanPendingMeta.imported)||impactScanJobStatus.imported,product:String(impactScanPendingMeta.product||impactScanJobStatus.product)};impactScanPendingMeta={};scheduleImpactScanWorker();return}",
   "  settled=true;impactScanWorker=null;",
   "  Object.assign(db,{results:message.data.results||[],advisories:message.data.advisories||[],auditLog:message.data.auditLog||[],impactEmailOutbox:message.data.impactEmailOutbox||[]});",
   "  try{saveDb();processImpactEmailOutbox().catch(error=>console.error('Impact email outbox processing failed:',error.message))}catch(error){return failImpactScanWorker(error)}",
   "  impactScanRetryCount=0;impactScanJobStatus={...impactScanJobStatus,status:'Completed',queued:false,running:false,progress:100,scanned:impactScanJobStatus.total,matches:impactScanJobStatus.matches,lastCompletedAt:new Date().toISOString(),lastError:''};settleImpactScanWaiters(null);",
   " });",
   " worker.on('error',fail);worker.on('exit',code=>{if(code!==0&&!settled)fail(new Error('Impact scan worker exited with code '+code))});",
   "}",
   '/* impact-scan-worker-thread-v1 */'
  ].join('\n');
  server=replaceOnce(server,"server.listen(PORT,'0.0.0.0',",runtime+"\nserver.listen(PORT,'0.0.0.0',",'install shared worker-thread scan queue');

  const scripts=server.split('\n');
  if(!server.includes("queueInventoryUploadScan(imported,productName)"))throw new Error('Shared upload scan queue wrapper was not installed');
  new vm.Script(server,{filename:'impact-scan-worker-hardened-server.js'});
  fs.writeFileSync(file,server);
 }
}

// Ensure the generated smoke test still exercises a complete background inventory scan.
{
 const file='tests/smoke-test.js';
 if(fs.existsSync(file)){
  let tests=fs.readFileSync(file,'utf8');
  if(!tests.includes('impact-scan-worker-smoke-v1')){
   const missing='assert.equal(results.find(x=>x.cve===\'CVE-2026-9999\').verdict,\'IMPACTED\');assert.equal(results.find(x=>x.cve===\'CVE-2026-9999\').assignedTo,spoc);';
   const diagnostic='const debugScanStatus=await (await fetch(base+\'/api/scan/status\',{headers:{authorization:\'Bearer \'+token}})).json(),debugData=await (await fetch(base+\'/api/data\',{headers:{authorization:\'Bearer \'+token}})).json();const expectedWorkerFinding=results.find(x=>x.cve===\'CVE-2026-9999\');assert.ok(expectedWorkerFinding,\'Worker scan did not return the expected finding. Diagnostics: \'+JSON.stringify({results,debugScanStatus,advisoryCount:debugData.advisories?.length,advisories:debugData.advisories?.map(x=>x.cve+\':\'+x.component),inventory:debugData.inventory}));assert.equal(expectedWorkerFinding.verdict,\'IMPACTED\');assert.equal(expectedWorkerFinding.assignedTo,spoc);';
   if(tests.includes(missing))tests=tests.replace(missing,diagnostic);
   const before="assert.ok(inventoryScanStatus&&inventoryScanStatus.lastCompletedAt,'background inventory impact scan should finish');assert.equal(inventoryScanStatus.lastError,'');";
   const after=before+"\n assert.equal(inventoryScanStatus.status,'Completed');assert.equal(inventoryScanStatus.progress,100);";
   if(!tests.includes(before))throw new Error('Worker scan smoke test could not find the inventory completion assertion');
   tests=tests.replace(before,after+"\n /* impact-scan-worker-smoke-v1 */");
   fs.writeFileSync(file,tests);
  }
 }
}

if(fs.existsSync('tests/smoke-test.js')){
 const lines=fs.readFileSync('tests/smoke-test.js','utf8').split('\n');
 console.log('IMPACT_WORKER_SMOKE_CONTEXT_BEGIN');
 console.log(lines.slice(42,54).map((line,index)=>(index+43)+': '+line).join('\n'));
 console.log('IMPACT_WORKER_SMOKE_CONTEXT_END');
}
console.log('Impact analysis now runs in a dedicated Node.js worker thread with shared queueing, stale-snapshot retries and progress status.');
