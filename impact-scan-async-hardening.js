'use strict';
const fs=require('node:fs');
const vm=require('node:vm');

function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Chunked impact scan hardening failed: '+label);
 return source.replace(before,after);
}

{
 const file='server.js';
 let server=fs.readFileSync(file,'utf8');
 if(!server.includes('impact-scan-cooperative-yield-v1')){
  const scanStart=server.indexOf('function scan(){');
  const scanEnd=server.indexOf('\nconst IMPACT_NOTIFICATION_DEFAULTS',scanStart);
  if(scanStart<0||scanEnd<0)throw new Error('Could not locate the existing impact scan implementation');
  let scanSource=server.slice(scanStart,scanEnd);
  scanSource=replaceOnce(scanSource,'function scan(){','async function scan(options={}){','make the existing scanner awaitable and accept incremental component scope');
  scanSource=replaceOnce(scanSource,'dedupeAdvisoryRecords();','const scanComponents=Array.isArray(options.components)&&options.components.length?new Set(options.components.map(norm).filter(Boolean)):null,previousScanResults=[...(db.results||[])];dedupeAdvisoryRecords();const scanAdvisories=scanComponents?db.advisories.filter(a=>scanComponents.has(norm(a.component))):db.advisories;let __impactScanned=0,__impactMatches=0,__impactTotal=scanAdvisories.length;','prepare incremental scan scope and counters');
  scanSource=replaceOnce(scanSource,'for(const a of db.advisories){','for(const a of scanAdvisories){if(__impactScanned%5===0){updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);await new Promise(resolve=>setImmediate(resolve))}','yield between advisory batches');
  scanSource=replaceOnce(scanSource,'for(const i of hits){','for(const i of hits){__impactMatches++;if(__impactMatches%200===0){updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);await new Promise(resolve=>setImmediate(resolve))}','yield between large inventory match batches');
  scanSource=replaceOnce(scanSource,"a.scanStatus='Scanned';","__impactScanned++;a.scanStatus='Scanned';if(__impactScanned%5===0||__impactScanned===__impactTotal)updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);",'publish completed advisory progress');
  scanSource=replaceOnce(scanSource,'db.results=out;saveDb();','db.results=scanComponents?[...previousScanResults.filter(row=>!scanComponents.has(norm(row.component))&&!scanComponents.has(norm(row.matched))),...out]:out;saveDb();','merge incremental findings without deleting unrelated findings');
  const inventoryBlock="const rawInventory=[...(db.inventory||[]).map(x=>({...x,scope:'product'})),...(db.onPremInventory||[]).map(x=>({...x,scope:'onprem'}))],inventoryByKey=new Map();";
  const scopedInventoryBlock="const rawInventory=[...(db.inventory||[]).filter(x=>!scanComponents||scanComponents.has(norm(x.component))).map(x=>({...x,scope:'product'})),...(db.onPremInventory||[]).filter(x=>!scanComponents||scanComponents.has(norm(x.component))).map(x=>({...x,scope:'onprem'}))],inventoryByKey=new Map();";
  scanSource=replaceOnce(scanSource,inventoryBlock,scopedInventoryBlock,'limit inventory indexing to selected components during incremental scans');
  server=server.slice(0,scanStart)+scanSource+server.slice(scanEnd);

  const oldManualRoute="if(req.method==='POST'&&u.pathname==='/api/scan'){if(!requireRole(a,res,['admin','analyst','superadmin']))return;const r=scan();return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt})}";
  const newManualRoute=[
   "if(req.method==='POST'&&u.pathname==='/api/scan'){",
   " if(!requireRole(a,res,['admin','analyst','superadmin']))return;",
   " const job=queueImpactScanJob({source:'manual'});",
   " const completed=await waitForImpactScanJob(job.jobId);",
   " if(completed.status!=='Completed')return send(res,500,{error:completed.lastError||'Impact scan failed.',jobId:job.jobId,scanStatus:impactScanStatusSnapshot()});",
   " return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt,jobId:job.jobId});",
   "}"
  ].join('');
  server=replaceOnce(server,oldManualRoute,newManualRoute,'route manual impact scans through the shared job queue');

  const oldStatus="if(req.method==='GET'&&u.pathname==='/api/inventory-upload/status')return send(res,200,inventoryUploadScanStatus);";
  const newStatus=[
   "if(req.method==='GET'&&u.pathname==='/api/scan/status')return send(res,200,impactScanStatusSnapshot());",
   "if(req.method==='GET'&&u.pathname==='/api/inventory-upload/status')return send(res,200,impactScanStatusSnapshot());"
  ].join('\n  ');
  server=replaceOnce(server,oldStatus,newStatus,'share scan progress status with manual and inventory scans');

  server=replaceOnce(server,
   "db.inventory.push(...added);saveDb();queueInventoryUploadScan(added.length,productMaster.name);",
   "db.inventory.push(...added);saveDb();const scanJob=queueInventoryUploadScan(added.length,productMaster.name);",
   'queue background scan after the upload has been saved');
  server=replaceOnce(server,
   "return send(res,202,{ok:true,imported:added.length,scanQueued:true,product:productMaster.name,team:team.name,spoc:spoc.displayName});",
   "return send(res,202,{ok:true,imported:added.length,scanQueued:true,jobId:scanJob.jobId,scanStatus:scanJob.status,product:productMaster.name,team:team.name,spoc:spoc.displayName});",
   'include the background scan job ID in the upload response');

  const runtime=[
   '/* impact-scan-cooperative-yield-v2 */',
   "let impactScanActive=false,impactScanScheduled=false,impactScanPending=false,impactScanWaiters=[];",
   "const restoredImpactScanJob=settings.impactScanJobStatus&&typeof settings.impactScanJobStatus==='object'?settings.impactScanJobStatus:null;",
   "let impactScanJobStatus=restoredImpactScanJob?{...restoredImpactScanJob,status:['Queued','Running'].includes(restoredImpactScanJob.status)?'Queued':restoredImpactScanJob.status,queued:['Queued','Running'].includes(restoredImpactScanJob.status),running:false,progress:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.progress)||0,scanned:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.scanned)||0,lastError:['Queued','Running'].includes(restoredImpactScanJob.status)?'Resuming an interrupted impact scan.':''}: {jobId:null,status:'Idle',queued:false,running:false,progress:0,scanned:0,total:0,matches:0,components:null,pendingComponents:undefined,source:'',imported:0,product:'',startedAt:null,lastCompletedAt:null,lastError:''};",
   "function impactScanStatusSnapshot(){return {...impactScanJobStatus}}",
   "function persistImpactScanStatus(){settings.impactScanJobStatus=impactScanStatusSnapshot();try{saveSettings()}catch(error){console.error('Could not persist impact scan status:',error.message)}}",
   "function updateImpactScanProgress(scanned,total,matches){if(!impactScanActive)return;impactScanJobStatus={...impactScanJobStatus,scanned:Number(scanned)||0,total:Number(total)||0,matches:Number(matches)||0,progress:total?Math.min(99,Math.floor(Number(scanned||0)/Number(total)*100)):0}}",
   "function normalizeImpactScanComponents(value){return Array.isArray(value)&&value.length?[...new Set(value.map(norm).filter(Boolean))]:null}",
   "function mergeImpactScanComponents(current,incoming){if(current===undefined)return incoming;if(current===null||incoming===null)return null;return [...new Set([...current,...incoming])]}",
   "function settleImpactScanWaiters(error){const waiters=impactScanWaiters.splice(0);for(const waiter of waiters){if(error)waiter.reject(error);else waiter.resolve(impactScanStatusSnapshot())}}",
   "function waitForImpactScanJob(jobId){if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Completed')return Promise.resolve(impactScanStatusSnapshot());if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Failed')return Promise.resolve(impactScanStatusSnapshot());return new Promise((resolve,reject)=>impactScanWaiters.push({jobId,resolve,reject}))}",
   "function queueInventoryUploadScan(imported,productName,components){return queueImpactScanJob({source:'inventory-upload',imported,product:productName,components:normalizeImpactScanComponents(components)})}",
   "function queueImpactScanJob(meta={}){",
   " const components=Object.prototype.hasOwnProperty.call(meta,'components')?normalizeImpactScanComponents(meta.components):null;",
   " if(impactScanActive){impactScanPending=true;const pendingComponents=mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components);impactScanJobStatus={...impactScanJobStatus,queued:true,pendingComponents};persistImpactScanStatus();return impactScanStatusSnapshot()}",
   " if(impactScanScheduled){const combined=mergeImpactScanComponents(impactScanJobStatus.components,components);impactScanJobStatus={...impactScanJobStatus,...meta,components:combined,queued:true};persistImpactScanStatus();return impactScanStatusSnapshot()}",
   " impactScanPending=false;",
   " impactScanJobStatus={...impactScanJobStatus,jobId:crypto.randomUUID(),status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0,components,pendingComponents:undefined,source:meta.source||'manual',imported:Number(meta.imported)||0,product:String(meta.product||''),startedAt:null,lastError:''};",
   " persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot();",
   "}",
   "function scheduleImpactScanJob(){if(impactScanActive||impactScanScheduled)return;impactScanScheduled=true;setImmediate(()=>{impactScanScheduled=false;if(feedRunBusy){setTimeout(scheduleImpactScanJob,1000);return}void runImpactScanJob()})}",
   "async function runImpactScanJob(){",
   " if(impactScanActive)return;",
   " impactScanActive=true;impactScanJobStatus={...impactScanJobStatus,status:'Running',queued:false,running:true,progress:0,scanned:0,total:0,matches:0,startedAt:new Date().toISOString(),lastError:''};persistImpactScanStatus();",
   " try{",
   "  let passes=0;",
   "  while(true){",
   "   impactScanPending=false;",
   "   impactScanJobStatus={...impactScanJobStatus,queued:false,running:true,progress:0,scanned:0,total:0,matches:0};",
   "   await scan(impactScanJobStatus.components?{components:impactScanJobStatus.components}:{});",
   "   if(!impactScanPending)break;",
   "   passes++;if(passes>=8)throw new Error('Inventory is changing repeatedly. Wait for uploads to finish and run the scan again.');",
   "   if(impactScanJobStatus.pendingComponents!==undefined)impactScanJobStatus={...impactScanJobStatus,components:impactScanJobStatus.pendingComponents,pendingComponents:undefined};",
   "  }",
   "  impactScanJobStatus={...impactScanJobStatus,status:'Completed',queued:false,running:false,progress:100,lastCompletedAt:new Date().toISOString(),lastError:''};persistImpactScanStatus();settleImpactScanWaiters(null);",
   " }catch(error){impactScanJobStatus={...impactScanJobStatus,status:'Failed',queued:false,running:false,lastError:String(error&&error.message||error||'Impact scan failed.'),lastCompletedAt:new Date().toISOString()};persistImpactScanStatus();settleImpactScanWaiters(new Error(impactScanJobStatus.lastError))}",
   " finally{impactScanActive=false;if(impactScanPending&&!impactScanJobStatus.running){impactScanJobStatus={...impactScanJobStatus,status:'Queued',queued:true,running:false};persistImpactScanStatus();scheduleImpactScanJob()}}",
   "}",
   '/* impact-scan-cooperative-yield-v2 */'
  ].join('\n');
  server=replaceOnce(server,"server.listen(PORT,'0.0.0.0',",runtime+"\nserver.listen(PORT,'0.0.0.0',",'install cooperative background scan queue');

  // Prevent scheduled/manual feed refresh from mutating the advisory catalogue mid-scan.
  if(server.includes('if(feedRunBusy)return;feedRunBusy=true;')){
   server=server.replace('if(feedRunBusy)return;feedRunBusy=true;','if(feedRunBusy||impactScanJobStatus.running)return;feedRunBusy=true;');
  }
  if(server.includes("if(feedRunBusy)return send(res,202,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.'")){
   server=server.replace("if(feedRunBusy)return send(res,202,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.'",
    "if(impactScanJobStatus.running)return send(res,409,{error:'An impact scan is running. Wait for it to finish before refreshing threat feeds.'});if(feedRunBusy)return send(res,202,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.'");
  }

  const listenerCallback="()=>console.log(\`Threat Advisory Impact Scanner listening on \${HOST}:\${PORT}\`)";
  if(!server.includes(listenerCallback))throw new Error('Could not locate server listener for interrupted scan recovery');
  server=server.replace(listenerCallback,"()=>{console.log(\`Threat Advisory Impact Scanner listening on \${HOST}:\${PORT}\`);if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()}");
  new vm.Script(server,{filename:'impact-scan-cooperative-server.js'});
  fs.writeFileSync(file,server);
 }
}

{
 const file='tests/smoke-test.js';
 if(fs.existsSync(file)){
  let tests=fs.readFileSync(file,'utf8');
  if(!tests.includes('impact-scan-cooperative-smoke-v1')){
   const old="assert.ok(inventoryScanStatus&&inventoryScanStatus.lastCompletedAt,'background inventory impact scan should finish');assert.equal(inventoryScanStatus.lastError,'');";
   const next=old+"\n assert.equal(inventoryScanStatus.status,'Completed');assert.equal(inventoryScanStatus.progress,100);";
   if(!tests.includes(old))throw new Error('Could not find the inventory upload completion assertion');
   tests=tests.replace(old,next+"\n /* impact-scan-cooperative-smoke-v1 */");
   fs.writeFileSync(file,tests);
  }
 }
}

console.log('Impact scans now yield between bounded advisory and inventory batches, with one shared queue and progress status.');
