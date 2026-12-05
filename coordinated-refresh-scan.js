'use strict';
const fs=require('node:fs');
const vm=require('node:vm');

function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Coordinated refresh/scan hardening failed: '+label);
 return source.replace(before,after);
}

{
 const file='server.js';
 let server=fs.readFileSync(file,'utf8');
 if(!server.includes('threavise-coordinated-scan-debounce-v1')){
  const marker='/* impact-scan-cooperative-yield-v2 */';
  const start=server.indexOf(marker),end=server.indexOf(marker,start+marker.length);
  if(start<0||end<0)throw new Error('Could not locate the existing impact scan scheduler');
  const runtime=[
   '/* threavise-coordinated-scan-debounce-v1 */',
   "let impactScanActive=false,impactScanScheduled=false,impactScanPending=false,impactScanTimer=null,impactScanWaiters=[];",
   "const restoredImpactScanJob=settings.impactScanJobStatus&&typeof settings.impactScanJobStatus==='object'?settings.impactScanJobStatus:null;",
   "function recoveredComponents(job){const current=job?.components,pending=job?.pendingComponents;if(pending===undefined)return current===undefined?null:current;if(current===null||pending===null)return null;return [...new Set([...(current||[]),...(pending||[])])]}",
   "let impactScanJobStatus=restoredImpactScanJob?{...restoredImpactScanJob,status:['Queued','Running'].includes(restoredImpactScanJob.status)?'Queued':restoredImpactScanJob.status,queued:['Queued','Running'].includes(restoredImpactScanJob.status),running:false,components:recoveredComponents(restoredImpactScanJob),pendingComponents:undefined,pendingDueAt:null,waitingForFeeds:false,dueAt:restoredImpactScanJob.pendingDueAt||restoredImpactScanJob.dueAt||new Date().toISOString(),progress:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.progress)||0,scanned:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.scanned)||0,lastError:['Queued','Running'].includes(restoredImpactScanJob.status)?'Resuming an interrupted impact scan.':''}:{jobId:null,status:'Idle',queued:false,running:false,progress:0,scanned:0,total:0,matches:0,components:null,pendingComponents:undefined,pendingDueAt:null,dueAt:null,waitingForFeeds:false,source:'',imported:0,product:'',startedAt:null,lastCompletedAt:null,lastError:''};",
   "function impactScanStatusSnapshot(){return {...impactScanJobStatus}}",
   "function persistImpactScanStatus(){settings.impactScanJobStatus=impactScanStatusSnapshot();try{saveSettings()}catch(error){console.error('Could not persist impact scan status:',error.message)}}",
   "function updateImpactScanProgress(scanned,total,matches){if(!impactScanActive)return;impactScanJobStatus={...impactScanJobStatus,scanned:Number(scanned)||0,total:Number(total)||0,matches:Number(matches)||0,progress:total?Math.min(99,Math.floor(Number(scanned||0)/Number(total)*100)):0}}",
   "function normalizeImpactScanComponents(value){return Array.isArray(value)&&value.length?[...new Set(value.map(norm).filter(Boolean))]:null}",
   "function mergeImpactScanComponents(current,incoming){if(current===null||incoming===null)return null;return [...new Set([...(current||[]),...(incoming||[])])]}",
   "function settleImpactScanWaiters(error){const waiters=impactScanWaiters.splice(0);for(const waiter of waiters){if(error)waiter.reject(error);else waiter.resolve(impactScanStatusSnapshot())}}",
   "function waitForImpactScanJob(jobId){if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Completed')return Promise.resolve(impactScanStatusSnapshot());if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Failed')return Promise.resolve(impactScanStatusSnapshot());return new Promise((resolve,reject)=>impactScanWaiters.push({jobId,resolve,reject}))}",
   "function queueInventoryUploadScan(imported,productName,components){const testDelay=process.env.TREAVISE_SCAN_TEST_MODE==='1'?25:300000;return queueImpactScanJob({source:'inventory-upload',imported,product:productName,components:normalizeImpactScanComponents(components),debounceMs:testDelay})}",
   "function queueImpactScanJob(meta={}){",
   " const components=Object.prototype.hasOwnProperty.call(meta,'components')?normalizeImpactScanComponents(meta.components):null,dueAt=new Date(Date.now()+Math.max(0,Number(meta.debounceMs)||0)).toISOString();",
   " if(impactScanActive){impactScanPending=true;const pendingComponents=mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components);impactScanJobStatus={...impactScanJobStatus,queued:true,pendingComponents,pendingDueAt:dueAt,pendingImported:(Number(impactScanJobStatus.pendingImported)||0)+(Number(meta.imported)||0),pendingProduct:String(meta.product||impactScanJobStatus.pendingProduct||'')};persistImpactScanStatus();return impactScanStatusSnapshot()}",
   " if(impactScanScheduled||impactScanJobStatus.status==='Queued'){impactScanJobStatus={...impactScanJobStatus,...meta,components:mergeImpactScanComponents(impactScanJobStatus.components,components),dueAt,queued:true,running:false,waitingForFeeds:false,lastError:''};persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot()}",
   " impactScanPending=false;impactScanJobStatus={...impactScanJobStatus,...meta,jobId:crypto.randomUUID(),status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0,components,pendingComponents:undefined,pendingDueAt:null,dueAt,waitingForFeeds:false,source:meta.source||'manual',imported:Number(meta.imported)||0,product:String(meta.product||''),startedAt:null,lastError:''};persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot();",
   "}",
   "function scheduleImpactScanJob(){if(impactScanActive||impactScanJobStatus.status!=='Queued')return;if(impactScanTimer){clearTimeout(impactScanTimer);impactScanTimer=null}impactScanScheduled=false;if(feedRunBusy){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true};persistImpactScanStatus();return}const due=Date.parse(impactScanJobStatus.dueAt||'')||Date.now(),delay=Math.max(0,due-Date.now());impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:false,queued:true};impactScanScheduled=true;persistImpactScanStatus();impactScanTimer=setTimeout(()=>{impactScanTimer=null;impactScanScheduled=false;if(feedRunBusy){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true};persistImpactScanStatus();return}void runImpactScanJob()},delay);if(impactScanTimer&&typeof impactScanTimer.unref==='function')impactScanTimer.unref()}",
   "async function runImpactScanJob(){if(impactScanActive||feedRunBusy||impactScanJobStatus.status!=='Queued')return;impactScanActive=true;impactScanScheduled=false;impactScanJobStatus={...impactScanJobStatus,status:'Running',queued:false,running:true,waitingForFeeds:false,progress:0,scanned:0,total:0,matches:0,startedAt:new Date().toISOString(),lastError:''};persistImpactScanStatus();try{let passes=0;while(true){impactScanPending=false;const components=impactScanJobStatus.components;impactScanJobStatus={...impactScanJobStatus,queued:false,running:true,progress:0,scanned:0,total:0,matches:0};persistImpactScanStatus();await scan(components?{components}:{});if(!impactScanPending)break;passes++;if(passes>=8)throw new Error('Inventory is changing repeatedly. Wait for uploads to finish and run the scan again.');impactScanJobStatus={...impactScanJobStatus,components:impactScanJobStatus.pendingComponents,pendingComponents:undefined,dueAt:impactScanJobStatus.pendingDueAt||new Date().toISOString(),pendingDueAt:null,imported:Number(impactScanJobStatus.pendingImported)||impactScanJobStatus.imported,product:String(impactScanJobStatus.pendingProduct||impactScanJobStatus.product),pendingImported:0,pendingProduct:'',status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0};persistImpactScanStatus();break}if(!impactScanPending){impactScanJobStatus={...impactScanJobStatus,status:'Completed',queued:false,running:false,waitingForFeeds:false,progress:100,lastCompletedAt:new Date().toISOString(),dueAt:null,lastError:''};persistImpactScanStatus();settleImpactScanWaiters(null)}}catch(error){impactScanJobStatus={...impactScanJobStatus,status:'Failed',queued:false,running:false,waitingForFeeds:false,lastError:String(error&&error.message||error||'Impact scan failed.'),lastCompletedAt:new Date().toISOString(),dueAt:null};persistImpactScanStatus();settleImpactScanWaiters(new Error(impactScanJobStatus.lastError))}finally{impactScanActive=false;if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()}}",
   '/* threavise-coordinated-scan-debounce-v1 */'
  ].join('\n');
  server=server.slice(0,start)+runtime+server.slice(end+marker.length);

  const finishBefore="function finishFeedRefreshStatus(error){feedRefreshStatus={...feedRefreshStatus,running:false,phase:error?\"Failed\":\"Completed\",lastCompletedAt:new Date().toISOString(),lastError:error?String(error.message||error):\"\"}}";
  const finishAfter="function finishFeedRefreshStatus(error){feedRefreshStatus={...feedRefreshStatus,running:false,phase:error?\"Failed\":\"Completed\",lastCompletedAt:new Date().toISOString(),lastError:error?String(error.message||error):\"\"};if(typeof scheduleImpactScanJob==='function')scheduleImpactScanJob()}";
  server=replaceOnce(server,finishBefore,finishAfter,'resume scheduled scans after feed completion');

  const feedRoute="if(req.method==='POST'&&u.pathname==='/api/feeds/refresh'){";
  const feedAt=server.indexOf(feedRoute);
  if(feedAt<0)throw new Error('Could not locate manual feed refresh route');
  const roleCheck=" if(!requireRole(a,res,['admin','analyst','superadmin']))return;";
  const roleAt=server.indexOf(roleCheck,feedAt);
  if(roleAt<0)throw new Error('Could not locate feed refresh authorization check');
  server=server.slice(0,roleAt)+roleCheck+"\n if(impactScanActive)return send(res,409,{error:'An impact scan is running. Retry feed refresh after it completes.'});"+server.slice(roleAt+roleCheck.length);

  const autoStart="feedRunBusy=true;beginFeedRefreshStatus('Automatic scheduler'";
  if(server.includes(autoStart))server=server.replace(autoStart,"if(impactScanActive){feedTimer=setTimeout(configureAutoRefresh,60000);return}"+autoStart);

  new vm.Script(server,{filename:'threavise-coordinated-refresh-server.js'});
  fs.writeFileSync(file,server);
 }
}

// Pause periodic page-data refreshes during feed and impact operations and perform one reload after each completion.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('threavise-operation-refresh-coordinator-v1')){
  const liveStart=html.indexOf('<script id="dashboard-live-refresh-script">');
  if(liveStart<0)throw new Error('Could not locate the dashboard live-refresh script');
  const liveEnd=html.indexOf('</script>',liveStart);
  if(liveEnd<0)throw new Error('Dashboard live-refresh script is not closed');
  let live=html.slice(liveStart,liveEnd+9);
  live=replaceOnce(live,'if(busy||!token||document.hidden)return;','if(busy||!token||document.hidden||window.__threaviseRefreshGate?.paused)return;','pause automatic data refresh during feed/impact work');
  live=replaceOnce(live,"var latest=await feedSafeApiRequest('/api/data');","var states=await Promise.all([feedSafeApiRequest('/api/feeds/status'),feedSafeApiRequest('/api/scan/status')]);if(states[0].running||states[1].running){if(window.__threaviseRefreshGate)window.__threaviseRefreshGate.paused=true;return}var latest=await feedSafeApiRequest('/api/data');",'check operation state before data refresh');
  html=html.slice(0,liveStart)+live+html.slice(liveEnd+9);

  const coordinator=[
   '(function(){',
   " if(window.__threaviseRefreshCoordinatorStarted)return;window.__threaviseRefreshCoordinatorStarted=true;",
   " var gate=window.__threaviseRefreshGate=window.__threaviseRefreshGate||{paused:false,feedRunning:false,scanRunning:false,pending:false,reloadPromise:null,completedKeys:new Set(),pollBusy:false};",
   " var request=typeof feedSafeApiRequest==='function'?feedSafeApiRequest:api;",
   " window.refreshThreaviseDataOnce=async function(key){",
   "  var states;try{states=await Promise.all([request('/api/feeds/status'),request('/api/scan/status')])}catch(error){console.warn('Could not verify refresh operation state:',error.message);return false}",
   "  if(states[0].running||states[1].running){gate.paused=true;gate.pending=true;return false}gate.paused=false;",
   "  var refreshKey=String(key||'manual-refresh');if(refreshKey==='scan')refreshKey='scan:'+states[1].jobId+':'+states[1].lastCompletedAt;if(gate.completedKeys.has(refreshKey))return true;if(gate.reloadPromise)return gate.reloadPromise;",
   "  gate.reloadPromise=(async function(){try{if(typeof reload==='function')await reload();var active=document.querySelector('.page.active');if(active&&active.id==='feeds'&&typeof loadThreatSourceStatus==='function')await loadThreatSourceStatus();gate.completedKeys.add(refreshKey);if(gate.completedKeys.size>100)gate.completedKeys.delete(gate.completedKeys.values().next().value);gate.pending=false;return true}finally{gate.reloadPromise=null}})();return gate.reloadPromise;",
   " };",
   " async function poll(){",
   "  if(gate.pollBusy||typeof token==='undefined'||!token)return;gate.pollBusy=true;",
   "  try{var states=await Promise.all([request('/api/feeds/status'),request('/api/scan/status')]),feed=states[0],scan=states[1],wasFeed=gate.feedRunning,wasScan=gate.scanRunning;",
   "   gate.feedRunning=!!feed.running;gate.scanRunning=!!scan.running;gate.paused=gate.feedRunning||gate.scanRunning;",
   "   if(wasFeed&&!feed.running&&feed.lastCompletedAt)gate.pendingFeedKey='feed:'+feed.lastCompletedAt;",
   "   if(wasScan&&!scan.running&&scan.status==='Completed'&&scan.lastCompletedAt)gate.pendingScanKey='scan:'+scan.jobId+':'+scan.lastCompletedAt;",
   "   if(!gate.paused){if(gate.pendingFeedKey){var fk=gate.pendingFeedKey;gate.pendingFeedKey=null;await window.refreshThreaviseDataOnce(fk)}if(gate.pendingScanKey){var sk=gate.pendingScanKey;gate.pendingScanKey=null;await window.refreshThreaviseDataOnce(sk)}}",
   "  }catch(error){console.warn('Operation status polling failed:',error.message)}finally{gate.pollBusy=false}",
   " }",
   " window.setInterval(poll,2000);poll();window.addEventListener('focus',poll);document.addEventListener('visibilitychange',function(){if(!document.hidden)poll()});",
   "})();",
   '/* threavise-operation-refresh-coordinator-v1 */'
  ].join('\n');
  if(!html.includes('</body>'))throw new Error('Could not find document body for refresh coordinator');
  html=html.replace('</body>','<script id="threavise-operation-refresh-coordinator">'+coordinator+'</script></body>');

  html=html.replace(
   "try{await loadThreatSourceStatus();await reload()}catch(refreshError){console.warn('Feed refresh completed; page data reload skipped:',refreshError.message)}",
   "try{await window.refreshThreaviseDataOnce('feed:'+completed.lastCompletedAt);await loadThreatSourceStatus()}catch(refreshError){console.warn('Feed refresh completed; page data reload skipped:',refreshError.message)}"
  );
  html=html.replace(
   "await feedSafeApiRequest('/api/scan',{});await reload();page('results');",
   "await feedSafeApiRequest('/api/scan',{});page('results');await window.refreshThreaviseDataOnce('scan');"
  );
  html=html.replace(
   "closeModal();document.getElementById('inventoryXlsx').value='';try{await reload()}catch(refreshError)",
   "closeModal();document.getElementById('inventoryXlsx').value='';try{await window.refreshThreaviseDataOnce('inventory:'+result.jobId)}catch(refreshError)"
  );
  html=html.replace(
   "try{await reload()}catch(refreshError){console.warn('Final inventory/impact refresh failed:',refreshError)}",
   "try{await window.refreshThreaviseDataOnce('scan:'+jobId+':'+state.lastCompletedAt)}catch(refreshError){console.warn('Final inventory/impact refresh failed:',refreshError)}"
  );

  const scripts=html.split('<script').slice(1).map((part,index)=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new vm.Script(code,{filename:'threavise-coordinated-refresh-ui-'+index+'.js'}));
  fs.writeFileSync(file,html);
 }
}

console.log('Coordinated workflow installed: 300-second upload debounce, feed priority, persistent jobs, incremental scanning and completion-only data refresh.');
