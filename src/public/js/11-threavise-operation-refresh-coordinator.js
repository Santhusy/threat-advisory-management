(function(){
 if(window.__threaviseRefreshCoordinatorStarted)return;
 window.__threaviseRefreshCoordinatorStarted=true;
 var gate=window.__threaviseRefreshGate=window.__threaviseRefreshGate||{
  paused:false,feedRunning:false,scanRunning:false,pending:false,reloadPromise:null,
  completedKeys:new Set(),pollBusy:false
 };
 var request=typeof feedSafeApiRequest==='function'?feedSafeApiRequest:api;
 function isScanBusy(scan){
  return !!(scan&&(
   scan.running||scan.queued||scan.status==='Queued'||scan.status==='Running'
  ));
 }
 window.refreshThreaviseDataOnce=async function(key){
  var states;
  try{states=await Promise.all([request('/api/feeds/status'),request('/api/scan/status')])}
  catch(error){console.warn('Could not verify refresh operation state:',error.message);return false}
  if(states[0].running||isScanBusy(states[1])){
   gate.paused=true;gate.pending=true;return false;
  }
  gate.paused=false;
  var refreshKey=String(key||'manual-refresh');
  if(refreshKey==='scan')refreshKey='scan:'+states[1].jobId+':'+states[1].lastCompletedAt;
  if(gate.completedKeys.has(refreshKey))return true;
  if(gate.reloadPromise)return gate.reloadPromise;
  gate.reloadPromise=(async function(){
   try{
    var refreshed=false;
    if(refreshKey.indexOf('scan:')===0&&typeof window.refreshInventoryImpactData==='function'){
     var jobId=refreshKey.split(':')[1];
     try{refreshed=await window.refreshInventoryImpactData(jobId)===true}
     catch(targetError){console.warn('Targeted scan refresh unavailable:',targetError.message)}
    }
    if(!refreshed&&typeof window.refreshVisibleModuleData==='function')
     await window.refreshVisibleModuleData();
    var active=document.querySelector('.page.active');
    if(active&&active.id==='feeds'&&typeof loadThreatSourceStatus==='function')
     await loadThreatSourceStatus();
    gate.completedKeys.add(refreshKey);
    if(gate.completedKeys.size>100)gate.completedKeys.delete(gate.completedKeys.values().next().value);
    gate.pending=false;
    return true;
   }finally{gate.reloadPromise=null}
  })();
  return gate.reloadPromise;
 };
 async function poll(){
  if(gate.pollBusy||typeof token==='undefined'||!token)return;
  gate.pollBusy=true;
  try{
   var states=await Promise.all([request('/api/feeds/status'),request('/api/scan/status')]);
   var feed=states[0],scan=states[1],wasFeed=gate.feedRunning,wasScan=gate.scanRunning;
   var scanBusy=isScanBusy(scan);
   window.dispatchEvent(new CustomEvent('threavise:feed-status',{detail:feed}));
   gate.feedRunning=!!feed.running;
   gate.scanRunning=scanBusy;
   gate.paused=gate.feedRunning||gate.scanRunning;
   if(wasFeed&&!feed.running&&feed.lastCompletedAt)
    gate.pendingFeedKey='feed:'+feed.lastCompletedAt;
   if(wasScan&&!scanBusy&&scan.status==='Completed'&&scan.lastCompletedAt)
    gate.pendingScanKey='scan:'+scan.jobId+':'+scan.lastCompletedAt;
   if(!gate.paused){
    // A completed global impact scan includes the just-refreshed feed data.
    // Avoid a second full refresh for the preceding feed-completion event.
    if(gate.pendingScanKey){
     gate.pendingFeedKey=null;
     var scanKey=gate.pendingScanKey;gate.pendingScanKey=null;
     await window.refreshThreaviseDataOnce(scanKey);
    }else if(gate.pendingFeedKey){
     var feedKey=gate.pendingFeedKey;gate.pendingFeedKey=null;
     await window.refreshThreaviseDataOnce(feedKey);
    }
   }
  }catch(error){console.warn('Operation status polling failed:',error.message)}
  finally{gate.pollBusy=false}
 }
 window.setInterval(poll,4000);
 poll();
 window.addEventListener('focus',poll);
 window.addEventListener('threavise:login',poll);
 document.addEventListener('visibilitychange',function(){if(!document.hidden)poll()});
})();

/* threavise-operation-refresh-coordinator-v1 */
