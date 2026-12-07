window.refreshInventoryImpactData=async function(jobId){
 if(!jobId)return false;
 const request=typeof feedSafeApiRequest==='function'?feedSafeApiRequest:api;
 const query='/api/inventory-impact-refresh?jobId='+encodeURIComponent(jobId);
 const payload=await request(query);
 if(!payload||payload.ok!==true||String(payload.jobId)!==String(jobId)||payload.status!=='Completed')return false;
 const normalize=value=>String(value??'').trim().toLowerCase();
 const product=normalize(payload.product),components=new Set((payload.components||[]).map(normalize));
 const matches=row=>normalize(row.product)===product&&[row.matched,row.component].some(value=>components.has(normalize(value)));
 db.inventory=(Array.isArray(db.inventory)?db.inventory:[]).filter(row=>!matches(row)).concat(payload.inventory||[]);
 db.results=(Array.isArray(db.results)?db.results:[]).filter(row=>!matches(row)).concat(payload.results||[]);
 db.updatedAt=payload.updatedAt||db.updatedAt;
 if(payload.remediationSummary)db.remediationSummary=payload.remediationSummary;
 const active=document.querySelector('.page.active');
 if(active&&active.id==='dashboard'&&typeof render==='function')render();
 else{
  if(typeof renderInventoryTable==='function')renderInventoryTable();
  if(typeof renderImpactResultsTable==='function')renderImpactResultsTable();
 }
 if(active&&active.id==='products'&&typeof renderProducts==='function')await renderProducts();
 return true;
};


 window.monitorInventoryUploadScan=async function(jobId){
 const request=typeof feedSafeApiRequest==='function'?feedSafeApiRequest:api;
 const readStatus=async()=>{
  let error;
  for(let attempt=0;attempt<3;attempt++){
   try{return await request('/api/inventory-upload/status')}
   catch(e){error=e;await new Promise(resolve=>window.setTimeout(resolve,1000))}
  }
  throw error;
 };
 let state=await readStatus(),attempts=0,banner=document.getElementById('inventoryScanProgressBanner');
 if(!banner){
  banner=document.createElement('div');
  banner.id='inventoryScanProgressBanner';
  banner.setAttribute('role','status');
  banner.style.cssText='position:fixed;right:18px;bottom:18px;z-index:99999;max-width:440px;padding:12px 16px;border:1px solid var(--line,#334155);border-radius:12px;background:var(--panel,#111827);color:var(--ink,#f8fafc);box-shadow:0 12px 35px rgba(0,0,0,.28);font-size:12px;line-height:1.5';
  document.body.appendChild(banner);
 }
 const draw=()=>{
  const total=Number(state.total)||0,scanned=Number(state.scanned)||0,progress=Math.max(0,Math.min(100,Number(state.progress)||0)),remaining=Math.max(0,Math.ceil((Date.parse(state.dueAt||'')-Date.now())/1000));
  banner.textContent=state.status==='Queued'?(state.waitingForFeeds?'Inventory change saved. Waiting for threat-feed refresh to finish.':remaining?'Inventory change saved. Impact analysis starts in '+remaining+' seconds.':'Inventory change saved. Impact analysis is queued.'):state.status==='Running'?'Impact analysis running: '+scanned+' / '+total+' advisories evaluated ('+progress+'%). '+Number(state.matches||0)+' component matches checked.':state.status==='Failed'?'Inventory is saved, but impact analysis failed: '+(state.lastError||'Unknown error'):'Inventory and impact analysis completed.';
 };
 draw();
 while((state.queued||state.running||state.status==='Queued'||state.status==='Running')&&attempts<1800){
  await new Promise(resolve=>window.setTimeout(resolve,2000));
  state=await readStatus();
  // The status endpoint exposes the most recent global job. Follow a newer
  // queued/running job instead of mistaking it for completion of this upload.
  if(jobId&&state.jobId&&state.jobId!==jobId&&(state.queued||state.running||state.status==='Queued'||state.status==='Running')){
   draw();
   attempts++;
   continue;
  }
  draw();
  attempts++;
 }
 if(state.queued||state.running||state.status==='Queued'||state.status==='Running'){
  banner.textContent='Inventory change is saved and available. Impact analysis is still running; status will continue to be available when you revisit Product Inventory.';
  return state;
 }
 try{
  if(state.status==='Completed'){
   const refreshKey='scan:'+String(state.jobId||jobId||'unknown')+':'+String(state.lastCompletedAt||'');
   let refreshed=false;
   if(typeof window.refreshThreaviseDataOnce==='function'){
    try{refreshed=await window.refreshThreaviseDataOnce(refreshKey)===true}
    catch(refreshError){console.warn('Completed inventory scan; coordinated workspace refresh failed:',refreshError)}
   }
   // Use a small component-scoped delta instead of downloading the complete
   // multi-megabyte advisory workspace after a single inventory change.
   if(!refreshed&&!window.__threaviseRefreshGate?.paused&&typeof window.refreshInventoryImpactData==='function'){
    try{refreshed=await window.refreshInventoryImpactData(state.jobId)===true}
    catch(refreshError){console.warn('Targeted inventory impact refresh failed:',refreshError)}
   }
   if(!refreshed&&!window.__threaviseRefreshGate?.paused&&typeof reload==='function')await reload();
  }
  const active=document.querySelector('.page.active');
  if(active&&active.id==='products'&&typeof renderProducts==='function')await renderProducts();
 }catch(refreshError){console.warn('Final inventory/impact refresh failed:',refreshError)}
 if(state.status==='Failed'||state.lastError){
  if(window.showToast)window.showToast('Inventory change saved, but impact analysis failed: '+(state.lastError||'Unknown error'),'error');
  banner.textContent='Inventory change saved. Impact analysis failed: '+(state.lastError||'Unknown error');
 }else{
  if(window.showToast)window.showToast('Inventory change and impact analysis completed. '+Number(state.scanned||0)+' advisories evaluated.','success');
  banner.textContent='Inventory change and impact analysis completed.';
 }
 window.setTimeout(()=>banner.remove(),7000);
 return state;
};
/* bulk-inventory-text-upload-v1 */

 const request=typeof feedSafeApiRequest==='function'?feedSafeApiRequest:api;
 const readStatus=async()=>{
  let error;
  for(let attempt=0;attempt<3;attempt++){
   try{return await request('/api/inventory-upload/status')}
   catch(e){error=e;await new Promise(resolve=>window.setTimeout(resolve,1000))}
  }
  throw error;
 };
 let state=await readStatus(),attempts=0,banner=document.getElementById('inventoryScanProgressBanner');
 if(!banner){
  banner=document.createElement('div');
  banner.id='inventoryScanProgressBanner';
  banner.setAttribute('role','status');
  banner.style.cssText='position:fixed;right:18px;bottom:18px;z-index:99999;max-width:440px;padding:12px 16px;border:1px solid var(--line,#334155);border-radius:12px;background:var(--panel,#111827);color:var(--ink,#f8fafc);box-shadow:0 12px 35px rgba(0,0,0,.28);font-size:12px;line-height:1.5';
  document.body.appendChild(banner);
 }
 const draw=()=>{
  const total=Number(state.total)||0,scanned=Number(state.scanned)||0,progress=Math.max(0,Math.min(100,Number(state.progress)||0)),remaining=Math.max(0,Math.ceil((Date.parse(state.dueAt||'')-Date.now())/1000));
  banner.textContent=state.status==='Queued'?(state.waitingForFeeds?'Inventory change saved. Waiting for threat-feed refresh to finish.':remaining?'Inventory change saved. Impact analysis starts in '+remaining+' seconds.':'Inventory change saved. Impact analysis is queued.'):state.status==='Running'?'Impact analysis running: '+scanned+' / '+total+' advisories evaluated ('+progress+'%). '+Number(state.matches||0)+' component matches checked.':state.status==='Failed'?'Inventory is saved, but impact analysis failed: '+(state.lastError||'Unknown error'):'Inventory and impact analysis completed.';
 };
 draw();
 while((state.queued||state.running||state.status==='Queued'||state.status==='Running')&&attempts<1800){
  await new Promise(resolve=>window.setTimeout(resolve,2000));
  state=await readStatus();
  // The status endpoint exposes the most recent global job. Follow a newer
  // queued/running job instead of mistaking it for completion of this upload.
  if(jobId&&state.jobId&&state.jobId!==jobId&&(state.queued||state.running||state.status==='Queued'||state.status==='Running')){
   draw();
   attempts++;
   continue;
  }
  draw();
  attempts++;
 }
 if(state.queued||state.running||state.status==='Queued'||state.status==='Running'){
  banner.textContent='Inventory change is saved and available. Impact analysis is still running; status will continue to be available when you revisit Product Inventory.';
  return state;
 }
 try{
  if(state.status==='Completed'){
   const refreshKey='scan:'+String(state.jobId||jobId||'unknown')+':'+String(state.lastCompletedAt||'');
   let refreshed=false;
   if(typeof window.refreshThreaviseDataOnce==='function'){
    try{refreshed=await window.refreshThreaviseDataOnce(refreshKey)===true}
    catch(refreshError){console.warn('Completed inventory scan; coordinated workspace refresh failed:',refreshError)}
   }
   // Keep the browser's advisory and Impact Results cache in sync even when
   // the scan finished too quickly for the background poller to observe it.
   if(!refreshed&&!window.__threaviseRefreshGate?.paused&&typeof reload==='function')await reload();
  }
  const active=document.querySelector('.page.active');
  if(active&&active.id==='products'&&typeof renderProducts==='function')await renderProducts();
 }catch(refreshError){console.warn('Final inventory/impact refresh failed:',refreshError)}
 if(state.status==='Failed'||state.lastError){
  if(window.showToast)window.showToast('Inventory change saved, but impact analysis failed: '+(state.lastError||'Unknown error'),'error');
  banner.textContent='Inventory change saved. Impact analysis failed: '+(state.lastError||'Unknown error');
 }else{
  if(window.showToast)window.showToast('Inventory change and impact analysis completed. '+Number(state.scanned||0)+' advisories evaluated.','success');
  banner.textContent='Inventory change and impact analysis completed.';
 }
 window.setTimeout(()=>banner.remove(),7000);
 return state;
};
/* bulk-inventory-text-upload-v1 */
