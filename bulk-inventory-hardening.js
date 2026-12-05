'use strict';
const fs=require('node:fs');
const vm=require('node:vm');
function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Bulk inventory hardening failed: '+label);
 return source.replace(before,after);
}
{
 const file='server.js';let server=fs.readFileSync(file,'utf8');
 if(!server.includes('bulk-inventory-indexed-scan-v1')){
  const oldBlock=[
   " const rawInventory=[...(db.inventory||[]).map(x=>({...x,scope:'product'})),...(db.onPremInventory||[]).map(x=>({...x,scope:'onprem'}))],inventoryByKey=new Map();",
   " for(const item of rawInventory){const master=(db.products||[]).find(p=>norm(p.name)===norm(item.product)),productId=String(item.productId||item.productMasterId||master?.id||norm(item.product)),key=[productId,norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');inventoryByKey.set(key,{...item,productId})}",
   " const out=[],allInventory=[...inventoryByKey.values()];"
  ].join('\n');
  const newBlock=[
   "  /* bulk-inventory-indexed-scan-v1 */",
   "  const productByName=new Map();for(const product of db.products||[]){const key=norm(product.name);if(key&&!productByName.has(key))productByName.set(key,product)}",
   "  const usersById=new Map(),ownerByIdentity=new Map(),teamSpocByTeamId=new Map();",
   "  for(const user of users||[]){usersById.set(String(user.id||''),user);if(user.active===false)continue;for(const identity of [user.email,user.username,user.displayName]){const key=norm(identity);if(key&&!ownerByIdentity.has(key))ownerByIdentity.set(key,user)}if(user.isSpoc)for(const teamId of user.teamIds||[])if(!teamSpocByTeamId.has(String(teamId)))teamSpocByTeamId.set(String(teamId),user)}",
   "  const findActiveTeamUser=(id,teamId)=>{const user=usersById.get(String(id||''));return user&&user.active!==false&&(user.teamIds||[]).includes(teamId)?user:null};",
   "  const rawInventory=[...(db.inventory||[]).map(x=>({...x,scope:'product'})),...(db.onPremInventory||[]).map(x=>({...x,scope:'onprem'}))],inventoryByKey=new Map();",
   "  for(const item of rawInventory){const master=productByName.get(norm(item.product)),productId=String(item.productId||item.productMasterId||master?.id||norm(item.product)),key=[productId,norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');inventoryByKey.set(key,{...item,productId})}",
   "  const out=[],allInventory=[...inventoryByKey.values()],inventoryByComponent=new Map();",
   "  for(const item of allInventory){const key=norm(item.component);if(!key)continue;let list=inventoryByComponent.get(key);if(!list){list=[];inventoryByComponent.set(key,list)}list.push(item)}"
  ].join('\n');
  server=replaceOnce(server,oldBlock,newBlock,'build inventory indexes');
  server=replaceOnce(server,"const component=norm(a.component),hits=component?allInventory.filter(i=>component===norm(i.component)) : [];","const component=norm(a.component),hits=component?(inventoryByComponent.get(component)||[]):[];",'use component index');
  server=replaceOnce(server,"productMaster=(db.products||[]).find(p=>norm(p.name)===norm(i.product))","productMaster=productByName.get(norm(i.product))",'use product index');
  server=replaceOnce(server,"owner=findInventoryOwner(i.owner),productSpoc=users.find(u=>u.id===(i.spocId||productMaster?.spocId)&&u.active!==false&&(u.teamIds||[]).includes(teamId)),teamSpoc=users.find(u=>u.active!==false&&u.isSpoc&&(u.teamIds||[]).includes(teamId)),assignedTo=productSpoc?.id||teamSpoc?.id||owner?.id||old?.assignedTo||''","owner=ownerByIdentity.get(norm(i.owner))||null,productSpoc=findActiveTeamUser(i.spocId||productMaster?.spocId,teamId),teamSpoc=teamSpocByTeamId.get(String(teamId)),assignedTo=productSpoc?.id||teamSpoc?.id||owner?.id||old?.assignedTo||''",'use indexed owner and SPOC lookups');
  server=server.replaceAll("(users.find(u=>u.id===result.assignedTo)||{}).displayName","(usersById.get(String(result.assignedTo||''))||{}).displayName");
  server=server.replaceAll("(users.find(u=>u.id===old.assignedTo)||{}).displayName","(usersById.get(String(old.assignedTo||''))||{}).displayName");
  fs.writeFileSync(file,server);
  console.log('Indexed product inventory matching');
 }
}
{
 const file='server.js';let server=fs.readFileSync(file,'utf8');
 if(!server.includes('bulk-inventory-upload-status-v1')){
  const anchor='let feedTimer=null,feedRunBusy=false;';
  const status=[
   '/* bulk-inventory-upload-status-v1 */',
   "let inventoryUploadScanStatus={running:false,queued:false,startedAt:null,lastCompletedAt:null,lastError:'',scanned:0,imported:0,product:''};",
   'let inventoryUploadScanScheduled=false;',
   'function queueInventoryUploadScan(imported,productName){',
   " inventoryUploadScanStatus={...inventoryUploadScanStatus,queued:true,lastError:'',imported:Number(imported)||0,product:String(productName||'')};",
   ' if(inventoryUploadScanScheduled||inventoryUploadScanStatus.running)return;',
   ' inventoryUploadScanScheduled=true;',
   ' setImmediate(()=>{',
   '  inventoryUploadScanScheduled=false;',
   "  inventoryUploadScanStatus={...inventoryUploadScanStatus,queued:false,running:true,startedAt:new Date().toISOString(),lastError:''};",
   "  try{const results=scan();inventoryUploadScanStatus={...inventoryUploadScanStatus,running:false,queued:false,scanned:results.length,lastCompletedAt:new Date().toISOString(),lastError:''};}",
   "  catch(error){inventoryUploadScanStatus={...inventoryUploadScanStatus,running:false,queued:false,lastCompletedAt:new Date().toISOString(),lastError:String(error&&error.message||error)};console.error('Inventory upload impact scan failed:',error&&error.message||error)}",
   ' });',
   '}'
  ].join('\n');
  server=replaceOnce(server,anchor,anchor+'\n'+status,'install background scan status');
  fs.writeFileSync(file,server);
 }
}
{
 const file='server.js';let server=fs.readFileSync(file,'utf8');
 if(!server.includes('bulk-inventory-async-scan-v1')){
  const start=server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){");
  const end=server.indexOf("\n  if(req.method==='POST'&&u.pathname==='/api/data')",start);
  if(start<0||end<0)throw new Error('Could not locate inventory upload route');
  const route=[
   "  if(req.method==='GET'&&u.pathname==='/api/inventory-upload/status')return send(res,200,inventoryUploadScanStatus);",
   "  if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){",
   "   if(!requireRole(a,res,['admin','analyst']))return;",
   "   const b=await body(req);",
   "   const team=teams.find(t=>t.id===b.teamId);if(!team)return send(res,400,{error:'Select a valid team before uploading.'});",
   "   if(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(team.id)))return send(res,403,{error:'You can only upload inventory for your assigned team.'});",
   "   const productMaster=(db.products||[]).find(p=>p.id===b.productId&&p.teamId===team.id&&p.status!=='Inactive');if(!productMaster)return send(res,400,{error:'Select a valid active product belonging to the selected team.'});",
   "   const spoc=users.find(u=>u.id===b.spocId&&u.active!==false&&(u.teamIds||[]).includes(team.id));if(!spoc)return send(res,400,{error:'Select an active SPOC who belongs to the selected team.'});",
   "   let csvText='';try{csvText=typeof b.csv==='string'?b.csv:(b.file?Buffer.from(String(b.file),'base64').toString('utf8'):'')}catch{return send(res,400,{error:'Unable to read CSV file.'})}",
   "   if(!csvText.trim())return send(res,400,{error:'Select a CSV file containing inventory rows.'});",
   "   if(Buffer.byteLength(csvText,'utf8')>10*1024*1024)return send(res,413,{error:'The inventory CSV is larger than the 10 MB upload limit. Split it into smaller files.'});",
   "   let rows;try{rows=parseCsv(csvText.replace(/^\\uFEFF/,''))}catch{return send(res,400,{error:'Unable to read CSV file.'})}",
   "   if(!rows.length)return send(res,400,{error:'The CSV does not contain any inventory rows.'});",
   "   if(rows.length>10000)return send(res,400,{error:'The CSV contains more than 10,000 inventory rows. Split it into smaller files.'});",
   "   const existing=new Set((db.inventory||[]).filter(item=>norm(item.product)===norm(productMaster.name)).map(item=>norm(item.component))),seen=new Set(),added=[],errors=[];",
   "   rows.forEach((row,index)=>{const values=new Map(Object.entries(row||{}).map(([key,value])=>[String(key).trim().toLowerCase(),String(value||'').trim()]));const read=(...keys)=>{for(const key of keys){const value=values.get(key.toLowerCase());if(value!==undefined)return value}return ''};const component=read('component','component name');",
   "    if(!component){errors.push({row:index+2,error:'Component is required'});return}",
   "    const key=norm(component);if(existing.has(key)||seen.has(key)){errors.push({row:index+2,error:'Duplicate component for '+productMaster.name+': '+component});return}seen.add(key);",
   "    added.push({id:crypto.randomUUID(),productId:productMaster.id,product:productMaster.name,component,version:read('version'),usedFor:read('usedfor','used for'),environment:read('environment'),owner:read('owner'),teamId:team.id,spocId:spoc.id,scope:'product'});",
   "   });",
   "   if(errors.length)return send(res,400,{error:'Inventory file validation failed. Correct the listed rows and upload again.',errors,validRows:added.length});",
   "   db.inventory.push(...added);saveDb();const scanJob=queueInventoryUploadScan(added.length,productMaster.name,added.map(x=>x.component));",
   "   return send(res,202,{ok:true,imported:added.length,scanQueued:true,jobId:scanJob.jobId,scanStatus:scanJob.status,product:productMaster.name,team:team.name,spoc:spoc.displayName});",
   "  }",
   "  /* bulk-inventory-async-scan-v1 */"
  ].join('\n');
  server=server.slice(0,start)+route+server.slice(end);
  new vm.Script(server,{filename:'bulk-inventory-hardened-server.js'});
  fs.writeFileSync(file,server);
  console.log('Inventory CSV upload now returns before background impact scan');
 }
}
{
 const file='public/index.html';let html=fs.readFileSync(file,'utf8');
 if(!html.includes('bulk-inventory-text-upload-v1')){
  const tick=String.fromCharCode(96),dollar=String.fromCharCode(36);
  const before="try{const b=await file.arrayBuffer(),bytes=new Uint8Array(b);let binary='';for(let i=0;i<bytes.length;i+=0x8000)binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));const r=await api('/api/inventory-upload',{file:btoa(binary),teamId,productId,spocId});alert("+tick+"Imported "+dollar+"{r.imported} components for "+dollar+"{r.product} · Team: "+dollar+"{r.team} · SPOC: "+dollar+"{r.spoc}. Impact scan rows: "+dollar+"{r.scanned}."+tick+");closeModal();document.getElementById('inventoryXlsx').value='';await reload()}catch(err){alert(err.message)}";
  const after=[
   'try{',
   " if(file.size>10*1024*1024)throw new Error('The inventory CSV is larger than the 10 MB upload limit. Split it into smaller files.');",
   ' const csv=await file.text();',
   " const saveButton=document.getElementById('saveModal');if(saveButton){saveButton.disabled=true;saveButton.textContent='Uploading inventory…'}",
   " const result=await api('/api/inventory-upload',{csv,teamId,productId,spocId});",
   " closeModal();document.getElementById('inventoryXlsx').value='';try{await reload()}catch(refreshError){console.warn('Inventory saved, but list refresh failed:',refreshError);if(window.showToast)window.showToast('Inventory was uploaded, but the table could not refresh. Reload the page to view it.','warning')}",
   " if(window.showToast)window.showToast('Imported '+result.imported+' components for '+result.product+'. Inventory is available; impact analysis is running in the background.','info');",
   " window.monitorInventoryUploadScan(result.jobId).catch(error=>{console.warn('Inventory scan status check failed:',error);if(window.showToast)window.showToast('Inventory is available. Impact scan status could not be checked: '+error.message,'warning')});",
   "}catch(err){const saveButton=document.getElementById('saveModal');if(saveButton){saveButton.disabled=false;saveButton.textContent='Save'}alert(err.message)}"
  ].join('');
  if(!html.includes(before))throw new Error('Could not locate original base64 inventory upload handler');
  html=html.replace(before,after);
  const monitor=[
   'window.monitorInventoryUploadScan=async function(jobId){',
   " const request=typeof feedSafeApiRequest==='function'?feedSafeApiRequest:api,readStatus=async()=>{let error;for(let attempt=0;attempt<3;attempt++){try{return await request('/api/inventory-upload/status')}catch(e){error=e;await new Promise(resolve=>window.setTimeout(resolve,1000))}}throw error};",
   " let state=await readStatus(),attempts=0,banner=document.getElementById('inventoryScanProgressBanner');",
   " if(!banner){banner=document.createElement('div');banner.id='inventoryScanProgressBanner';banner.setAttribute('role','status');banner.style.cssText='position:fixed;right:18px;bottom:18px;z-index:99999;max-width:440px;padding:12px 16px;border:1px solid var(--line,#334155);border-radius:12px;background:var(--panel,#111827);color:var(--ink,#f8fafc);box-shadow:0 12px 35px rgba(0,0,0,.28);font-size:12px;line-height:1.5';document.body.appendChild(banner)}",
   " const draw=()=>{const total=Number(state.total)||0,scanned=Number(state.scanned)||0,progress=Math.max(0,Math.min(100,Number(state.progress)||0)),remaining=Math.max(0,Math.ceil((Date.parse(state.dueAt||'')-Date.now())/1000));banner.textContent=state.status==='Queued'?(state.waitingForFeeds?'Inventory saved. Waiting for threat-feed refresh to finish.':remaining?'Inventory saved. Impact analysis starts in '+remaining+' seconds.':'Inventory saved. Impact analysis is queued.'):state.status==='Running'?'Impact analysis running: '+scanned+' / '+total+' advisories evaluated ('+progress+'%). '+Number(state.matches||0)+' component matches checked.':state.status==='Failed'?'Inventory is saved, but impact analysis failed: '+(state.lastError||'Unknown error'):'Inventory and impact analysis completed.'};draw();",
   ' while((state.queued||state.running||state.status===\'Queued\'||state.status===\'Running\')&&attempts<1800){',
   '  await new Promise(resolve=>window.setTimeout(resolve,2000));',
   "  state=await readStatus();if(jobId&&state.jobId&&state.jobId!==jobId)break;draw();attempts++;",
   ' }',
   " if(state.queued||state.running||state.status==='Queued'||state.status==='Running'){banner.textContent='Inventory is saved and available. Impact analysis is still running; status will continue to be available when you revisit Product Inventory.';return state}",
   ' try{await reload()}catch(refreshError){console.warn(\'Final inventory/impact refresh failed:\',refreshError)}',
   " if(state.status==='Failed'||state.lastError){if(window.showToast)window.showToast('Inventory saved, but impact analysis failed: '+(state.lastError||'Unknown error'),'error');banner.textContent='Inventory saved. Impact analysis failed: '+(state.lastError||'Unknown error')}",
   " else{if(window.showToast)window.showToast('Inventory upload and impact analysis completed. '+Number(state.scanned||0)+' advisories evaluated.','success');banner.textContent='Inventory upload and impact analysis completed.'}",
   ' window.setTimeout(()=>banner.remove(),7000);return state;',
   '};',
   '/* bulk-inventory-text-upload-v1 */'
  ].join('\n');
  if(!html.includes('</body>'))throw new Error('Could not find document body for inventory scan monitor');
  html=html.replace('</body>','<script id="bulk-inventory-upload-monitor">'+monitor+'</script></body>');
  const scripts=html.split('<script').slice(1).map((part,index)=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new vm.Script(code,{filename:'bulk-inventory-hardened-ui-'+index+'.js'}));
  fs.writeFileSync(file,html);
  console.log('Inventory CSV now uses UTF-8 text and background scan monitoring');
 }
}
// Keep the integration smoke test aligned with the asynchronous upload contract.
{
 const file='tests/smoke-test.js';
 if(fs.existsSync(file)){
  let tests=fs.readFileSync(file,'utf8');
  if(!tests.includes('bulk-inventory-async-smoke-v1')){
   const before="r=await post('/api/inventory-upload',{file:csv,teamId:team,productId:product.id,spocId:spoc},token);assert.equal(r.status,200);assert.equal((await r.json()).imported,1);";
   const after=[
    "r=await post('/api/inventory-upload',{file:csv,teamId:team,productId:product.id,spocId:spoc},token);assert.equal(r.status,202);const uploadResponse=await r.json();assert.equal(uploadResponse.imported,1);assert.equal(uploadResponse.scanQueued,true);",
    "let inventoryScanStatus=null;for(let attempt=0;attempt<500;attempt++){inventoryScanStatus=await (await fetch(base+'/api/inventory-upload/status',{headers:{authorization:'Bearer '+token}})).json();if(!inventoryScanStatus.queued&&!inventoryScanStatus.running)break;await new Promise(resolve=>setTimeout(resolve,20));}",
    "assert.ok(inventoryScanStatus&&inventoryScanStatus.lastCompletedAt,'background inventory impact scan should finish');assert.equal(inventoryScanStatus.lastError,'');",
    "/* bulk-inventory-async-smoke-v1 */"
   ].join('\n');
   if(!tests.includes(before))throw new Error('Bulk inventory hardening failed: original inventory upload smoke assertion was not found');
   tests=tests.replace(before,after);
   fs.writeFileSync(file,tests);
   console.log('Updated inventory upload smoke test to verify background scan completion');
  }
 }
}
console.log('Applied bulk inventory upload hardening.');
