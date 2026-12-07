async function renderProducts(){
 const el=document.getElementById('productTable');if(!el)return;
 el.innerHTML='<div class="empty">Loading products…</div>';
 try{
  const d=await api('/api/products',undefined,'GET',15000);
  const ps=Array.isArray(d.products)?d.products:[];
  db.products=ps;
  if(Array.isArray(d.teams))teams=d.teams;
  if(Array.isArray(d.users))users=d.users;
  const inventoryCount=p=>Number(d.inventoryCounts?.[p.id]??db.inventory.filter(i=>String(i.product).toLowerCase()===String(p.name).toLowerCase()).length);
  el.innerHTML=table(['Product','Owning Team','Product SPOC','Status','Inventory','Actions'],ps.map(p=>`<tr><td><b>${esc(p.name)}</b><div class="sub">${esc(p.description||'')}</div></td><td>${esc(teamName(p.teamId))}</td><td>${esc(users.find(u=>u.id===p.spocId)?.username||'—')}</td><td>${pill(p.status||'Active')}</td><td>${inventoryCount(p)}</td><td><button class="btn" onclick="editProduct('${p.id}')">Edit</button> <button class="btn danger" onclick="deleteProduct('${p.id}')">Delete</button></td></tr>`));
 }catch(e){
  el.innerHTML='<div class="notice" role="alert">Unable to load products: '+esc(e.message||e)+'. Reopen the Product Management tab to retry.</div>';
  console.error('Product Management load failed:',e);
 }
}
async function loadInventoryData(){
 pageState.inventory=1;
 await renderInventoryTable();
}


function productSpocOptions(teamId,selected=''){return users.filter(u=>u.active!==false&&(u.teamIds||[]).includes(teamId)).map(u=>`<option value="${u.id}" ${u.id===selected?'selected':''}>${esc(u.username)}</option>`).join('')}
function showProduct(p={}){
 const content=field('Product name','name','text',p.name||'')+field('Description','description','text',p.description||'')+
 `<div class="field"><label>Owning team</label><select id="productTeam" onchange="document.getElementById('productSpoc').innerHTML=productSpocOptions(this.value)"><option value="">Select team</option>${teams.map(t=>`<option value="${t.id}" ${p.teamId===t.id?'selected':''}>${esc(t.name)}</option>`).join('')}</select></div><div class="field"><label>Product SPOC</label><select id="productSpoc"><option value="">Select SPOC</option>${productSpocOptions(p.teamId||'',p.spocId||'')}</select></div><div class="field"><label>Status</label><select id="productStatus"><option ${p.status==='Active'?'selected':''}>Active</option><option ${p.status==='Inactive'?'selected':''}>Inactive</option></select></div>`;
 modal(p.id?'Edit product':'Create product',content,async()=>{const v=vals();delete v.code;v.teamId=document.getElementById('productTeam').value;v.spocId=document.getElementById('productSpoc').value;v.status=document.getElementById('productStatus').value;if(!v.name||!v.teamId||!v.spocId)return alert('Product, owning team and product SPOC are required.');try{const result=p.id?await api('/api/products/'+p.id,v,'PUT'):await api('/api/products',v);closeModal();await reload();renderProducts();if(Array.isArray(result.analysisJobs)&&result.analysisJobs.length)monitorInventoryImpactJobs(result.analysisJobs.map(job=>job.componentId)).catch(error=>console.warn('Impact analysis monitor:',error.message))}catch(e){alert(e.message)}});
}
async function editProduct(id){const d=await api('/api/products');showProduct((d.products||[]).find(p=>p.id===id)||{})}
async function deleteProduct(id){if(!confirm('Delete this product? Products with linked inventory cannot be deleted.'))return;try{await api('/api/products/'+id,null,'DELETE');await reload();renderProducts()}catch(e){alert(e.message)}}
async function reload(){db=await api('/api/data');teams=db.teams||teams;notifications=db.notifications||[];document.getElementById('notifyCount').textContent=notifications.length;render()}

function applyInventorySaveResult(result) {
 const saved=Array.isArray(result?.items)?result.items:(result?.item?[result.item]:[]);
 db.inventory=Array.isArray(db.inventory)?db.inventory:[];
 for(const item of saved){
  const index=db.inventory.findIndex(row=>row.id===item.id);
  if(index>=0)db.inventory[index]=item;else db.inventory.push(item);
 }
 if(typeof renderProducts==='function')renderProducts();
 if(typeof renderInventoryTable==='function')renderInventoryTable();
 if(saved.length&&typeof monitorInventoryImpactJobs==='function')window.setTimeout(()=>monitorInventoryImpactJobs(saved.map(item=>item.id)),0);
}
async function monitorInventoryImpactJobs(componentIds){
 const ids=[...new Set((componentIds||[]).map(value=>String(value||'').trim()).filter(Boolean))];
 if(!ids.length)return;
 const query='/api/inventory-analysis-status?ids='+encodeURIComponent(ids.join(','));
 const idSet=new Set(ids);
 let completed=false,lastSnapshotKey='';
 for(let attempt=0;attempt<300;attempt++){
  if(attempt)await new Promise(resolve=>window.setTimeout(resolve,2000));
  try{
   const payload=await api(query),items=Array.isArray(payload.items)?payload.items:[];
   const merge=(rows,incoming)=>{
    const byId=new Map((rows||[]).map(item=>[String(item.id||''),item]));
    for(const item of incoming)byId.set(String(item.id||''),item);
    return [...byId.values()];
   };
   const nextSnapshotKey=JSON.stringify({
    items:items.map(item=>[
     item.id,item.analysisStatus,item.analysisError,item.analysisMatchCount,
     item.analysisCompletedAt,item.analysisFailedAt,item.updatedAt
    ]),
    results:(payload.results||[]).map(result=>[
     result.id,result.inventoryItemId,result.verdict,result.status,result.priority,
     result.assignedTo,result.updatedAt,result.cvss,result.epss
    ])
   });
   const snapshotChanged=nextSnapshotKey!==lastSnapshotKey;
   lastSnapshotKey=nextSnapshotKey;
   db.inventory=merge(db.inventory,items.filter(item=>!item.scope||item.scope==='product'));
   db.onPremInventory=merge(db.onPremInventory,items.filter(item=>item.scope==='onprem'));
   db.results=(db.results||[]).filter(result=>!idSet.has(String(result.inventoryItemId||'')))
    .concat((payload.results||[]));
   if(payload.updatedAt)db.updatedAt=payload.updatedAt;
   // Avoid rebuilding the tables on every two-second poll. Repaint only when
   // the component state or its findings actually change.
   if(snapshotChanged){
    const active=document.querySelector('.page.active');
    const inventoryPanel=document.querySelector('#products [data-module-panel="inventory"]');
    if(active&&active.id==='products'&&inventoryPanel&&!inventoryPanel.hidden&&typeof renderInventoryTable==='function')
     await renderInventoryTable();
    if(active&&active.id==='results'&&typeof renderImpactResultsTable==='function')
     await renderImpactResultsTable();
    if(active&&active.id==='dashboard'&&typeof render==='function')render();
   }
   const pending=items.some(item=>['Pending','Processing','Queued'].includes(String(item.analysisStatus||'')));
   if(items.length&& !pending){
    completed=true;
    const failed=items.filter(item=>item.analysisStatus==='Failed');
    const affected=(payload.results||[]).filter(result=>['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(result.verdict));
    if(failed.length){
     if(window.showToast)window.showToast(failed.length+' component impact analysis job(s) failed. Check the component status for details.','error');
    }else if(window.showToast){
     window.showToast('Inventory analysis completed. '+affected.length+' related finding(s) are now reflected in Impact Results and the dashboard.','success');
    }
    break;
   }
   if(!items.length)break;
  }catch(error){
   console.warn('Could not refresh component impact status:',error.message||error);
  }
 }
 if(!completed)console.info('Inventory analysis remains queued or processing; status will be visible when it completes.');
}

async function saveResult(id,b){
 const statusControl=document.getElementById('status-'+id),notesControl=document.getElementById('notes-'+id),patchVersionControl=document.getElementById('patched-version-'+id);
 if(!statusControl||!notesControl||!patchVersionControl)return alert('The remediation fields could not be found. Refresh the page and try again.');
 const patchedVersion=String(patchVersionControl.value||'').trim();
 if(['Patch Applied','Patched','Validation Pending'].includes(statusControl.value)&&!patchedVersion)return alert('Enter the patched version before submitting this remediation status.');
 const payload={id,status:statusControl.value,notes:notesControl.value,patchedVersion};
 const old=b.textContent;b.disabled=true;b.textContent='Saving';
 try{
  const response=await api('/api/result',payload);
  if(response.result&&(response.result.status!==payload.status||response.result.notes!==payload.notes||(['Patch Applied','Patched','Validation Pending'].includes(payload.status)&&response.result.patchedVersion!==payload.patchedVersion)))throw Error('The server response did not match the submitted remediation details.');
  await reload();
  const saved=db.results.find(x=>x.id===id);
  if(!saved||saved.status!==payload.status||saved.notes!==payload.notes||(['Patch Applied','Patched','Validation Pending'].includes(payload.status)&&saved.patchedVersion!==payload.patchedVersion))throw Error('The remediation update was not retained. Please try again and check the server logs.');
  page('results');
  const inventoryNotice=response.result&&response.result.inventoryVersion?' Product Inventory updated to version '+response.result.inventoryVersion+'.':'';if(window.showToast)window.showToast('Remediation status and notes saved successfully.'+inventoryNotice,'success');
 }catch(e){alert(e.message)}
 finally{b.disabled=false;b.textContent=old}
}
async function scan(){
 if(!canEdit())return;
 const scanButton=Array.from(document.querySelectorAll('button')).find(x=>String(x.getAttribute('onclick')||'').includes('scan()'));
 const originalText=scanButton?scanButton.textContent:'';
 if(scanButton){scanButton.disabled=true;scanButton.textContent='Feed refreshing…'}
 try{
  await feedSafeApiRequest('/api/feeds/refresh',{});
  await window.waitForFeedRefresh(state=>{if(scanButton)scanButton.textContent=state.phase||'Feed refreshing…'});
  if(scanButton)scanButton.textContent='Running impact scan…';
  await feedSafeApiRequest('/api/scan',{});page('results');await window.refreshThreaviseDataOnce('scan');
  if(window.showToast)window.showToast('Latest threat feeds refreshed and the Impact Scanner completed.','success');
 }catch(e){alert('Feed refresh or impact scan failed: '+e.message)}
 finally{if(scanButton){scanButton.disabled=false;scanButton.textContent=originalText}}
}
/* feed-refresh-nonblocking-scan-v1 */
function modal(title,content,save,extras=[]){document.getElementById('modalHost').innerHTML=`<div class="modalback"><div class="modal"><h2>${title}</h2><div class="grid">${content}</div><div class="modalfoot">${extras.map((x,i)=>`<button class="btn" data-extra="${i}">${x.label}</button>`).join('')}<button class="btn" onclick="closeModal()">Cancel</button><button class="btn primary" id="saveModal">Save</button></div></div></div>`;document.getElementById('saveModal').onclick=save;extras.forEach((x,i)=>document.querySelector(`[data-extra="${i}"]`).onclick=x.run)}
function closeModal(){document.getElementById('modalHost').innerHTML=''}
function showAdvisory(x={}){modal('Advisory',field('Advisory ID','id','text',x.id||'')+field('Component Name','component','text',x.component||'')+field('CVE','cve','text',x.cve||'')+field('Severity','severity','text',x.severity||'')+field('CVSS','cvss','text',x.cvss||'')+field('Affected versions','affected','text',x.affected||'')+field('Fixed in','fixed','text',x.fixed||''),async()=>{let v=vals();if(!v.component&&!v.cve)return alert('Enter component or CVE');if(x.id)Object.assign(x,v);else db.advisories.push({...v,id:v.id||crypto.randomUUID(),scanStatus:'Pending'});await api('/api/data',db);await scan();closeModal()})}
function editAdv(id){showAdvisory(db.advisories.find(x=>x.id===id)||{})}
function spocOptions(teamId,selected=''){return users.filter(u=>u.active!==false&&(u.teamIds||[]).includes(teamId)).map(u=>`<option value="${u.id}" ${selected===u.id?'selected':''}>${esc(u.username)}${u.isSpoc?' · Team SPOC':''}</option>`).join('')}
function showInventory(x={}){
 const products=(db.products||[]).filter(p=>p.status!=='Inactive');
 if(!products.length)return alert('Create an active product in Product Management before adding components.');
 const selected=(db.products||[]).find(p=>p.name===x.product);
 const content=`<div class="field"><label>Product</label><select id="invProduct"><option value="">Select product</option>${products.map(p=>`<option value="${p.id}" ${selected?.id===p.id?'selected':''}>${esc(p.name)}</option>`).join('')}</select></div>`+
 field('Component Name','component','text',x.component||'')+field('Version','version','text',x.version||'')+field('Used for','usedFor','text',x.usedFor||'')+field('Environment','environment','text',x.environment||'')+
 `<div class="field"><label>Owning team</label><input id="invTeamDisplay" value="" readonly placeholder="Automatically set from product"></div><div class="field"><label>Product SPOC</label><input id="invSpocDisplay" value="" readonly placeholder="Automatically set from product"></div>`;
 modal(x.id?'Edit inventory component':'Add inventory component',content,async()=>{
  const v=vals(),p=(db.products||[]).find(q=>q.id===document.getElementById('invProduct').value);
  if(!p)return alert('Select a product from Product Management.');
  if(!v.component)return alert('Component name is required.');
  try{const payload={...v,productId:p.id},result=x.id?await api('/api/inventory-items/'+x.id,payload,'PUT'):await api('/api/inventory-items',{productId:p.id,items:[v]});closeModal();applyInventorySaveResult(result);if(window.showToast)window.showToast('Inventory component saved. Impact analysis has been queued automatically.','success')}
  catch(e){alert('Could not save component: '+e.message)}
 });
 const sync=()=>{const p=(db.products||[]).find(q=>q.id===document.getElementById('invProduct').value);document.getElementById('invTeamDisplay').value=p?teamName(p.teamId):'';document.getElementById('invSpocDisplay').value=p?(users.find(u=>u.id===p.spocId)?.username||'Unassigned'):''};
 document.getElementById('invProduct').onchange=sync;sync();
}

function showBulkComponents(){
 const products=(db.products||[]).filter(p=>p.status!=='Inactive');
 if(!products.length)return alert('Create an active product in Product Management before adding components.');
 const content=`<div class="field" style="grid-column:1/-1"><label>Product</label><select id="bulkInvProduct" onchange="syncBulkInvOwner()"><option value="">Select product</option>${products.map(p=>`<option value="${p.id}">${esc(p.name)}</option>`).join('')}</select></div>
 <div class="field"><label>Owning team</label><input id="bulkInvTeam" readonly placeholder="Automatically populated"></div><div class="field"><label>Product SPOC</label><input id="bulkInvSpoc" readonly placeholder="Automatically populated"></div>
 <div style="grid-column:1/-1"><div class="row" style="display:flex;justify-content:space-between;align-items:center"><b>Components to add</b><button type="button" class="btn" onclick="addBulkInvRow()">+ Add row</button></div><div id="bulkInvRows"></div><p class="sub">Add multiple components in one save. Product, team and SPOC apply to every row.</p></div>`;
 modal('Add multiple components',content,async()=>{
  const p=(db.products||[]).find(q=>q.id===document.getElementById('bulkInvProduct').value);if(!p)return alert('Select a product.');
  const rows=[...document.querySelectorAll('.bulk-inv-row')].map(r=>({component:r.querySelector('[data-field=component]').value.trim(),version:r.querySelector('[data-field=version]').value.trim(),usedFor:r.querySelector('[data-field=usedFor]').value.trim(),environment:r.querySelector('[data-field=environment]').value.trim()}));
  if(!rows.length||rows.some(r=>!r.component))return alert('Enter a component name in every row.');
  const seen=new Set(),existing=new Set(db.inventory.filter(i=>String(i.product).toLowerCase()===p.name.toLowerCase()).map(i=>String(i.component).toLowerCase()));
  for(const r of rows){const k=r.component.toLowerCase();if(seen.has(k)||existing.has(k))return alert(`Duplicate component "${r.component}" for ${p.name}. Remove the duplicate before saving.`);seen.add(k)}
  try{const result=await api('/api/inventory-items',{productId:p.id,items:rows});closeModal();applyInventorySaveResult(result);if(window.showToast)window.showToast('Saved '+result.imported+' components to '+p.name+'. Impact analysis has been queued automatically.','success')}catch(e){alert('Could not save components: '+e.message)}
 });
 addBulkInvRow();syncBulkInvOwner();
}
function addBulkInvRow(){
 const host=document.getElementById('bulkInvRows'),n=host.children.length+1;
 const row=document.createElement('div');row.className='bulk-inv-row';row.style.cssText='display:grid;grid-template-columns:1.4fr 1fr 1fr 1fr auto;gap:8px;align-items:end;margin:8px 0';
 row.innerHTML=`<div class="field"><label>Component ${n}</label><input data-field="component" placeholder="Component name"></div><div class="field"><label>Version</label><input data-field="version" placeholder="Version"></div><div class="field"><label>Used for</label><input data-field="usedFor" placeholder="Module"></div><div class="field"><label>Environment</label><input data-field="environment" placeholder="Production"></div><button type="button" class="btn danger" title="Remove row" onclick="this.closest('.bulk-inv-row').remove()">×</button>`;
 host.appendChild(row);
}
function syncBulkInvOwner(){const p=(db.products||[]).find(q=>q.id===document.getElementById('bulkInvProduct').value);document.getElementById('bulkInvTeam').value=p?teamName(p.teamId):'';document.getElementById('bulkInvSpoc').value=p?(users.find(u=>u.id===p.spocId)?.username||'Unassigned'):''}

async function editInventory(id){const x=db.inventory.find(i=>i.id===id);if(x)showInventory(x)}
async function removeInventory(id){const x=db.inventory.find(i=>i.id===id);if(!x)return;if(!confirm(`Remove ${x.component} from ${x.product} inventory?`))return;try{await api('/api/inventory-items/'+id,null,'DELETE');db.inventory=db.inventory.filter(item=>item.id!==id);if(typeof renderInventoryTable==='function')renderInventoryTable();if(typeof renderProducts==='function')await renderProducts();if(window.showToast)window.showToast('Inventory component removed.','success')}catch(e){alert('Could not remove component: '+e.message)}}

function importCsv(kind){window.importKind=kind;document.getElementById('csvFile').click()}
function parseCsv(t){let rows=[],r=[],v='',q=false;for(let i=0;i<t.length;i++){let c=t[i];if(c==='"'&&q&&t[i+1]==='"'){v+='"';i++}else if(c==='"')q=!q;else if(c===','&&!q){r.push(v);v=''}else if((c==='\n'||c==='\r')&&!q){if(c==='\r'&&t[i+1]==='\n')i++;r.push(v);if(r.some(x=>x.trim()))rows.push(r);r=[];v=''}else v+=c}r.push(v);if(r.some(x=>x.trim()))rows.push(r);return rows}
document.getElementById('csvFile').onchange=async e=>{let f=e.target.files[0];if(!f)return;let rows=parseCsv(await f.text()),h=rows.shift().map(x=>x.toLowerCase().trim()),get=(r,n)=>{let i=h.findIndex(x=>n.includes(x));return i<0?'':(r[i]||'').trim()};for(let r of rows){if(window.importKind==='advisories'){let c=get(r,['component name','component']);if(c)db.advisories.push({id:crypto.randomUUID(),component:c,cve:get(r,['cve']),aliases:get(r,['aliases']),severity:get(r,['severity']),cvss:get(r,['cvss']),affected:get(r,['affected versions']),fixed:get(r,['fixed in']),scanStatus:'Pending'})}else{let c=get(r,['component name','component']),product=get(r,['product tab','product']),teamName=get(r,['team','team name']),team=teams.find(x=>x.name.toLowerCase()===teamName.toLowerCase());if(c&&product){if(!team)throw Error('Inventory CSV row is missing a valid Team. Create the team first and use its exact name in the Team column.');db.inventory.push({id:crypto.randomUUID(),product,component:c,version:get(r,['version']),usedFor:get(r,['used for','usedfor']),environment:get(r,['environment']),owner:get(r,['owner']),teamId:team.id})}}}const saved=await api('/api/data',db);e.target.value='';if(window.importKind==='advisories'){await scan();alert('Advisory import and impact scan completed.')}else{if(typeof applyInventorySaveResult==='function')applyInventorySaveResult({items:saved.analysisItems||[]});if(typeof renderInventoryTable==='function')renderInventoryTable();if(typeof renderProducts==='function')await renderProducts();if(window.showToast)window.showToast('Inventory CSV saved. Impact analysis has been queued automatically.','success')}}
function showUser(x={}){const roleOptions=(me&&me.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer']).map(role=>'<option value="'+role+'" '+((x.role||'analyst')===role?'selected':'')+'>'+({superadmin:'Super Admin — full access',admin:'Administrator — full access',analyst:'Analyst — edit and scan',viewer:'Viewer — read only'})[role]+'</option>').join('');modal('User account',field('Username','username','text',x.username||'')+field('Email address','email','email',x.email||'')+field('Password (leave blank to keep unchanged)','password','password','')+`<div class="field"><label>Team</label><select id="userTeam"><option value="">Select team</option>${teams.map(t=>`<option value="${t.id}" ${x.teamIds?.includes(t.id)?'selected':''}>${esc(t.name)}</option>`).join('')}</select></div><div class="field"><label><input type="checkbox" id="userIsSpoc" ${x.isSpoc?'checked':''}> Designate as team SPOC</label></div><div class="field"><label>Role</label><select data-k="role">${roleOptions}</select></div><div class="field"><label>Account status</label><select data-k="active"><option value="true" ${x.active!==false?'selected':''}>Active</option><option value="false" ${x.active===false?'selected':''}>Disabled</option></select></div>`,async()=>{let v=vals();v.active=v.active==='true';v.teamIds=[document.getElementById('userTeam').value].filter(Boolean);v.isSpoc=document.getElementById('userIsSpoc').checked;if(!x.id&&!v.password)return alert('Set an initial password');try{if(x.id){if(!v.password)delete v.password;await api('/api/users/'+x.id,v,'PUT')}else await api('/api/users',v);closeModal();await loadAdmin()}catch(e){alert(e.message)}})}
async function loadAdmin(){let d=await api('/api/users');users=d.users;teams=d.teams;await renderProducts();document.getElementById('userTable').innerHTML=table(['User','Username','Email','Team','SPOC','Status',''],users.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.username)}</td><td>${esc(u.email||'—')}</td><td>${(u.teamIds||[]).map(teamName).map(esc).join(', ')||'—'}</td><td>${u.isSpoc?'Yes':'No'}</td><td>${u.active?'Active':'Disabled'}</td><td><button class="btn" onclick="editUser('${u.id}')">Edit</button> <button class="btn danger" onclick="removeUser('${u.id}')">Remove</button></td></tr>`));document.getElementById('teamTable').innerHTML=table(['Team','Description','Members',''],teams.map(t=>`<tr><td><b>${esc(t.name)}</b></td><td>${esc(t.description)}</td><td>${users.filter(u=>u.teamIds.includes(t.id)).length}</td><td><button class="btn" onclick="editTeam('${t.id}')">Edit</button> <button class="btn danger" onclick="removeTeam('${t.id}')">Remove</button></td></tr>`))}
function editUser(id){showUser(users.find(u=>u.id===id))}
async function removeUser(id){if(!confirm('Permanently remove this user?'))return;try{await api('/api/users/'+id,null,'DELETE');await loadAdmin()}catch(e){alert(e.message)}}
function showTeam(t={}){modal('Team',field('Team name','name','text',t.name||'')+field('Description','description','text',t.description||''),async()=>{let v=vals();try{if(t.id)await api('/api/teams/'+t.id,v,'PUT');else await api('/api/teams',v);closeModal();await loadAdmin();renderProducts();await reload()}catch(e){alert(e.message)}})}
function editTeam(id){showTeam(teams.find(t=>t.id===id))}
async function removeTeam(id){if(!confirm('Remove this team? User membership and finding assignments will be cleared.'))return;try{await api('/api/teams/'+id,null,'DELETE');await loadAdmin();renderProducts();await reload()}catch(e){alert(e.message)}}
