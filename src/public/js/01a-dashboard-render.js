function render(){const sizeSel=document.getElementById('resultPageSize');if(sizeSel)sizeSel.value=String(selectedPageSize);const flagged=db.results.filter(x=>['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict));document.getElementById('nAdv').textContent=db.advisories.length;document.getElementById('nImp').textContent=db.results.filter(x=>x.verdict==='IMPACTED').length;document.getElementById('nVerify').textContent=db.results.filter(x=>['LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict)).length;document.getElementById('nPatched').textContent=Number(db.remediationSummary?.patched??db.results.filter(x=>x.status==='Verified Patched').length);document.getElementById('nPatchPending').textContent=Number((db.remediationSummary?.patchApplied||0)+(db.remediationSummary?.validationPending||0));document.getElementById('nInv').textContent=Number(db.inventoryCount??db.inventory.length)||0;
const teamFilter=document.getElementById('dashTeam')?.value||'',statusFilter=document.getElementById('dashStatus')?.value||'',verdictFilter=document.getElementById('dashVerdict')?.value||'';
const teamSel=document.getElementById('dashTeam');if(teamSel){const keep=teamSel.value;teamSel.innerHTML='<option value="">All teams</option>'+teams.map(t=>`<option value="${t.id}">${esc(t.name)}</option>`).join('');teamSel.value=keep}
const statusSel=document.getElementById('dashStatus');if(statusSel){const keep=statusSel.value;statusSel.innerHTML='<option value="">All statuses</option>'+statuses.map(x=>`<option>${esc(x)}</option>`).join('');statusSel.value=keep}
const dashRows=db.results.filter(x=>(!teamFilter||(x.teamId||'')===teamFilter)&&(!statusFilter||(x.status||'Open')===statusFilter)&&(!verdictFilter||x.verdict===verdictFilter));
const dashFlagged=dashRows.filter(x=>['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict));
let sums=teams.map(t=>({t,n:dashFlagged.filter(x=>x.teamId===t.id).length,open:dashFlagged.filter(x=>x.teamId===t.id&&!['Patched','Verified Patched','False positive','N/A','Not Affected','Accepted risk'].includes(x.status)).length,patched:dashRows.filter(x=>x.teamId===t.id&&x.status==='Verified Patched').length}));document.getElementById('teamSummary').innerHTML=table(['Team','Flagged findings','Open / in progress','Verified patched'],sums.map(x=>`<tr><td><b>${esc(x.t.name)}</b></td><td>${x.n}</td><td>${x.open}</td><td>${x.patched}</td></tr>`));
const statusCounts=statuses.map(st=>({st,n:dashRows.filter(x=>(x.status||'Open')===st).length})),statusTotal=dashRows.length,maxStatus=Math.max(1,...statusCounts.map(x=>x.n)),statusColors={'Open':'#3b82f6','In Progress':'#f59e0b','Patched':'#16a34a','Accepted risk':'#8b5cf6','False positive':'#64748b','N/A':'#94a3b8'},statusHost=document.getElementById('statusTrend');if(statusHost){statusHost.innerHTML='<div class="status-chart-head"><strong>'+statusTotal+'</strong><span>findings by action status · Click a bar to filter</span></div><div class="status-chart-list">'+statusCounts.map(x=>{const pct=statusTotal?x.n/statusTotal*100:0,color=statusColors[x.st]||'#64748b';return '<button type="button" class="status-chart-row'+(statusFilter===x.st?' is-selected':'')+'" data-status-filter="'+esc(x.st)+'" title="Filter dashboard by '+esc(x.st)+': '+x.n+' findings ('+pct.toFixed(1)+'%)"><span class="status-chart-label">'+esc(x.st)+'</span><span class="status-chart-track"><i style="width:'+(x.n/maxStatus*100).toFixed(1)+'%;background:'+color+'"></i></span><span class="status-chart-value"><b>'+x.n+'</b><small>'+pct.toFixed(1)+'%</small></span></button>'}).join('')+'</div>';statusHost.querySelectorAll('[data-status-filter]').forEach(row=>row.addEventListener('click',()=>{const filter=document.getElementById('dashStatus');if(!filter)return;filter.value=filter.value===row.dataset.statusFilter?'':row.dataset.statusFilter;render()}))};
/* team-impact-comparison-chart-v1 */
const teamImpactRows=teams.map(t=>{
 const teamRows=dashRows.filter(x=>x.teamId===t.id);
 const impacted=teamRows.filter(x=>['Open','Acknowledged','In Progress','Patch Applied','Validation Pending'].includes(x.status||'Open')&&(['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict)||['Patch Applied','Validation Pending'].includes(x.status))).length;
 const patched=teamRows.filter(x=>x.status==='Verified Patched').length;
 return {t,impacted,patched,total:impacted+patched};
}).filter(x=>x.total>0).sort((a,b)=>b.total-a.total||a.t.name.localeCompare(b.t.name));
const teamImpactedTotal=teamImpactRows.reduce((n,x)=>n+x.impacted,0),teamPatchedTotal=teamImpactRows.reduce((n,x)=>n+x.patched,0),teamChartMax=Math.max(1,...teamImpactRows.flatMap(x=>[x.impacted,x.patched])),teamChart=document.getElementById('teamBarChart');
if(teamChart){
 const series=(label,value,type)=>'<div class="team-impact-series"><span class="team-impact-series-label">'+label+'</span><span class="team-impact-track"><i class="team-impact-fill '+type+'" style="width:'+(value/teamChartMax*100).toFixed(1)+'%"></i></span><b>'+value+'</b></div>';
 teamChart.innerHTML=teamImpactRows.length?'<div class="team-impact-summary"><div class="team-impact-summary-card impacted"><span>Impacted / awaiting action</span><strong>'+teamImpactedTotal+'</strong><small>Open, in progress, patch applied or awaiting verification</small></div><div class="team-impact-summary-card patched"><span>Verified patched</span><strong>'+teamPatchedTotal+'</strong><small>Confirmed by the latest inventory/CVE check</small></div></div><div class="team-impact-legend"><span><i class="team-impact-legend-dot impacted"></i>Impacted / pending</span><span><i class="team-impact-legend-dot patched"></i>Verified patched</span></div><div class="team-impact-team-list">'+teamImpactRows.map(x=>'<button type="button" class="team-impact-team'+(teamFilter===x.t.id?' is-selected':'')+'" data-team-filter="'+esc(x.t.id)+'" title="Filter dashboard by '+esc(x.t.name)+'"><span class="team-impact-team-name">'+esc(x.t.name)+'<small>'+x.total+' tracked findings</small></span><span class="team-impact-bars">'+series('Impacted',x.impacted,'impacted')+series('Patched',x.patched,'patched')+'</span></button>').join('')+'</div>':'<div class="empty">No impacted or verified-patched findings for the selected filters.</div>';
 teamChart.querySelectorAll('[data-team-filter]').forEach(row=>row.addEventListener('click',()=>{const filter=document.getElementById('dashTeam');if(!filter)return;filter.value=filter.value===row.dataset.teamFilter?'':row.dataset.teamFilter;render()}));
};

document.getElementById('dashResults').innerHTML=table(['CVE','Component','Product','Verdict','Team','Action status','Latest comment','Updated'],dashRows.filter(x=>['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict)||x.status==='Verified Patched').slice(0,30).map(x=>`<tr><td>${esc(x.cve||x.advisoryId)}</td><td>${esc(x.component)}</td><td>${esc(x.product)}</td><td>${pill(x.verdict)}</td><td>${esc(teamName(x.teamId))}</td><td>${pill(x.status||'Open')}</td><td>${esc(x.notes||'—')}</td><td>${x.updatedAt?new Date(x.updatedAt).toLocaleString():'—'}</td></tr>`));
/* dashboard-watchlist-data-merge-v2 */
const criticalLimit=Math.max(5,Math.min(50,Number(document.getElementById('dashCriticalLimit')?.value)||10));window.__tasWatchPage=Number.isInteger(window.__tasWatchPage)&&window.__tasWatchPage>=0?window.__tasWatchPage:0;
const watchRules=db.priorityRules||{},watchThreshold=Number(watchRules.epssThreshold??0.1);
const watchPriority=x=>{
 const rawCvss=x.cvss,rawEpss=x.epss,hasCvss=rawCvss!==undefined&&rawCvss!==null&&rawCvss!==''&&Number.isFinite(Number(rawCvss)),hasEpss=rawEpss!==undefined&&rawEpss!==null&&rawEpss!==''&&Number.isFinite(Number(rawEpss)),cvss=hasCvss?Number(rawCvss):null,epss=hasEpss?Number(rawEpss):null;
 if(x.kev===true||String(x.kev||'').toLowerCase()==='yes')return 'Critical';
 if(hasCvss&&cvss>=Number(watchRules.critical?.cvss??9))return 'Critical';
 if(hasCvss&&cvss>=Number(watchRules.high?.cvss??7))return 'High';
 if(hasEpss&&epss>=watchThreshold)return 'High';
 if(hasCvss&&cvss>=Number(watchRules.medium?.cvss??4))return 'Medium';
 if(hasCvss&&cvss>=Number(watchRules.low?.cvss??0.1))return 'Low';
 return hasCvss?'Low':'Unrated';
};
const watchKey=x=>{const cve=String(x.cve||x.advisoryId||'').trim().toUpperCase();return cve?cve+'|'+String(x.component||'').trim().toLowerCase():''};
const advisoryByKey=new Map();
(db.advisories||[]).forEach(a=>{const key=watchKey(a);if(key&&!advisoryByKey.has(key))advisoryByKey.set(key,a)});
const matchedAdvisories=new Set(),watchCandidates=[];
(db.results||[]).forEach(row=>{
 const key=watchKey(row),advisory=key?advisoryByKey.get(key):null;
 if(key&&advisory)matchedAdvisories.add(key);
 const preferred=(value,fallback)=>value!==undefined&&value!==null&&value!==''?value:fallback;
 watchCandidates.push(advisory?{...advisory,...row,cvss:preferred(row.cvss,advisory.cvss),epss:preferred(row.epss,advisory.epss),epssPercentile:preferred(row.epssPercentile,advisory.epssPercentile),kev:preferred(row.kev,advisory.kev),component:preferred(row.component,advisory.component),source:preferred(row.source,advisory.source)}:row);
});
advisoryByKey.forEach((advisory,key)=>{if(!matchedAdvisories.has(key))watchCandidates.push({...advisory,product:'—',verdict:'NO PRODUCT USES THIS COMPONENT'})});
const uniqueWatch=new Map();
watchCandidates.forEach(row=>{const key=watchKey(row)+'|'+String(row.product||'').trim().toLowerCase();if(!uniqueWatch.has(key))uniqueWatch.set(key,row)});
const isKev=row=>row.kev===true||String(row.kev||'').toLowerCase()==='yes';
const highRisk=Array.from(uniqueWatch.values()).map(row=>({...row,watchPriority:watchPriority(row)})).filter(row=>isKev(row)||['Critical','High'].includes(row.watchPriority)).sort((a,b)=>(Number(isKev(b))-Number(isKev(a)))||({Critical:4,High:3,Medium:2,Low:1,Unrated:0}[b.watchPriority]-{Critical:4,High:3,Medium:2,Low:1,Unrated:0}[a.watchPriority])||(Number(b.epss??-1)-Number(a.epss??-1))||(Number(b.cvss??-1)-Number(a.cvss??-1)));
const watchUniqueIds=rows=>new Set(rows.map(x=>String(x.cve||x.advisoryId||'').trim().toUpperCase()).filter(Boolean));
const watchAllCves=watchUniqueIds(highRisk),watchHighCves=watchAllCves,watchCriticalCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='Critical')),watchHighOnlyCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='High')),watchKevCves=watchUniqueIds(highRisk.filter(isKev)),watchHighEpssCves=watchUniqueIds(highRisk.filter(x=>x.epss!==undefined&&x.epss!==null&&x.epss!==''&&Number.isFinite(Number(x.epss))&&Number(x.epss)>=watchThreshold));
window.__tasWatchSort=window.__tasWatchSort||'epss-desc';
const watchSortMetric=value=>value==='cvss-desc'||value==='cvss-asc'?'cvss':'epss',watchSortDescending=value=>value.endsWith('-desc');
highRisk.sort((a,b)=>{const metric=watchSortMetric(window.__tasWatchSort),av=Number(a[metric]),bv=Number(b[metric]),aValid=a[metric]!==undefined&&a[metric]!==null&&a[metric]!==''&&Number.isFinite(av),bValid=b[metric]!==undefined&&b[metric]!==null&&b[metric]!==''&&Number.isFinite(bv);if(aValid!==bValid)return aValid?-1:1;if(aValid&&av!==bv)return watchSortDescending(window.__tasWatchSort)?bv-av:av-bv;const other=metric==='epss'?'cvss':'epss',ao=Number(a[other]),bo=Number(b[other]),aOther=a[other]!==undefined&&a[other]!==null&&a[other]!==''&&Number.isFinite(ao),bOther=b[other]!==undefined&&b[other]!==null&&b[other]!==''&&Number.isFinite(bo);return aOther===bOther?(aOther?bo-ao:0):(aOther?-1:1)});
/* watchlist-sort-controls-v1 */
const watchHost=document.getElementById('dashCritical'),watchPageCount=Math.max(1,Math.ceil(highRisk.length/criticalLimit));window.__tasWatchPage=Math.min(window.__tasWatchPage,watchPageCount-1);const watchPage=window.__tasWatchPage,watchSummary='<div class="watchlist-counts"><div class="watchlist-count-card"><span>Total watchlist CVEs</span><b>'+watchAllCves.size+'</b></div><div class="watchlist-count-card"><span>Critical + High</span><b>'+watchHighCves.size+'</b></div><div class="watchlist-count-card is-critical"><span>Critical</span><b>'+watchCriticalCves.size+'</b></div><div class="watchlist-count-card is-high"><span>High</span><b>'+watchHighOnlyCves.size+'</b></div><div class="watchlist-count-card"><span>CISA KEV</span><b>'+watchKevCves.size+'</b></div><div class="watchlist-count-card"><span>High EPSS</span><b>'+watchHighEpssCves.size+'</b></div></div><div class="watchlist-count-note">Only Critical / High CVSS, CISA KEV (known exploited), or High EPSS entries are listed. High EPSS means the score meets the configured Risk Prioritization threshold; EPSS is a probability signal, not proof of exploitation.</div>';
/* dashboard-watchlist-counts-v1 */
if(watchHost)watchHost.innerHTML=watchSummary+(highRisk.length?table(['CVE','Component','Product / inventory','CVSS','EPSS','Exploitation signal','Priority','Inventory status'],highRisk.slice(watchPage*criticalLimit,(watchPage+1)*criticalLimit).map(x=>{
 const hasCvss=x.cvss!==undefined&&x.cvss!==null&&x.cvss!==''&&Number.isFinite(Number(x.cvss)),hasEpss=x.epss!==undefined&&x.epss!==null&&x.epss!==''&&Number.isFinite(Number(x.epss)),kev=isKev(x),product=x.product&&x.product!=='—'?x.product:'No inventory match',inventoryStatus=x.verdict==='NO PRODUCT USES THIS COMPONENT'?'No inventory match':(x.verdict||'Not assessed'),signal=kev?'Exploited (CISA KEV)':(hasEpss?(Number(x.epss)>=watchThreshold?'EPSS above threshold':'EPSS below threshold'):'EPSS unavailable');
 return '<tr><td><b>'+esc(x.cve||x.advisoryId||'—')+'</b></td><td>'+esc(x.component||'—')+'</td><td>'+esc(product)+'</td><td><b>'+(hasCvss?Number(x.cvss).toFixed(1):'—')+'</b></td><td><b>'+(hasEpss?(Number(x.epss)*100).toFixed(2)+'%':'—')+'</b></td><td>'+esc(signal)+'</td><td>'+pill(x.watchPriority)+'</td><td>'+pill(inventoryStatus)+'</td></tr>';
})):'<div class="empty">No Critical / High CVEs or CISA KEV entries currently meet the configured watchlist rules. The watchlist now evaluates both advisories and impact results, including records without an exact inventory match. Refresh enabled threat feeds and verify the CVSS / EPSS thresholds in Risk Prioritization.</div>');
if(watchHost&&highRisk.length){
 const from=watchPage*criticalLimit+1,to=Math.min(highRisk.length,(watchPage+1)*criticalLimit),pager=document.createElement('div');
 pager.className='watchlist-pagination';
 pager.innerHTML='<span>Showing '+from+'–'+to+' of '+highRisk.length+' entries · Page '+(watchPage+1)+' of '+watchPageCount+'</span><div class="watchlist-pagination-actions"><button type="button" class="btn" data-watch-prev>Previous</button><button type="button" class="btn" data-watch-next>Next</button></div>';
 const previous=pager.querySelector('[data-watch-prev]'),next=pager.querySelector('[data-watch-next]');
 previous.disabled=watchPage<=0;next.disabled=watchPage>=watchPageCount-1;
 previous.addEventListener('click',()=>{window.__tasWatchPage=Math.max(0,watchPage-1);render()});
 next.addEventListener('click',()=>{window.__tasWatchPage=Math.min(watchPageCount-1,watchPage+1);render()});
 watchHost.appendChild(pager);
}
/* watchlist-critical-high-epss-only-v1 */
if(watchHost&&highRisk.length){
 const toolbar=document.createElement('div');toolbar.className='watchlist-sort-toolbar';
 toolbar.innerHTML='<label for="watchlistSortSelect">Sort by</label><select id="watchlistSortSelect"><option value="epss-desc">EPSS: High to Low</option><option value="epss-asc">EPSS: Low to High</option><option value="cvss-desc">CVSS: High to Low</option><option value="cvss-asc">CVSS: Low to High</option></select>';
 const select=toolbar.querySelector('select');select.value=window.__tasWatchSort;
 select.addEventListener('change',()=>{window.__tasWatchSort=select.value;window.__tasWatchPage=0;render()});
 const tableWrap=watchHost.querySelector('.tablewrap');watchHost.insertBefore(toolbar,tableWrap||watchHost.firstChild);
}
/* watchlist-sort-controls-rendered-v1 */
if(document.getElementById('inventory')?.classList.contains('active'))renderInventoryTable();
if(document.getElementById('results')?.classList.contains('active'))void renderImpactResultsTable();
}

let inventoryResultsRequestSequence=0;
let inventorySearchTimer=null;
function scheduleInventoryRender(){
 pageState.inventory=1;
 if(inventorySearchTimer)window.clearTimeout(inventorySearchTimer);
 inventorySearchTimer=window.setTimeout(()=>{inventorySearchTimer=null;void renderInventoryTable()},250);
}
async function renderInventoryTable(){
 const host=document.getElementById('invTable');
 if(!host)return;
 const requestId=++inventoryResultsRequestSequence;
 const teamSelect=document.getElementById('invTeamFilter'),productSelect=document.getElementById('invProductFilter');
 const selectedTeam=teamSelect?.value||'',selectedProduct=productSelect?.value||'';
 const search=(document.getElementById('iq')?.value||'').trim();
 const page=Math.max(1,Number(pageState.inventory)||1),pageSize=PAGE_SIZE;
 const params=new URLSearchParams({teamId:selectedTeam,productId:selectedProduct,q:search,page:String(page),pageSize:String(pageSize)});
 host.innerHTML='<div class="empty">Loading Product Inventory…</div>';
 try{
  const response=await api('/api/inventory-items?'+params.toString(),undefined,'GET',15000);
  if(requestId!==inventoryResultsRequestSequence)return;
  const inventory=Array.isArray(response.inventory)?response.inventory:[];
  const products=Array.isArray(response.products)?response.products:[];
  db.inventory=inventory;db.products=products;
  if(Array.isArray(response.teams))teams=response.teams;
  if(Array.isArray(response.users))users=response.users;
  if(teamSelect){
   const selected=teamSelect.value;
   teamSelect.innerHTML='<option value="">All teams</option>'+teams.map(team=>`<option value="${esc(team.id)}">${esc(team.name)}</option>`).join('');
   teamSelect.value=selected;
  }
  if(productSelect){
   const selected=productSelect.value;
   const visibleProducts=products.filter(product=>!selectedTeam||String(product.teamId||'')===selectedTeam);
   productSelect.innerHTML='<option value="">All products</option>'+visibleProducts.map(product=>`<option value="${esc(product.id)}">${esc(product.name)}</option>`).join('');
   productSelect.value=selected;
  }
  const total=Number(response.total)||0,totalPages=Math.max(1,Math.ceil(total/pageSize));
  if(page>totalPages){pageState.inventory=totalPages;return renderInventoryTable()}
  const rows=inventory.map(item=>`<tr><td>${esc(item.product)}</td><td>${esc(item.component)}</td><td>${esc(item.version)}</td><td>${esc(item.environment)}</td><td>${esc(teamName(item.teamId))}</td><td>${esc(users.find(user=>user.id===item.spocId)?.username||'Unassigned')}</td><td>${pill(item.analysisStatus||'Not analyzed')}${item.analysisError?`<div class="sub">${esc(item.analysisError)}</div>`:''}</td><td><button class="btn" onclick="editInventory('${item.id}')">Edit</button> <button class="btn danger" onclick="removeInventory('${item.id}')">Remove</button></td></tr>`);
  const from=total?(page-1)*pageSize+1:0,to=Math.min(page*pageSize,total);
  host.innerHTML=table(['Product','Component','Version','Environment','Team','Product SPOC','Analysis status','Actions'],rows)+
   `<div class="pager" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 4px;flex-wrap:wrap"><span class="sub">Showing ${from}–${to} of ${total} components · ${pageSize} per page</span><div style="display:flex;align-items:center;gap:6px"><button class="btn" ${page<=1?'disabled':''} onclick="changePage('inventory',${page-1})">Previous</button><span class="sub">Page ${page} of ${totalPages}</span><button class="btn" ${page>=totalPages?'disabled':''} onclick="changePage('inventory',${page+1})">Next</button></div></div>`;
 }catch(error){
  if(requestId!==inventoryResultsRequestSequence)return;
  host.innerHTML='<div class="notice" role="alert">Unable to load Product Inventory: '+esc(error.message||error)+'. Retry by reopening this module.</div>';
  console.error('Product Inventory query failed:',error);
 }
}

let impactResultsRequestSequence=0;
async function renderImpactResultsTable(){
 const host=document.getElementById('resTable');
 if(!host)return;
 const requestId=++impactResultsRequestSequence;
 const search=(document.getElementById('rq')?.value||'').trim();
 const verdict=document.getElementById('rv')?.value||'';
 const sortValue=document.getElementById('resultSort')?.value||'updated_at-desc';
 const [sort,direction]=sortValue.split('-');
 const page=Math.max(1,Number(pageState.results)||1);
 const pageSize=Math.min(200,Math.max(1,Number(selectedPageSize)||50));
 const params=new URLSearchParams({q:search,verdict,page:String(page),pageSize:String(pageSize),sort:sort||'updated_at',direction:direction||'desc'});
 host.innerHTML='<div class="empty">Loading Impact Results…</div>';
 try{
  const response=await api('/api/impact-results?'+params.toString(),undefined,'GET',15000);
  if(requestId!==impactResultsRequestSequence)return;
  const items=Array.isArray(response.items)?response.items:[];
  const total=Number(response.total)||0;
  const totalPages=Math.max(1,Math.ceil(total/pageSize));
  if(page>totalPages){pageState.results=totalPages;return renderImpactResultsTable()}
  db.impactResultsPage=items;
  const rowHtml=items.map(x=>`<tr><td>${esc(x.cve||x.advisoryId)}</td><td class="datecell">${esc(x.publishedDate?new Date(x.publishedDate).toLocaleDateString():'—')}</td><td>${esc(x.source||'—')}</td><td>${esc(x.component)}</td><td>${esc(x.product)}</td><td>${esc(x.cvss??'—')}</td><td>${x.epss!==undefined&&x.epss!==''?`${(Number(x.epss)*100).toFixed(2)}%`:'—'}</td><td>${x.epssPercentile!==undefined&&x.epssPercentile!==''?`${(Number(x.epssPercentile)*100).toFixed(2)}%`:'—'}</td><td>${esc(x.kev||'No')}</td><td>${pill(x.priority||'Unrated')}</td><td>${esc(x.matched)}</td><td>${esc(x.versionCheck)}</td><td>${pill(x.verdict)}</td><td><button class="btn" onclick="showVulnerability('${x.id}')">View details</button></td><td>${esc(teamName(x.teamId))}</td><td>${esc(users.find(u=>u.id===x.assignedTo)?.username||'Unassigned')}</td><td><div class="sub">${esc(x.patchVerificationStatus||'Not submitted')}</div><div class="sub">Vendor fixed: ${esc(x.fixed||'Unknown')}</div></td><td><input id="patched-version-${x.id}" value="${esc(x.patchedVersion||'')}" placeholder="Enter patched version" ${canEdit()?'':'disabled'}></td><td><select id="status-${x.id}" ${canEdit()?'':'disabled'}>${statuses.map(status=>`<option ${status===x.status?'selected':''} ${status==='Verified Patched'?'disabled':''}>${status}</option>`).join('')}</select></td><td><input id="notes-${x.id}" value="${esc(x.notes||'')}" placeholder="Add comment / progress update" ${canEdit()?'':'disabled'}></td><td>${canEdit()?`<button class="btn primary" onclick="saveResult('${x.id}',this)">Update</button>`:'Read only'}</td></tr>`).join('');
  const from=total?(page-1)*pageSize+1:0,to=Math.min(page*pageSize,total);
  host.innerHTML=table(['CVE','Reported date','Source','Component','Product','CVSS','EPSS','EPSS percentile','CISA KEV','Priority','Matched item','Version check','Verdict','Vulnerability details','Assigned team','Assigned SPOC / assignee','Patch verification','Patched version','Action status','Comment / update',''],rowHtml?rowHtml.split('</tr>').filter(Boolean).map(row=>row+'</tr>'):[])+
   `<div class="pager" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 4px;flex-wrap:wrap"><span class="sub">Showing ${from}–${to} of ${total} records · ${pageSize} per page</span><div style="display:flex;align-items:center;gap:6px"><button class="btn" ${page<=1?'disabled':''} onclick="changePage('results',${page-1})">Previous</button><span class="sub">Page ${page} of ${totalPages}</span><button class="btn" ${page>=totalPages?'disabled':''} onclick="changePage('results',${page+1})">Next</button></div></div>`;
 }catch(error){
  if(requestId!==impactResultsRequestSequence)return;
  host.innerHTML='<div class="notice" role="alert">Unable to load Impact Results: '+esc(error.message||error)+'. Retry by changing the search or reopening this module.</div>';
  console.error('Impact Results query failed:',error);
 }
}
