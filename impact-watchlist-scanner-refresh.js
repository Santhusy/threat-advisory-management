'use strict';
const fs=require('node:fs');
const vm=require('node:vm');
function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Watchlist / scanner enhancement failed: '+label);
 return source.replace(before,after);
}

// Show unique-CVE totals as well as the component/product rows in the watchlist.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('dashboard-watchlist-counts-v1')){
  const before="const watchHost=document.getElementById('dashCritical'),watchSummary='<div class=\"sub\" style=\"margin:0 0 10px\">Evaluated '+(db.advisories||[]).length+' tracked advisories and '+(db.results||[]).length+' impact rows · '+highRisk.length+' Critical / High / KEV entries.</div>';";
  const after=[
   "const watchUniqueIds=rows=>new Set(rows.map(x=>String(x.cve||x.advisoryId||'').trim().toUpperCase()).filter(Boolean));",
   "const watchAllCves=watchUniqueIds(Array.from(uniqueWatch.values())),watchHighCves=watchUniqueIds(highRisk),watchCriticalCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='Critical')),watchHighOnlyCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='High')),watchKevCves=watchUniqueIds(highRisk.filter(isKev)),watchEpssCves=watchUniqueIds(Array.from(uniqueWatch.values()).filter(x=>x.epss!==undefined&&x.epss!==null&&x.epss!==''&&Number.isFinite(Number(x.epss))));",
   "const watchHost=document.getElementById('dashCritical'),watchSummary='<div class=\"watchlist-counts\"><div class=\"watchlist-count-card\"><span>Tracked CVEs / advisories</span><b>'+watchAllCves.size+'</b></div><div class=\"watchlist-count-card\"><span>High-risk CVEs</span><b>'+watchHighCves.size+'</b></div><div class=\"watchlist-count-card is-critical\"><span>Critical</span><b>'+watchCriticalCves.size+'</b></div><div class=\"watchlist-count-card is-high\"><span>High</span><b>'+watchHighOnlyCves.size+'</b></div><div class=\"watchlist-count-card\"><span>CISA KEV</span><b>'+watchKevCves.size+'</b></div><div class=\"watchlist-count-card\"><span>EPSS scored</span><b>'+watchEpssCves.size+'</b></div></div><div class=\"watchlist-count-note\">Showing '+Math.min(highRisk.length,criticalLimit)+' of '+highRisk.length+' high-risk component / product entries across '+watchHighCves.size+' unique CVEs. CISA KEV entries are also included in Critical priority.</div>';",
   "/* dashboard-watchlist-counts-v1 */"
  ].join('\n');
  html=replaceOnce(html,before,after,'watchlist summary replacement');
  const css='<style id="dashboard-watchlist-count-styles">.watchlist-counts{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:8px;margin:0 0 10px}.watchlist-count-card{display:flex;flex-direction:column;gap:5px;min-width:0;padding:10px 11px;border:1px solid var(--line);border-radius:9px;background:var(--surface,transparent)}.watchlist-count-card span{font-size:10px;line-height:1.35;color:var(--muted);font-weight:600}.watchlist-count-card b{font-size:22px;line-height:1.1;color:var(--ink);font-variant-numeric:tabular-nums}.watchlist-count-card.is-critical b{color:#dc2626}.watchlist-count-card.is-high b{color:#d97706}.watchlist-count-note{margin:0 0 10px;font-size:10px;line-height:1.45;color:var(--muted)}@media(max-width:1050px){.watchlist-counts{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:560px){.watchlist-counts{grid-template-columns:repeat(2,minmax(0,1fr))}.watchlist-count-card{padding:9px}.watchlist-count-card b{font-size:20px}}</style>';
  if(!html.includes('dashboard-watchlist-count-styles'))html=replaceOnce(html,'</head>',css+'</head>','watchlist metric styles');
  if(!html.includes('if(watchHost)watchHost.innerHTML=watchSummary'))throw new Error('Watchlist rendering host not found after summary insertion');
  fs.writeFileSync(file,html);
 }
}

// Manual impact refresh now fetches configured feeds first, then always executes a fresh scan.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('impact-scan-fetch-feeds-first-v1')){
  const before="async function scan(){if(!canEdit())return;try{await api('/api/scan',{});await reload();page('results')}catch(e){alert(e.message)}}";
  const after=[
   "async function scan(){",
   " if(!canEdit())return;",
   " const scanButton=Array.from(document.querySelectorAll('button')).find(x=>String(x.getAttribute('onclick')||'').includes('scan()'));",
   " const originalText=scanButton?scanButton.textContent:'';",
   " if(scanButton){scanButton.disabled=true;scanButton.textContent='Fetching feeds and scanning…'}",
   " try{",
   "  const refresh=await feedSafeApiRequest('/api/feeds/refresh',{});",
   "  await feedSafeApiRequest('/api/scan',{});",
   "  await reload();",
   "  page('results');",
   "  const totals=refresh?Number(refresh.candidates||0)+' CVE candidates checked · '+Number(refresh.added||0)+' new · '+Number(refresh.updated||0)+' updated':'';",
   "  if(window.showToast)window.showToast('Latest enabled threat feeds fetched and the Impact Scanner completed.'+(totals?' '+totals:''),'success');",
   " }catch(e){alert('Feed refresh or impact scan failed: '+e.message)}",
   " finally{if(scanButton){scanButton.disabled=false;scanButton.textContent=originalText}}",
   "}",
   "/* impact-scan-fetch-feeds-first-v1 */"
  ].join('\n');
  html=replaceOnce(html,before,after,'wire manual impact scan to force-refresh feed API');
  const scripts=html.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new vm.Script(code,{filename:'impact-watchlist-scanner-ui-'+index+'.js'}));
  fs.writeFileSync(file,html);
 }
}
console.log('Added distinct-CVE watchlist totals and fetch-before-scan refresh workflow.');
