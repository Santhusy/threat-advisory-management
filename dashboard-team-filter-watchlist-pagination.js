'use strict';
const fs=require('node:fs');
const vm=require('node:vm');

function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Dashboard filter/pagination enhancement failed: '+label);
 return source.replace(before,after);
}

// Restrict the watchlist to Critical / High, CISA KEV, and high-EPSS entries.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('dashboard-watchlist-counts-v1'))throw new Error('Expected watchlist totals are missing');
 const oldPriority=[
  "if(x.kev===true||String(x.kev||'').toLowerCase()==='yes')return 'Critical';",
  "if(hasCvss&&cvss>=Number(watchRules.critical?.cvss??9))return 'Critical';",
  "if(hasCvss&&cvss>=Number(watchRules.high?.cvss??7))return hasEpss&&epss>=watchThreshold?'Critical':'High';",
  "if(hasCvss&&cvss>=Number(watchRules.medium?.cvss??4))return hasEpss&&epss>=watchThreshold?'High':'Medium';",
  "if(hasCvss&&cvss>=Number(watchRules.low?.cvss??0.1))return hasEpss&&epss>=watchThreshold?'Medium':'Low';",
  "if(!hasCvss&&hasEpss&&epss>=watchThreshold)return 'High';",
  "return hasCvss?'Low':'Unrated';"
 ].join('\n');
 const newPriority=[
  "if(x.kev===true||String(x.kev||'').toLowerCase()==='yes')return 'Critical';",
  "if(hasCvss&&cvss>=Number(watchRules.critical?.cvss??9))return 'Critical';",
  "if(hasCvss&&cvss>=Number(watchRules.high?.cvss??7))return 'High';",
  "if(hasCvss&&cvss>=Number(watchRules.medium?.cvss??4))return hasEpss&&epss>=watchThreshold?'High':'Medium';",
  "if(hasEpss&&epss>=watchThreshold)return 'High';",
  "if(hasCvss&&cvss>=Number(watchRules.low?.cvss??0.1))return 'Low';",
  "return hasCvss?'Low':'Unrated';"
 ].join('\n');
 if(!html.includes('watchlist-critical-high-epss-only-v1')){
  const priorityStart=html.indexOf('const watchPriority=x=>{'),priorityEnd=html.indexOf('\n};',priorityStart);
  if(priorityStart<0||priorityEnd<0)throw new Error('Could not locate generated watchPriority function');
  const revisedPriority="const watchPriority=x=>{\\n const rawCvss=x.cvss,rawEpss=x.epss,hasCvss=rawCvss!==undefined&&rawCvss!==null&&rawCvss!==''&&Number.isFinite(Number(rawCvss)),hasEpss=rawEpss!==undefined&&rawEpss!==null&&rawEpss!==''&&Number.isFinite(Number(rawEpss)),cvss=hasCvss?Number(rawCvss):null,epss=hasEpss?Number(rawEpss):null;\\n if(x.kev===true||String(x.kev||'').toLowerCase()==='yes')return 'Critical';\\n if(hasCvss&&cvss>=Number(watchRules.critical?.cvss??9))return 'Critical';\\n if(hasCvss&&cvss>=Number(watchRules.high?.cvss??7))return 'High';\\n if(hasEpss&&epss>=watchThreshold)return 'High';\\n if(hasCvss&&cvss>=Number(watchRules.medium?.cvss??4))return 'Medium';\\n if(hasCvss&&cvss>=Number(watchRules.low?.cvss??0.1))return 'Low';\\n return hasCvss?'Low':'Unrated';\\n};";
  html=html.slice(0,priorityStart)+revisedPriority+html.slice(priorityEnd+3);
  html=html.replace("const criticalLimit=Number(document.getElementById('dashCriticalLimit')?.value)||10;","const criticalLimit=Math.max(5,Math.min(50,Number(document.getElementById('dashCriticalLimit')?.value)||10));window.__tasWatchPage=Number.isInteger(window.__tasWatchPage)&&window.__tasWatchPage>=0?window.__tasWatchPage:0;");
  const oldCounts="const watchAllCves=watchUniqueIds(Array.from(uniqueWatch.values())),watchHighCves=watchUniqueIds(highRisk),watchCriticalCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='Critical')),watchHighOnlyCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='High')),watchKevCves=watchUniqueIds(highRisk.filter(isKev)),watchEpssCves=watchUniqueIds(Array.from(uniqueWatch.values()).filter(x=>x.epss!==undefined&&x.epss!==null&&x.epss!==''&&Number.isFinite(Number(x.epss))));";
  const newCounts="const watchAllCves=watchUniqueIds(highRisk),watchHighCves=watchAllCves,watchCriticalCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='Critical')),watchHighOnlyCves=watchUniqueIds(highRisk.filter(x=>x.watchPriority==='High')),watchKevCves=watchUniqueIds(highRisk.filter(isKev)),watchHighEpssCves=watchUniqueIds(highRisk.filter(x=>x.epss!==undefined&&x.epss!==null&&x.epss!==''&&Number.isFinite(Number(x.epss))&&Number(x.epss)>=watchThreshold));";
  html=replaceOnce(html,oldCounts,newCounts,'watchlist totals to count qualifying items only');
  html=replaceOnce(html,"<span>Tracked CVEs / advisories</span><b>'+watchAllCves.size+'</b>","<span>Total watchlist CVEs</span><b>'+watchAllCves.size+'</b>",'total watchlist card title');
  html=replaceOnce(html,"<span>High-risk CVEs</span><b>'+watchHighCves.size+'</b>","<span>Critical + High</span><b>'+watchHighCves.size+'</b>",'critical plus high card title');
  html=replaceOnce(html,"<span>EPSS scored</span><b>'+watchEpssCves.size+'</b>","<span>High EPSS</span><b>'+watchHighEpssCves.size+'</b>",'high EPSS count card');
  html=replaceOnce(html,"Showing '+Math.min(highRisk.length,criticalLimit)+' of '+highRisk.length+' high-risk component / product entries across '+watchHighCves.size+' unique CVEs. CISA KEV entries are also included in Critical priority.","Only Critical / High CVSS, CISA KEV (known exploited), or High EPSS entries are listed. High EPSS means the score meets the configured Risk Prioritization threshold; EPSS is a probability signal, not proof of exploitation.",'watchlist inclusion note');
  html=replaceOnce(html,"const watchHost=document.getElementById('dashCritical'),watchSummary=","const watchHost=document.getElementById('dashCritical'),watchPageCount=Math.max(1,Math.ceil(highRisk.length/criticalLimit));window.__tasWatchPage=Math.min(window.__tasWatchPage,watchPageCount-1);const watchPage=window.__tasWatchPage,watchSummary=",'watchlist pagination state');
  html=replaceOnce(html,"highRisk.slice(0,criticalLimit).map(x=>{","highRisk.slice(watchPage*criticalLimit,(watchPage+1)*criticalLimit).map(x=>{",'watchlist page slice');
  const emptyEnd="Risk Prioritization.</div>');";
  const pager=[
   "Risk Prioritization.</div>');",
   "if(watchHost&&highRisk.length){",
   " const from=watchPage*criticalLimit+1,to=Math.min(highRisk.length,(watchPage+1)*criticalLimit),pager=document.createElement('div');",
   " pager.className='watchlist-pagination';",
   " pager.innerHTML='<span>Showing '+from+'–'+to+' of '+highRisk.length+' entries · Page '+(watchPage+1)+' of '+watchPageCount+'</span><div class=\"watchlist-pagination-actions\"><button type=\"button\" class=\"btn\" data-watch-prev>Previous</button><button type=\"button\" class=\"btn\" data-watch-next>Next</button></div>';",
   " const previous=pager.querySelector('[data-watch-prev]'),next=pager.querySelector('[data-watch-next]');",
   " previous.disabled=watchPage<=0;next.disabled=watchPage>=watchPageCount-1;",
   " previous.addEventListener('click',()=>{window.__tasWatchPage=Math.max(0,watchPage-1);render()});",
   " next.addEventListener('click',()=>{window.__tasWatchPage=Math.min(watchPageCount-1,watchPage+1);render()});",
   " watchHost.appendChild(pager);",
   "}",
   "/* watchlist-critical-high-epss-only-v1 */"
  ].join('\n');
  html=replaceOnce(html,emptyEnd,pager,'watchlist previous/next controls');
 }
 if(!html.includes('watchlist-pagination-styles')){
  const css='<style id="watchlist-pagination-styles">.watchlist-counts{grid-template-columns:repeat(5,minmax(0,1fr))}.watchlist-count-note{max-width:100ch}.watchlist-pagination{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-top:12px;padding-top:11px;border-top:1px solid var(--line);font-size:11px;color:var(--muted)}.watchlist-pagination-actions{display:flex;gap:8px}.watchlist-pagination-actions .btn{min-height:32px;padding:6px 12px;font-size:11px}.watchlist-pagination-actions .btn:disabled{opacity:.4;cursor:not-allowed}@media(max-width:780px){.watchlist-counts{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:520px){.watchlist-counts{grid-template-columns:repeat(2,minmax(0,1fr))}.watchlist-pagination{align-items:flex-start;flex-direction:column}.watchlist-pagination-actions{width:100%}.watchlist-pagination-actions .btn{flex:1}}</style>';
  replaceOnce(html,'</head>',css+'</head>','pagination and watchlist styles');
  html=html.replace('</head>',css+'</head>');
 }
 fs.writeFileSync(file,html);
}

// Add a dedicated team filter to the Latest Impact Findings table.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('latest-impact-team-filter-v1')){
  function teamFilterUi(){
   'use strict';
   if(window.__tasLatestImpactTeamFilterInstalled)return;
   window.__tasLatestImpactTeamFilterInstalled=true;
   function clean(value){return String(value==null?'':value).replace(/\s+/g,' ').trim()}
   function key(value){return clean(value).toLowerCase().replace(/[^a-z0-9]+/g,' ').trim()}
   function esc(value){return String(value==null?'':value).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
   function targetInfo(table){
    var rows=Array.prototype.slice.call(table.querySelectorAll('tr'));
    for(var i=0;i<rows.length;i++){
     var cells=Array.prototype.slice.call(rows[i].cells||[]);
     if(!cells.length)continue;
     var labels=cells.map(function(cell){return key(cell.innerText||cell.textContent)});
     var teamIndex=labels.indexOf('team');
     if(teamIndex<0||labels.indexOf('cve')<0||labels.indexOf('component')<0||labels.indexOf('action status')<0)continue;
     var node=table.parentElement,found=false,steps=0;
     while(node&&steps<8){
      var headings=node.querySelectorAll('h1,h2,h3,h4,h5,[role="heading"]');
      for(var h=0;h<headings.length;h++){
       if(key(headings[h].innerText||headings[h].textContent)==='latest impact findings'){found=true;break}
      }
      if(found)break;
      node=node.parentElement;steps++;
     }
     if(found)return {header:rows[i],teamIndex:teamIndex};
    }
    return null;
   }
   function readTeams(table,info){
    var names=new Map();
    try{
     if(typeof db!=='undefined'&&db){
      (db.teams||[]).forEach(function(team){if(team&&team.name)names.set(key(team.name),clean(team.name))});
      (db.results||[]).forEach(function(result){
       var team=(db.teams||[]).find(function(t){return String(t.id||'')===String(result.teamId||'')});
       var name=(team&&team.name)||result.teamName||'';
       if(name)names.set(key(name),clean(name));
      });
     }
    }catch(e){}
    Array.prototype.forEach.call(table.querySelectorAll('tbody tr'),function(row){
     if(row.classList.contains('impact-lifecycle-detail-row')||row===info.header)return;
     var cell=row.cells&&row.cells[info.teamIndex],name=cell?clean(cell.innerText||cell.textContent):'';
     if(name&&name!=='—'&&name!=='-')names.set(key(name),name);
    });
    return Array.from(names.values()).filter(Boolean).sort(function(a,b){return a.localeCompare(b)});
   }
   function applyFilter(table,info,bar){
    var selected=String(window.__tasLatestImpactTeamFilter||''),rows=Array.prototype.slice.call(table.querySelectorAll('tbody tr')).filter(function(row){return !row.classList.contains('impact-lifecycle-detail-row')&&row!==info.header&&row.cells&&row.cells.length>info.teamIndex});
    var visible=0;
    rows.forEach(function(row){
     var cell=row.cells[info.teamIndex],team=key(cell?cell.innerText||cell.textContent:'');
     var show=!selected||team===selected;
     row.hidden=!show;
     if(show)visible++;
    });
    var count=bar.querySelector('.latest-impact-team-count');
    if(count)count.textContent='Showing '+visible+' of '+rows.length+' findings';
   }
   function ensureFilter(table,info){
    var tableHost=table.parentElement,anchor=table;
    if(tableHost&&tableHost.classList&&tableHost.classList.contains('tablewrap'))anchor=tableHost;
    var host=anchor.parentElement||table.parentElement;
    if(!host)return;
    var bar=Array.prototype.slice.call(host.children).find(function(child){return child.classList&&child.classList.contains('latest-impact-team-filterbar')});
    if(!bar){
     bar=document.createElement('div');bar.className='latest-impact-team-filterbar';
     bar.innerHTML='<label for="latestImpactTeamFilter">Filter by team</label><select id="latestImpactTeamFilter" aria-label="Filter Latest Impact Findings by team"></select><span class="latest-impact-team-count" aria-live="polite"></span>';
     host.insertBefore(bar,anchor);
    }
    var select=bar.querySelector('select'),selected=String(window.__tasLatestImpactTeamFilter||'');
    var options=readTeams(table,info),signature=options.map(key).join('|');
    if(select.dataset.optionSignature!==signature){
     select.innerHTML='<option value="">All teams</option>'+options.map(function(name){return '<option value="'+esc(key(name))+'">'+esc(name)+'</option>'}).join('');
     select.dataset.optionSignature=signature;
    }
    if(select.value!==selected)select.value=selected;
    if(!bar.dataset.bound){
     bar.dataset.bound='1';
     select.addEventListener('change',function(){
      window.__tasLatestImpactTeamFilter=select.value||'';
      table.querySelectorAll('.impact-lifecycle-detail-row').forEach(function(detail){detail.remove()});
      table.querySelectorAll('.impact-lifecycle-source-row').forEach(function(row){row.classList.remove('is-lifecycle-expanded');row.setAttribute('aria-expanded','false');var button=row.querySelector('.impact-lifecycle-toggle');if(button){button.textContent='›';button.setAttribute('aria-expanded','false');button.setAttribute('aria-label','Show remediation lifecycle')}});
      applyFilter(table,info,bar);
     });
    }
    applyFilter(table,info,bar);
   }
   function scan(){
    Array.prototype.forEach.call(document.querySelectorAll('table'),function(table){
     var info=targetInfo(table);if(info)ensureFilter(table,info);
    });
   }
   function boot(){
    scan();
    if(document.body&&window.MutationObserver){
     var observer=new MutationObserver(function(){scan()});
     observer.observe(document.body,{childList:true,subtree:true});
    }
   }
   if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();
  }
  const js='('+teamFilterUi.toString()+')();';
  const css='<style id="latest-impact-team-filter-styles">.latest-impact-team-filterbar{display:flex;align-items:center;justify-content:flex-end;gap:9px;flex-wrap:wrap;margin:0 0 10px;padding:8px 0}.latest-impact-team-filterbar label{font-size:11px;font-weight:650;color:var(--muted)}.latest-impact-team-filterbar select{min-width:170px;max-width:240px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink);font:inherit;font-size:11px}.latest-impact-team-count{font-size:10px;color:var(--muted);margin-left:4px}.impact-lifecycle-source-row[hidden]{display:none!important}@media(max-width:560px){.latest-impact-team-filterbar{justify-content:stretch}.latest-impact-team-filterbar select{flex:1;min-width:0;max-width:none}.latest-impact-team-count{width:100%;margin-left:0}}</style>';
  html=replaceOnce(html,'</head>',css+'</head>','Latest Impact Findings team-filter styles');
  const scriptTag='<script id="latest-impact-team-filter-v1">'+js+'</script>';
  html=html.includes('</body>')?html.replace('</body>',scriptTag+'</body>'):html+scriptTag;
  const scripts=html.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new vm.Script(code,{filename:'latest-impact-team-filter-'+index+'.js'}));
  fs.writeFileSync(file,html);
 }
}
console.log('Restricted the watchlist to Critical/High and high-EPSS entries, added pagination, and added a Latest Impact Findings team filter.');
