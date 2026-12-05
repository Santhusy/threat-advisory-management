(function teamFilterUi(){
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
  })();
