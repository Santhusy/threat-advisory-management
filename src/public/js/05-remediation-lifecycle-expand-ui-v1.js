(function lifecycleUi() {
  'use strict';
  if (window.__remediationLifecycleExpandInstalled) return;
  window.__remediationLifecycleExpandInstalled = true;
  var REQUIRED = ['cve','component','product','verdict','team','action status','latest comment','updated'];
  function clean(value) { return String(value == null ? '' : value).replace(/\s+/g, ' ').trim(); }
  function key(value) { return clean(value).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim(); }
  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function(ch) {
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch];
    });
  }
  function state() {
    var out = {results:[],auditLog:[],teams:[]};
    try {
      if (typeof db !== 'undefined' && db) {
        out.results = Array.isArray(db.results) ? db.results : [];
        out.auditLog = Array.isArray(db.auditLog) ? db.auditLog : [];
        out.teams = Array.isArray(db.teams) ? db.teams : [];
      }
    } catch (e) {}
    try { if (typeof teams !== 'undefined' && Array.isArray(teams)) out.teams = teams; } catch (e) {}
    return out;
  }
  function headingInfo(table) {
    var rows = Array.prototype.slice.call(table.querySelectorAll('tr'));
    for (var i=0; i<rows.length; i++) {
      var cells = Array.prototype.slice.call(rows[i].cells || []);
      if (!cells.length) continue;
      var labels = cells.map(function(cell){ return key(cell.innerText || cell.textContent); });
      var indexes = {};
      REQUIRED.forEach(function(label){ indexes[label] = labels.indexOf(label); });
      if (!REQUIRED.every(function(label){ return indexes[label] >= 0; })) continue;
      var node = table.parentElement, hasTitle = false, steps = 0;
      while (node && steps < 8) {
        var heads = node.querySelectorAll('h1,h2,h3,h4,h5,[role="heading"]');
        for (var h=0; h<heads.length; h++) {
          if (key(heads[h].innerText || heads[h].textContent) === 'latest impact findings') { hasTitle = true; break; }
        }
        if (hasTitle) break;
        node = node.parentElement; steps++;
      }
      if (hasTitle) return {header:rows[i],indexes:indexes};
    }
    return null;
  }
  function teamName(record, s) {
    var found = s.teams.find(function(t){ return String(t.id || '') === String(record.teamId || ''); });
    return clean((found && found.name) || record.teamName || record.team || record.teamId || '');
  }
  function rowRecords(row, indexes, s) {
    var cells = row.cells || [];
    function cell(label) { var i=indexes[label]; return i >= 0 && cells[i] ? clean(cells[i].innerText || cells[i].textContent) : ''; }
    var cve=key(cell('cve')), component=key(cell('component')), product=key(cell('product'));
    var team=key(cell('team')), verdict=key(cell('verdict')), status=key(cell('action status'));
    var byCve = s.results.filter(function(r){ return key(r.cve || r.advisoryId) === cve; });
    if (!byCve.length) return [];
    var byComponent = byCve.filter(function(r){ return key(r.matched || r.component) === component; });
    var candidates = byComponent.length ? byComponent : byCve;
    var byProduct = candidates.filter(function(r){ return key(r.product) === product; });
    if (byProduct.length) candidates = byProduct;
    var byTeam = candidates.filter(function(r){ var name=key(teamName(r,s)); return name === team || key(r.teamId) === team; });
    if (byTeam.length) candidates = byTeam;
    var byVerdict = candidates.filter(function(r){ return key(r.verdict) === verdict; });
    if (byVerdict.length) candidates = byVerdict;
    var byStatus = candidates.filter(function(r){ return key(r.status || 'Open') === status; });
    if (byStatus.length) candidates = byStatus;
    return candidates;
  }
  function eventTitle(event) {
    var labels = {
      'Finding identified':'Finding identified',
      'Assigned':'Assigned to owner',
      'Reassigned':'Owner reassigned',
      'Assignment tracking started':'Assignment tracking started',
      'Acknowledged':'Finding acknowledged',
      'Status updated':'Status updated',
      'Patch details submitted':'Patch submitted by team',
      'Product Inventory version updated':'Product Inventory version updated',
      'Patch verified':'Patch verified',
      'Finding reopened':'Finding reopened',
      'Finding closed':'Finding closed',
      'Remediation update saved':'Comment / remediation note updated'
    };
    return labels[event] || event || 'Remediation update';
  }
  function when(value) {
    if (!value) return 'Time not recorded';
    var date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'Time not recorded' : date.toLocaleString();
  }
  function renderTimeline(row, indexes) {
    var s=state(), records=rowRecords(row,indexes,s);
    if (!records.length) return '<div class="impact-lifecycle-panel"><div class="impact-lifecycle-empty">The finding record could not be matched to this row. Refresh the dashboard and open it again.</div></div>';
    var ids=new Set(records.map(function(r){return r.id;}));
    var history=s.auditLog.filter(function(event){return ids.has(event.resultId);}).sort(function(a,b){return (Date.parse(a.changedAt || '') || 0)-(Date.parse(b.changedAt || '') || 0);});
    var first=records[0], cve=clean(first.cve || first.advisoryId);
    var component=clean(first.matched || first.component), product=clean(first.product);
    var team=teamName(first,s) || 'Unassigned';
    var statuses=Array.from(new Set(records.map(function(r){return clean(r.status || 'Open');})));
    var summary=[component,product,team].filter(Boolean).join(' · ');
    var header='<div class="impact-lifecycle-panel-head"><div><div class="impact-lifecycle-panel-title">Remediation lifecycle · '+escapeHtml(cve)+'</div><div class="impact-lifecycle-panel-summary">'+escapeHtml(summary)+'</div></div><span class="impact-lifecycle-current">Current status: '+escapeHtml(statuses.join(' / '))+'</span></div>';
    if (!history.length) return '<div class="impact-lifecycle-panel">'+header+'<div class="impact-lifecycle-empty">No remediation events are available for this finding yet. Assignment and lifecycle events will appear here as they are recorded.</div></div>';
    var items=history.map(function(event){
      var name=String(event.event || event.action || '');
      var closed=name==='Finding closed', reopened=name==='Finding reopened';
      var meta=[];
      if(event.changedBy)meta.push('By '+event.changedBy);
      if(event.teamName)meta.push('Team '+event.teamName);
      if(event.environment)meta.push('Environment '+event.environment);
      var details=[];
      if(event.previousAssignee!==undefined || event.newAssignee!==undefined) {
        details.push('<div class="impact-lifecycle-detail"><b>Owner:</b> '+escapeHtml(event.previousAssignee || 'Unassigned')+' → '+escapeHtml(event.newAssignee || event.assignedTo || 'Unassigned')+'</div>');
      } else if(name==='Assigned' || name==='Reassigned') {
        details.push('<div class="impact-lifecycle-detail"><b>Owner:</b> '+escapeHtml(event.assignedTo || event.newAssignee || 'Unassigned')+'</div>');
      } else if(name==='Assignment tracking started' && event.assignedTo) {
        details.push('<div class="impact-lifecycle-detail"><b>Owner:</b> '+escapeHtml(event.assignedTo)+'</div>');
      }
      details.push('<div class="impact-lifecycle-detail"><b>Status:</b> '+escapeHtml((event.previousStatus ? event.previousStatus+' → ' : '')+(event.status || (event.previousStatus ? 'Updated' : 'Not recorded for this event')))+'</div>');
      if(event.patchedVersion)details.push('<div class="impact-lifecycle-detail"><b>Patched version reported:</b> '+escapeHtml(event.patchedVersion)+'</div>');
      if(event.previousVersion!==undefined || event.newVersion!==undefined)details.push('<div class="impact-lifecycle-detail"><b>Inventory version:</b> '+escapeHtml(event.previousVersion || 'Not recorded')+' → '+escapeHtml(event.newVersion || 'Not recorded')+'</div>');
      if(event.comment)details.push('<div class="impact-lifecycle-detail"><b>Comment:</b> '+escapeHtml(event.comment)+'</div>');
      if(event.reason)details.push('<div class="impact-lifecycle-detail"><b>Reason:</b> '+escapeHtml(event.reason)+'</div>');
      return '<li class="impact-lifecycle-item'+(closed ? ' is-closed' : '')+(reopened ? ' is-reopened' : '')+'"><div class="impact-lifecycle-rail"><i class="impact-lifecycle-dot"></i></div><div class="impact-lifecycle-event"><div class="impact-lifecycle-event-head"><strong>'+escapeHtml(eventTitle(name))+'</strong><time>'+escapeHtml(when(event.changedAt))+'</time></div>'+(meta.length ? '<div class="impact-lifecycle-meta">'+meta.map(escapeHtml).join(' · ')+'</div>' : '')+details.join('')+'</div></li>';
    }).join('');
    return '<div class="impact-lifecycle-panel">'+header+'<ol class="impact-lifecycle-list">'+items+'</ol></div>';
  }
  function toggle(row, table, info) {
    var next=row.nextElementSibling;
    if(next && next.classList.contains('impact-lifecycle-detail-row')) {
      next.remove(); row.classList.remove('is-lifecycle-expanded'); row.setAttribute('aria-expanded','false');
      var existing=row.querySelector('.impact-lifecycle-toggle');
      if(existing){existing.textContent='›';existing.setAttribute('aria-expanded','false');existing.setAttribute('aria-label','Show remediation lifecycle');}
      return;
    }
    var detail=document.createElement('tr'); detail.className='impact-lifecycle-detail-row';
    var cell=document.createElement('td'); cell.colSpan=Math.max(1,row.cells.length); cell.innerHTML=renderTimeline(row,info.indexes);
    detail.appendChild(cell); row.after(detail);
    row.classList.add('is-lifecycle-expanded'); row.setAttribute('aria-expanded','true');
    var button=row.querySelector('.impact-lifecycle-toggle');
    if(button){button.textContent='⌄';button.setAttribute('aria-expanded','true');button.setAttribute('aria-label','Hide remediation lifecycle');}
  }
  function decorateTable(table) {
    var info=headingInfo(table); if(!info)return;
    if(!table.dataset.lifecycleExpandBound) {
      table.dataset.lifecycleExpandBound='1';
      table.addEventListener('click',function(ev) {
        var row=ev.target.closest('tr');
        if(!row || row.classList.contains('impact-lifecycle-detail-row') || row===info.header || !table.contains(row))return;
        var button=ev.target.closest('.impact-lifecycle-toggle');
        var interactive=ev.target.closest('a,button,input,select,textarea,[role="button"]');
        if(interactive && !button)return;
        if(!row.cells || row.cells.length<REQUIRED.length)return;
        var current=headingInfo(table); if(current)toggle(row,table,current);
      });
      table.addEventListener('keydown',function(ev) {
        if(ev.key!=='Enter' && ev.key!==' ')return;
        var row=ev.target.closest('tr');
        if(!row || row.classList.contains('impact-lifecycle-detail-row') || row===info.header)return;
        if(ev.target.closest('.impact-lifecycle-toggle'))return;
        if(row.cells && row.cells.length>=REQUIRED.length){ev.preventDefault();var current=headingInfo(table);if(current)toggle(row,table,current);}
      });
    }
    var rows=table.querySelectorAll('tbody tr');
    Array.prototype.forEach.call(rows,function(row) {
      if(row.classList.contains('impact-lifecycle-detail-row') || row.dataset.lifecycleExpandDecorated)return;
      if(!row.cells || row.cells.length<REQUIRED.length)return;
      row.dataset.lifecycleExpandDecorated='1'; row.classList.add('impact-lifecycle-source-row');
      row.setAttribute('tabindex','0'); row.setAttribute('aria-expanded','false'); row.title='Click to view the remediation lifecycle';
      var first=row.cells[info.indexes.cve] || row.cells[0];
      if(first && !first.querySelector('.impact-lifecycle-toggle')) {
        var button=document.createElement('button'); button.type='button'; button.className='impact-lifecycle-toggle';
        button.textContent='›'; button.setAttribute('aria-label','Show remediation lifecycle'); button.setAttribute('aria-expanded','false');
        first.insertBefore(button,first.firstChild);
      }
    });
  }
  function scan() { Array.prototype.forEach.call(document.querySelectorAll('table'),decorateTable); }
  function boot() {
    scan();
    if(document.body && window.MutationObserver) {
      var observer=new MutationObserver(function(){scan();});
      observer.observe(document.body,{childList:true,subtree:true});
    }
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',boot);else boot();
})();
