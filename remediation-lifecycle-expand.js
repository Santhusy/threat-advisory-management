'use strict';
const fs = require('node:fs');
const vm = require('node:vm');

function replaceOnce(source, before, after, label) {
  if (!source.includes(before)) throw new Error('Lifecycle expansion patch failed: ' + label);
  return source.replace(before, after);
}

// Record explicit closure and reopening milestones alongside the existing audit events.
{
  const file = 'server.js';
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('remediation-lifecycle-close-events-v1')) {
    const terminal = "['Verified Patched','Not Affected','Accepted risk','False positive','N/A']";
    const acknowledgementAnchor = "if(r.status==='Acknowledged')r.acknowledgedAt=r.remediationUpdatedAt;";
    const closureEvents = [
      "if(" + terminal + ".includes(String(r.status||''))&&!" + terminal + ".includes(String(remediationPriorStatus||'')))appendRemediationAudit(r,'Finding closed',{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:r.status==='Verified Patched'?'The latest inventory/CVE verification confirmed the patch.':'The finding moved to a terminal remediation status.'});",
      "if(" + terminal + ".includes(String(remediationPriorStatus||''))&&!" + terminal + ".includes(String(r.status||''))&&!(remediationPriorStatus==='Verified Patched'&&r.status==='Open'))appendRemediationAudit(r,'Finding reopened',{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:'The finding was moved from a terminal state back into active remediation.'});"
    ].join('');
    src = replaceOnce(src, acknowledgementAnchor, acknowledgementAnchor + closureEvents, 'manual closure and reopening events');

    const automaticAnchor = "logAutomaticRemediationChange(result,oldStatus,status,autoReason||'The latest CVE advisory and inventory version were re-evaluated during the impact scan.');";
    const automaticClosure = "if(" + terminal + ".includes(String(status||''))&&!" + terminal + ".includes(String(oldStatus||'')))appendRemediationAudit(result,'Finding closed',{previousStatus:oldStatus,status,changedBy:'System - automated CVE verification',reason:status==='Verified Patched'?'The latest inventory/CVE verification confirmed the patch.':'The latest impact scan moved the finding to a terminal status.'});";
    src = replaceOnce(src, automaticAnchor, automaticAnchor + automaticClosure, 'automatic verification closure event');
    src += '\n/* remediation-lifecycle-close-events-v1 */\n';
    new vm.Script(src, { filename: 'remediation-lifecycle-server.js' });
    fs.writeFileSync(file, src);
  }
}

function lifecycleUi() {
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
      if(event.previousStatus || event.status)details.push('<div class="impact-lifecycle-detail"><b>Status:</b> '+escapeHtml((event.previousStatus ? event.previousStatus+' → ' : '')+(event.status || 'Updated'))+'</div>');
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
}

// Add the expandable timeline styles and browser script to the generated application.
{
  const file = 'public/index.html';
  let html = fs.readFileSync(file, 'utf8');
  if (!html.includes('remediation-lifecycle-expand-ui-v1')) {
    const css = '<style id="remediation-lifecycle-expand-styles">.impact-lifecycle-source-row{cursor:pointer}.impact-lifecycle-source-row:hover>td{filter:brightness(1.06)}.impact-lifecycle-source-row.is-lifecycle-expanded>td{border-bottom-color:transparent}.impact-lifecycle-toggle{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;margin-right:7px;padding:0;border:1px solid var(--line);border-radius:6px;background:var(--surface,transparent);color:var(--muted);font-size:13px;line-height:1;vertical-align:middle;cursor:pointer}.impact-lifecycle-toggle:hover,.impact-lifecycle-toggle:focus-visible{border-color:var(--accent,#5683f5);color:var(--ink);outline:none}.impact-lifecycle-detail-row>td{padding:0!important;border-top:0!important}.impact-lifecycle-panel{padding:15px 17px 17px;border:1px solid var(--line);border-top:0;border-radius:0 0 10px 10px;background:var(--surface,rgba(19,29,47,.72));color:var(--ink)}.impact-lifecycle-panel-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:13px}.impact-lifecycle-panel-title{font-size:13px;font-weight:700}.impact-lifecycle-panel-summary{margin-top:4px;font-size:11px;color:var(--muted);overflow-wrap:anywhere}.impact-lifecycle-current{display:inline-flex;align-items:center;gap:6px;padding:5px 9px;border:1px solid var(--line);border-radius:999px;font-size:10px;font-weight:650}.impact-lifecycle-list{display:grid;gap:0;margin:0;padding:0;list-style:none}.impact-lifecycle-item{position:relative;display:grid;grid-template-columns:18px minmax(0,1fr);gap:10px;padding:0 0 14px}.impact-lifecycle-item:last-child{padding-bottom:0}.impact-lifecycle-rail{position:relative;display:flex;justify-content:center}.impact-lifecycle-rail:before{content:\"\";position:absolute;top:10px;bottom:-5px;width:1px;background:var(--line)}.impact-lifecycle-item:last-child .impact-lifecycle-rail:before{display:none}.impact-lifecycle-dot{position:relative;z-index:1;width:9px;height:9px;margin-top:3px;border:2px solid var(--accent,#5683f5);border-radius:50%;background:var(--panel,#fff)}.impact-lifecycle-item.is-closed .impact-lifecycle-dot{border-color:#16a34a;background:#16a34a}.impact-lifecycle-item.is-reopened .impact-lifecycle-dot{border-color:#d97706;background:#d97706}.impact-lifecycle-event{min-width:0;padding:0 0 1px}.impact-lifecycle-event-head{display:flex;align-items:baseline;justify-content:space-between;gap:10px;flex-wrap:wrap}.impact-lifecycle-event-head strong{font-size:11px;font-weight:700}.impact-lifecycle-event-head time{font-size:10px;color:var(--muted);font-variant-numeric:tabular-nums}.impact-lifecycle-meta{display:flex;flex-wrap:wrap;gap:5px 12px;margin-top:4px;color:var(--muted);font-size:10px}.impact-lifecycle-detail{margin-top:5px;font-size:11px;line-height:1.5;overflow-wrap:anywhere;white-space:pre-wrap}.impact-lifecycle-detail b{font-weight:650;color:var(--ink)}.impact-lifecycle-empty{padding:12px;border:1px dashed var(--line);border-radius:8px;color:var(--muted);font-size:11px}@media(max-width:600px){.impact-lifecycle-panel{padding:12px}.impact-lifecycle-panel-head{display:grid}.impact-lifecycle-event-head{display:grid;gap:2px}.impact-lifecycle-event-head time{font-size:9px}}</style>';
    if (html.includes('</head>')) html=html.replace('</head>',css+'</head>');
    else html=css+html;
    const js='('+lifecycleUi.toString()+')();';
    const scriptTag='<script id="remediation-lifecycle-expand-ui-v1">'+js+'</script>';
    if (html.includes('</body>')) html=html.replace('</body>',scriptTag+'</body>');
    else html+=scriptTag;
    const scripts=html.split('<script').slice(1).map(function(part){const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):'';}).filter(function(code){return code.trim();});
    scripts.forEach(function(code,index){new vm.Script(code,{filename:'remediation-lifecycle-ui-'+index+'.js'});});
    fs.writeFileSync(file,html);
  }
}
console.log('Added expandable, chronological remediation lifecycle to Latest Impact Findings.');
