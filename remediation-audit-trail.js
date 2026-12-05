'use strict';
const fs=require('node:fs');
const vm=require('node:vm');
function need(s,a,b,n){if(!s.includes(a))throw new Error('Audit trail patch: '+n);return s.replace(a,b)}
let server=fs.readFileSync('server.js','utf8');
if(!server.includes('remediation-audit-trail-v1')){
 const anchor='function saveDb(){db.updatedAt=new Date().toISOString();write(DB,db)}';
 const helper=[
 '/* remediation-audit-trail-v1 */',
 "function appendRemediationAudit(result,event,details={}){db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];const team=(teams||[]).find(t=>t.id===(result.teamId||''));const owner=(users||[]).find(x=>x.id===result.assignedTo);db.auditLog.unshift({id:crypto.randomUUID(),event,action:event,resultId:result.id,cve:result.cve||result.advisoryId||'',product:result.product||'',component:result.matched||result.component||'',environment:result.environment||'',teamId:result.teamId||'',teamName:team?.name||'Unassigned',assignedTo:owner?.displayName||owner?.username||result.assignedTo||'Unassigned',previousAssignee:details.previousAssignee,newAssignee:details.newAssignee,previousStatus:details.previousStatus,status:details.status??result.status??'',previousVersion:details.previousVersion,newVersion:details.newVersion,patchedVersion:details.patchedVersion??result.patchedVersion??'',changedBy:details.changedBy||'System',changedById:details.changedById||'',changedAt:details.changedAt||new Date().toISOString(),comment:details.comment||'',reason:details.reason||'',source:details.source||'Remediation workflow'});db.auditLog=db.auditLog.slice(0,5000)}",
 "db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];",
 "if(db.remediationAuditVersion!==1){for(const item of db.results||[])if(item.assignedTo&&!db.auditLog.some(x=>x.resultId===item.id&&['Assigned','Reassigned','Assignment tracking started'].includes(x.event)))appendRemediationAudit(item,'Assignment tracking started',{newAssignee:item.assignedTo,changedBy:'System - audit migration',reason:'Existing assignment found. Its original assignment date was not available.'});db.remediationAuditVersion=1;saveDb()}"
 ].join('\n');
 server=need(server,anchor,anchor+'\n'+helper,'install audit event helper');
 const scanStart=server.indexOf('function scan(){');
 const scanEnd=server.indexOf('db.results=out;',scanStart);
 const pushAt=scanEnd<0?-1:server.lastIndexOf('out.push(result);',scanEnd);
 if(scanStart<0||scanEnd<0||pushAt<0)throw new Error('Audit trail patch: result insertion point in scan was not found');
 const scanCode=[
 "if(!old){appendRemediationAudit(result,'Finding identified',{status:result.status||'Open',changedBy:'System - impact scan'});if(result.assignedTo){result.assignedAt=new Date().toISOString();appendRemediationAudit(result,'Assigned',{newAssignee:(users.find(u=>u.id===result.assignedTo)||{}).displayName||result.assignedTo,status:result.status||'Open',changedBy:'System - automatic ownership resolution',reason:'Owner selected using the existing Product SPOC, Team SPOC and inventory-owner rules.'})}}",
 "else if(String(old.assignedTo||'')!==String(result.assignedTo||'')||String(old.teamId||'')!==String(result.teamId||'')){result.assignedAt=new Date().toISOString();appendRemediationAudit(result,old.assignedTo||old.teamId?'Reassigned':'Assigned',{previousAssignee:(users.find(u=>u.id===old.assignedTo)||{}).displayName||old.assignedTo||'Unassigned',newAssignee:(users.find(u=>u.id===result.assignedTo)||{}).displayName||result.assignedTo||'Unassigned',status:result.status||'Open',changedBy:'System - automatic ownership resolution'})}"
 ].join('');
 server=server.slice(0,pushAt)+scanCode+'\n'+server.slice(pushAt);
}
if(!server.includes('remediation-audit-trail-auto-events-v1')){
 server=need(server,"source:'Automatic inventory rescan'});","event:status==='Verified Patched'?'Patch verified':status==='Open'&&previousStatus==='Verified Patched'?'Finding reopened':'Status updated',action:status==='Verified Patched'?'Patch verified':status==='Open'&&previousStatus==='Verified Patched'?'Finding reopened':'Status updated',source:'Automatic inventory rescan'});",'label automatic scan audit events');
 server+='\n/* remediation-audit-trail-auto-events-v1 */\n';
}
if(!server.includes('remediation-audit-trail-route-v1')){
 const routeStart=server.indexOf("if(req.method==='POST'&&u.pathname==='/api/result'){");
 const routeEnd=routeStart<0?-1:server.indexOf('\n',routeStart);
 if(routeStart<0||routeEnd<0)throw new Error('Audit trail patch: remediation API route not found');
 let route=server.slice(routeStart,routeEnd);
 const saveAnchor='saveDb();const persisted=read(DB,null);';
 const auditRoute=[
 "r.remediationUpdatedBy=String((typeof a!=='undefined'&&a&&a.user&&(a.user.displayName||a.user.username||a.user.email||a.user.id))||'Authenticated application user');",
 "r.remediationUpdatedById=String((typeof a!=='undefined'&&a&&a.user&&a.user.id)||'');",
 "r.remediationUpdatedAt=new Date().toISOString();",
 "r.patchReportedBy=r.patchReportedBy||r.remediationUpdatedBy;",
 "for(const event of db.auditLog||[])if(event.resultId===r.id&&event.event==='Product Inventory version updated'&&event.changedBy==='Assigned owning team')event.changedBy=r.remediationUpdatedBy;",
 "const remediationLastStatusEvent=(db.auditLog||[]).filter(x=>x.resultId===r.id&&x.status).sort((x,y)=>Date.parse(y.changedAt||0)-Date.parse(x.changedAt||0))[0],remediationPriorStatus=remediationLastStatusEvent?.status||'Open';",
 "if(remediationPriorStatus!==String(r.status||'')){const remediationEventName=r.status==='Acknowledged'?'Acknowledged':r.status==='Verified Patched'?'Patch verified':remediationPriorStatus==='Verified Patched'&&r.status==='Open'?'Finding reopened':'Status updated';appendRemediationAudit(r,remediationEventName,{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:r.status==='Acknowledged'?'The assigned owner acknowledged the finding.':''});if(r.status==='Acknowledged')r.acknowledgedAt=r.remediationUpdatedAt;}",
 "const remediationLastPatchEvent=(db.auditLog||[]).filter(x=>x.resultId===r.id&&x.event==='Patch details submitted').sort((x,y)=>Date.parse(y.changedAt||0)-Date.parse(x.changedAt||0))[0];",
 "if((r.patchedVersion&&String(remediationLastPatchEvent?.patchedVersion||'')!==String(r.patchedVersion))||(r.status==='Patch Applied'&&remediationPriorStatus!=='Patch Applied'))appendRemediationAudit(r,'Patch details submitted',{patchedVersion:r.patchedVersion||'',previousStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:'The owning team submitted remediation details.'});",
 "const remediationLastNoteEvent=(db.auditLog||[]).find(x=>x.resultId===r.id&&x.event==='Remediation update saved');if(r.notes&&remediationLastNoteEvent?.comment!==r.notes)appendRemediationAudit(r,'Remediation update saved',{status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes});"
 ].join('');
 route=need(route,saveAnchor,auditRoute+saveAnchor,'capture user, acknowledgement, status and patch events');
 server=server.slice(0,routeStart)+route+server.slice(routeEnd);
 server+='\n/* remediation-audit-trail-route-v1 */\n';
}
new vm.Script(server,{filename:'remediation-audit-trail-server.js'});
fs.writeFileSync('server.js',server);
let html=fs.readFileSync('public/index.html','utf8');
if(!html.includes('remediation-audit-trail-ui-v1')){
 const old="+(h.previousVersion!==undefined||h.newVersion!==undefined?'<div><b>Inventory version:</b> '+esc(h.previousVersion||'Not recorded')+' → '+esc(h.newVersion||'Not recorded')+'</div>':'')+'<div><b>Updated by:</b> '+esc(h.changedBy||'System')+(h.teamName?' · '+esc(h.teamName):'')+'</div>'";
 const replacement="+(h.previousVersion!==undefined||h.newVersion!==undefined?'<div><b>Inventory version:</b> '+esc(h.previousVersion||'Not recorded')+' → '+esc(h.newVersion||'Not recorded')+'</div>':'')+(h.previousAssignee!==undefined||h.newAssignee!==undefined?'<div><b>Assignee:</b> '+esc(h.previousAssignee||'Unassigned')+' → '+esc(h.newAssignee||'Unassigned')+'</div>':'')+(h.patchedVersion?'<div><b>Patched version:</b> '+esc(h.patchedVersion)+'</div>':'')+'<div><b>Updated by:</b> '+esc(h.changedBy||'System')+(h.teamName?' · '+esc(h.teamName):'')+'</div>'";
 html=need(html,old,replacement,'show previous/new owner and patched version');
 html=need(html,'Remediation and inventory version history','Remediation audit trail','rename history section');
 html=need(html,'Vulnerability details and remediation history','Vulnerability details and remediation audit trail','rename detail header');
 html+='\n<!-- remediation-audit-trail-ui-v1 -->\n';
}
const scripts=html.split('<script').slice(1).map(p=>{const a=p.indexOf('>'),b=p.indexOf('</script>');return a>=0&&b>a?p.slice(a+1,b):''}).filter(Boolean);
scripts.forEach((s,i)=>new vm.Script(s,{filename:'remediation-audit-ui-'+i+'.js'}));
fs.writeFileSync('public/index.html',html);
console.log('Added remediation identification, assignment, acknowledgement, status, patch submission and verification audit events.');