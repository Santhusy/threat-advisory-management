'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = process.cwd();

function mustReplace(source, before, after, label) {
  if (!source.includes(before)) throw new Error('Remediation workflow patch failed: ' + label);
  return source.replace(before, after);
}

// Re-evaluate every CVE against current inventory on each scan. A reported version
// is confirmed by either the vendor fixed version or an explicit affected-range exclusion.
{
  const file = path.join(root, 'server.js');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('remediation-rescan-state-v2')) {
    const declarationStart = src.indexOf('const actionable=isActionableVerdict(v.verdict)');
    const declarationEnd = src.indexOf(';\n   let status=', declarationStart);
    if (declarationStart < 0 || declarationEnd < 0) throw new Error('Remediation workflow patch failed: scan verification declaration not found');
    const declaration = [
      "const actionable=isActionableVerdict(v.verdict),",
      " fixedVersion=String(a.fixed||old?.fixed||'').trim(),",
      " reportedPatchedVersion=String(old?.patchedVersion||'').trim(),",
      " simpleVersion=/^v?\\d+(?:\\.\\d+)*(?:[-+][0-9A-Za-z.-]+)?$/,",
      " reportedVersionComparable=simpleVersion.test(reportedPatchedVersion),",
      " fixedVersionComparable=simpleVersion.test(fixedVersion),",
      " inventoryVersionComparable=simpleVersion.test(String(i.version||'').trim()),",
      " fixedVersionConfirmed=v.versionCheck==='Version is at or above fixed version',",
      " rangeExclusionConfirmed=v.versionCheck==='Version is outside affected-version ranges',",
      " inventoryFixedConfirmed=fixedVersionComparable&&inventoryVersionComparable&&fixedVersionConfirmed&&verCmp(i.version,fixedVersion)>=0,",
      " reportedVersionReached=!!reportedPatchedVersion&&(reportedVersionComparable&&inventoryVersionComparable?verCmp(i.version,reportedPatchedVersion)>=0:norm(i.version)===norm(reportedPatchedVersion)),",
      " reportedPatchConfirmed=reportedVersionReached&&(rangeExclusionConfirmed||inventoryFixedConfirmed),",
      " oldStatus=old?.status||'',",
      " wasActionable=!!old&&isActionableVerdict(old.verdict),",
      " patchStatuses=['Patch Applied','Validation Pending','Patched','Verified Patched']"
    ].join('') + ';';
    src = src.slice(0, declarationStart) + declaration + src.slice(declarationEnd + 1);

    const decisionStart = src.indexOf("   let status=oldStatus||", declarationStart);
    const resultStart = src.indexOf('\n   const result={', decisionStart);
    if (decisionStart < 0 || resultStart < 0) throw new Error('Remediation workflow patch failed: scan status decision block not found');
    const decision = [
      "   let status=oldStatus==='Patched'?'Patch Applied':(oldStatus||(actionable?'Open':'N/A')),autoReason='';",
      "   if(v.verdict==='IMPACTED'||v.verdict==='LIKELY IMPACTED'){",
      "    if(patchStatuses.includes(oldStatus)){status='Open';autoReason=oldStatus==='Verified Patched'?'The CVE is affected again based on the latest inventory version; the previously verified finding has been reopened for remediation.':'The latest inventory version is still within the affected range. The reported patch has not resolved this CVE.';}",
      "    else if(!status||status==='N/A')status='Open';",
      "   }else if(v.verdict==='VERIFY MATCH'){",
      "    if(patchStatuses.includes(oldStatus)){status='Validation Pending';autoReason='The latest advisory does not contain enough affected-version information to confirm whether this reported version is safe.';}",
      "    else if(!status||status==='N/A')status='Open';",
      "   }else if(v.verdict==='NOT AFFECTED'){",
      "    if(oldStatus==='Verified Patched'&&(reportedPatchConfirmed||(!reportedPatchedVersion&&inventoryFixedConfirmed)))status='Verified Patched';",
      "    else if(reportedPatchConfirmed&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';",
      "    else if(inventoryFixedConfirmed&&!reportedPatchedVersion&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';",
      "    else if(patchStatuses.includes(oldStatus)){status='Validation Pending';autoReason='The inventory is outside the affected range, but the reported version has not been matched to sufficient verification evidence.';}",
      "    else if(wasActionable){status='Not Affected';autoReason='The latest inventory version is outside the affected version range.';}",
      "    else if(!old)status='N/A';",
      "   }"
    ].join('\n');
    src = src.slice(0, decisionStart) + decision + src.slice(resultStart);

    const auditStart = src.indexOf('   if(status!==oldStatus&&old){', decisionStart);
    const auditEnd = src.indexOf('\n   out.push(result)', auditStart);
    if (auditStart < 0 || auditEnd < 0) throw new Error('Remediation workflow patch failed: automatic status history block not found');
    const audit = [
      "   if(status!==oldStatus&&old){",
      "    logAutomaticRemediationChange(result,oldStatus,status,autoReason||'The latest CVE advisory and inventory version were re-evaluated during the impact scan.');",
      "   }"
    ].join('\n');
    src = src.slice(0, auditStart) + audit + src.slice(auditEnd);

    const reopenOld = "reopenedAt:actionable&&oldStatus==='Verified Patched'?new Date().toISOString():(old?.reopenedAt||''),reopenReason:actionable&&oldStatus==='Verified Patched'?'Latest inventory version remains affected.':(old?.reopenReason||'')";
    const reopenNew = "reopenedAt:status==='Open'&&oldStatus==='Verified Patched'?new Date().toISOString():(old?.reopenedAt||''),reopenReason:status==='Open'&&oldStatus==='Verified Patched'?'Latest inventory version is affected again.':(old?.reopenReason||'')";
    src = mustReplace(src, reopenOld, reopenNew, 'reopen history fields');
    src = src.replace('/* patch-version-verification-v1 */', '/* patch-version-verification-v1 */\n/* remediation-rescan-state-v2 */');
  }

  // Give every signed-in account history only for findings visible to that account.
  const dataStart = src.indexOf("if(req.method==='GET'&&u.pathname==='/api/data'){");
  const dataEnd = src.indexOf("\n  if(req.method==='GET'&&u.pathname==='/api/notifications')", dataStart);
  if (dataStart < 0 || dataEnd < 0) throw new Error('Remediation workflow patch failed: data API route not found');
  const dataRoute = [
    "if(req.method==='GET'&&u.pathname==='/api/data'){",
    "const mine=visibleResults(a.user),visibleIds=new Set(mine.map(x=>x.id)),auditLog=(db.auditLog||[]).filter(x=>x.resultId&&visibleIds.has(x.resultId));",
    "const remediationSummary={total:mine.length,patched:mine.filter(x=>x.status==='Verified Patched').length,patchApplied:mine.filter(x=>x.status==='Patch Applied').length,validationPending:mine.filter(x=>x.status==='Validation Pending').length,open:mine.filter(x=>['Open','Acknowledged','In Progress'].includes(x.status||'Open')).length};",
    "return send(res,200,{...db,auditLog,remediationSummary,priorityRules:settings.priorityRules,products:db.products||[],results:mine,currentUser:cleanUser(a.user),teams,onPremInventory:a.user.role==='admin'?db.onPremInventory:db.onPremInventory.filter(x=>(a.user.teamIds||[]).includes(x.teamId)),notifications:assignedNotifications(a.user),notificationQueueCount:a.user.role==='admin'?(db.notificationQueue||[]).filter(x=>x.status==='Pending review').length:0});",
    "}"
  ].join('');
  src = src.slice(0, dataStart) + dataRoute + src.slice(dataEnd);
  fs.writeFileSync(file, src);
  console.log('Updated repeat-scan verification, reopening logic and role-scoped remediation history');
}

// Remove the redundant manual "Patched" status. "Patch Applied" is the team report;
// "Verified Patched" is assigned automatically only when the scan confirms it.
{
  const file = path.join(root, 'public/index.html');
  let html = fs.readFileSync(file, 'utf8');
  const oldStatuses = "const roles=['admin','analyst','viewer'],statuses=['Open','Acknowledged','In Progress','Patch Applied','Validation Pending','Patched','Verified Patched','Not Affected','Accepted risk','False positive','N/A'];";
  const newStatuses = "const roles=['admin','analyst','viewer'],statuses=['Open','Acknowledged','In Progress','Patch Applied','Validation Pending','Verified Patched','Not Affected','Accepted risk','False positive','N/A'];";
  html = mustReplace(html, oldStatuses, newStatuses, 'remove duplicate Patched status');

  html = mustReplace(html,
    "document.getElementById('nPatched').textContent=db.results.filter(x=>['Patched','Verified Patched'].includes(x.status)).length;",
    "document.getElementById('nPatched').textContent=Number(db.remediationSummary?.patched??db.results.filter(x=>x.status==='Verified Patched').length);",
    'verified patched dashboard KPI');
  html = mustReplace(html,
    "patched:dashRows.filter(x=>x.teamId===t.id&&['Patched','Verified Patched'].includes(x.status)).length",
    "patched:dashRows.filter(x=>x.teamId===t.id&&x.status==='Verified Patched').length",
    'team verified patch count');
  html = html.replace('<label>Patched</label><div class="metric green" id="nPatched">0</div>',
    '<label>Verified patched</label><div class="metric green" id="nPatched">0</div>');
  html = html.replace("['Team','Flagged findings','Open / in progress','Patched']",
    "['Team','Flagged findings','Open / in progress','Verified patched']");

  const inventoryMetric = '<div class="card"><label>Inventory items</label><div class="metric" id="nInv">0</div></div>';
  if (!html.includes('id="nPatchPending"')) {
    html = mustReplace(html, inventoryMetric,
      '<div class="card"><label>Awaiting verification</label><div class="metric orange" id="nPatchPending">0</div></div>' + inventoryMetric,
      'add awaiting verification dashboard KPI');
  }
  const invCount = "document.getElementById('nInv').textContent=db.inventory.length;";
  if (!html.includes("document.getElementById('nPatchPending').textContent")) {
    html = mustReplace(html, invCount,
      "document.getElementById('nPatchPending').textContent=Number((db.remediationSummary?.patchApplied||0)+(db.remediationSummary?.validationPending||0));" + invCount,
      'populate awaiting verification dashboard KPI');
  }

  // Show remediation and inventory-version history inside the existing finding details.
  const detailStart = html.indexOf('function showVulnerability(id){');
  const detailEnd = html.indexOf('\nfunction showNotifications()', detailStart);
  if (detailStart < 0 || detailEnd < 0) throw new Error('Remediation workflow patch failed: vulnerability details modal not found');
  const detailFunction = [
    'function showVulnerability(id){',
    ' const x=db.results.find(r=>r.id===id);if(!x)return;',
    " const refs=(x.references||[]).filter(r=>r.url);",
    " const link=(url,label)=>/^https?:\\/\\//i.test(url||'')?'<a href=\"'+esc(url)+'\" target=\"_blank\" rel=\"noopener noreferrer\">'+esc(label||url)+'</a>':'Not available';",
    " const refHtml=refs.length?refs.map(r=>'<div style=\"margin:7px 0\">'+link(r.url,r.name||r.url)+(r.tags?.length?' <span class=\"sub\">('+esc(r.tags.join(', '))+')</span>':'')+'</div>').join(''):'<p class=\"sub\">No additional reference URLs were supplied by the source record.</p>';",
    " const history=(db.auditLog||[]).filter(h=>h.resultId===x.id).sort((a,b)=>new Date(b.changedAt||0)-new Date(a.changedAt||0));",
    " const historyHtml=history.length?'<div class=\"remediation-history\">'+history.map(h=>'<article class=\"remediation-history-item\"><div class=\"history-head\"><b>'+esc(h.event||h.action||'Remediation update')+'</b><span>'+esc(h.changedAt?new Date(h.changedAt).toLocaleString():'')+'</span></div>'+(h.previousStatus||h.status?'<div><b>Status:</b> '+esc((h.previousStatus?h.previousStatus+' → ':'')+(h.status||'Updated'))+'</div>':'')+(h.previousVersion!==undefined||h.newVersion!==undefined?'<div><b>Inventory version:</b> '+esc(h.previousVersion||'Not recorded')+' → '+esc(h.newVersion||'Not recorded')+'</div>':'')+'<div><b>Updated by:</b> '+esc(h.changedBy||'System')+(h.teamName?' · '+esc(h.teamName):'')+'</div>'+(h.comment||h.reason?'<div class=\"sub\">'+esc(h.comment||h.reason)+'</div>':'')+'</article>').join('')+'</div>':'<p class=\"sub\">No remediation history has been recorded for this finding yet.</p>';",
    " const content='<div class=\"field\"><label>CVE</label><b>'+esc(x.cve||x.advisoryId||'—')+'</b></div><div class=\"field\"><label>Reported date / source</label><b>'+esc(x.publishedDate?new Date(x.publishedDate).toLocaleDateString():'Not available')+' · '+esc(x.source||'Unknown source')+'</b></div><div class=\"field\"><label>Severity / CVSS</label><b>'+esc(x.severity||'Not available')+' / '+esc(x.cvss??'Not available')+'</b></div><div class=\"field\"><label>Product / component</label><b>'+esc(x.product||'—')+' / '+esc(x.component||'—')+'</b></div><div class=\"field\"><label>Inventory version</label><b>'+esc(x.version||'Not provided')+'</b></div><div class=\"field\"><label>Team-reported patched version</label><b>'+esc(x.patchedVersion||'Not reported')+'</b></div><div class=\"field\"><label>Patch verification</label><b>'+esc(x.patchVerificationStatus||x.status||'Not submitted')+'</b></div><div class=\"field\"><label>Affected versions</label><b>'+esc(x.affected||'Not available')+'</b></div><div class=\"field\"><label>Fixed version</label><b>'+esc(x.fixed||'Not available')+'</b></div><div class=\"field\"><label>Exploitation status</label><b>'+esc(x.kev==='Yes'?'Listed in CISA KEV':'No KEV listing recorded')+'</b></div><div class=\"field\"><label>EPSS</label><b>'+esc(x.epss??'Not available')+' · Percentile '+esc(x.epssPercentile??'Not available')+'</b></div><div class=\"field\" style=\"grid-column:1/-1\"><label>Vulnerability description</label><div>'+esc(x.description||'Description not available in source record.')+'</div></div><div class=\"field\" style=\"grid-column:1/-1\"><label>Source and vendor references</label><div>'+link(x.url,'Primary vulnerability record')+'</div>'+refHtml+'</div><div class=\"field\" style=\"grid-column:1/-1\"><label>Latest CVE scan assessment</label><div>'+esc(x.versionCheck||'')+'</div><b>'+esc(x.verdict||'')+'</b></div><div class=\"field\" style=\"grid-column:1/-1\"><label>Remediation and inventory version history</label>'+historyHtml+'</div>';",
    " modal('Vulnerability details and remediation history',content,()=>closeModal());",
    '}'
  ].join('\n');
  html = html.slice(0, detailStart) + detailFunction + html.slice(detailEnd);

  if (!html.includes('remediation-history-styles')) {
    const css = '<style id="remediation-history-styles">.remediation-history{display:grid;gap:10px}.remediation-history-item{border:1px solid var(--line);border-radius:9px;padding:11px;display:grid;gap:5px;min-width:0}.history-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.history-head span{font-size:11px;color:var(--muted)}.remediation-history-item>div{overflow-wrap:anywhere}.remediation-history-item .sub{white-space:normal}</style>';
    html = html.replace('</head>', css + '</head>');
  }
  const scripts = html.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new vm.Script(code,{filename:'remediation-workflow-ui-'+index+'.js'}));
  fs.writeFileSync(file, html);
  console.log('Removed duplicate status and added dashboard counts and remediation history');
}

// Regression: unknown fixed-version metadata must still verify when the latest inventory
// version is explicitly outside the source's affected range; a later regression reopens it.
{
  const file = path.join(root, 'tests/smoke-test.js');
  let tests = fs.readFileSync(file, 'utf8');
  if (!tests.includes('remediation-rescan-state-v2-regression')) {
    const anchor = "assert.ok(!secondCveRows.some(x=>firstCveRows.some(y=>x.id===y.id)));";
    if (!tests.includes(anchor)) throw new Error('Remediation workflow patch failed: end of CVE regression test not found');
    const addition = [
      anchor,
      " // A source with an explicit affected range but no fixed-version field can still be validated by a fresh inventory scan.",
      " const noFixedCve='CVE-2026-50003',noFixedInventory={id:'asset-c-prod',productId:'product-c',product:'Platform C',component:'Chrome',version:'120.0.0',environment:'Production',teamId:team,spocId:spoc},noFixedAdvisory={id:'feed-no-fixed',advisoryId:noFixedCve,cve:noFixedCve,component:'Chrome',severity:'High',cvss:7.8,affected:'< 120.0.1',fixed:''};",
      " const rangeInventory=[...revertedInventory,noFixedInventory],rangeAdvisories=[...secondAdvisories,noFixedAdvisory];",
      " r=await post('/api/data',{inventory:rangeInventory,advisories:rangeAdvisories},token);assert.equal(r.status,200);",
      " r=await post('/api/scan',{},token);let rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.ok(rangeResult);assert.equal(rangeResult.verdict,'IMPACTED');",
      " r=await post('/api/result',{id:rangeResult.id,status:'Patch Applied',patchedVersion:'120.0.1',notes:'Chrome updated to 120.0.1'},token);assert.equal(r.status,200);",
      " let rangeData=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.equal(rangeData.inventory.find(x=>x.id==='asset-c-prod').version,'120.0.1');",
      " r=await post('/api/scan',{},token);rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.equal(rangeResult.verdict,'NOT AFFECTED');assert.equal(rangeResult.status,'Verified Patched','explicit affected-range exclusion should confirm the patch even when vendor fixed version is missing');",
      " r=await post('/api/scan',{},token);rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.equal(rangeResult.status,'Verified Patched','repeated impact scans must preserve the verified state');",
      " const regressedInventory=rangeInventory.map(x=>x.id==='asset-c-prod'?{...x,version:'120.0.0'}:x);",
      " r=await post('/api/data',{inventory:regressedInventory,advisories:rangeAdvisories},token);assert.equal(r.status,200);",
      " r=await post('/api/scan',{},token);rangeResult=(await r.json()).results.find(x=>x.cve===noFixedCve);assert.equal(rangeResult.verdict,'IMPACTED');assert.equal(rangeResult.status,'Open','a version that becomes affected again must reopen the finding');assert.ok(rangeResult.reopenedAt);",
      " let rangeAudit=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.ok(rangeAudit.auditLog.some(x=>x.resultId===rangeResult.id&&x.status==='Verified Patched'));assert.ok(rangeAudit.auditLog.some(x=>x.resultId===rangeResult.id&&x.status==='Open'));",
      " assert.equal(rangeAudit.remediationSummary.patched,0,'patched dashboard totals must count only currently verified findings');",
      " // remediation-rescan-state-v2-regression"
    ].join('\n');
    tests = tests.replace(anchor, addition);
    fs.writeFileSync(file, tests);
    console.log('Added regression coverage for missing fixed-version metadata, repeated scans and reopening');
  }
}

// Version bump.
{
  const file = path.join(root, 'package.json');
  if (fs.existsSync(file)) {
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    pkg.version = '4.8.6';
    fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + '\n');
  }
}
