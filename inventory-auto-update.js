'use strict';
const fs = require('node:fs');
const path = require('node:path');
const root = process.cwd();

function requireReplace(source, before, after, label) {
  if (!source.includes(before)) throw new Error('Inventory auto-update patch failed: ' + label);
  return source.replace(before, after);
}

// Update the exact Product Inventory row that was reported as patched in Impact Results.
{
  const file = path.join(root, 'server.js');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('inventory-version-auto-update-v1')) {
    const routeStart = src.indexOf("if(req.method==='POST'&&u.pathname==='/api/result'){");
    const routeEnd = src.indexOf('\n', routeStart);
    if (routeStart < 0 || routeEnd < 0) throw new Error('Inventory auto-update patch failed: remediation API route not found');
    let route = src.slice(routeStart, routeEnd);
    const saveAnchor = 'saveDb();const persisted=read(DB,null);';
    if (!route.includes(saveAnchor)) throw new Error('Inventory auto-update patch failed: persisted remediation save marker not found');
    const update = [
      "/* inventory-version-auto-update-v1 */",
      "const inventoryReportVersion=String(r.patchedVersion||'').trim();",
      "if(['Patch Applied','Patched','Validation Pending'].includes(r.status)&&inventoryReportVersion){",
      " const inventoryRows=r.scope==='onprem'?(db.onPremInventory||[]):(db.inventory||[]);",
      " const expectedProductId=String(r.productId||'');",
      " const expectedComponent=norm(r.matched||r.component);",
      " const expectedEnvironment=norm(r.environment||'unspecified');",
      " const matchesInventoryIdentity=(item)=>{",
      "  const master=(db.products||[]).find(p=>String(p.id||'')===String(item.productId||item.productMasterId||'')||norm(p.name)===norm(item.product));",
      "  const itemProductId=String(item.productId||item.productMasterId||master?.id||'');",
      "  const productMatches=expectedProductId?itemProductId===expectedProductId:norm(item.product)===norm(r.product);",
      "  const componentMatches=(!!r.componentId&&String(item.componentId||'')===String(r.componentId))||norm(item.component)===expectedComponent;",
      "  return productMatches&&componentMatches&&norm(item.environment||'unspecified')===expectedEnvironment;",
      " };",
      " let inventoryTarget=inventoryRows.find(item=>String(item.id||'')===String(r.inventoryItemId||'')&&matchesInventoryIdentity(item));",
      " if(!inventoryTarget){",
      "  const inventoryCandidates=inventoryRows.filter(matchesInventoryIdentity);",
      "  if(inventoryCandidates.length!==1)return send(res,409,{error:inventoryCandidates.length?'Multiple Product Inventory records match this product, component and environment. Please correct the inventory mapping before reporting the patch.':'The matching Product Inventory record could not be found. Refresh the Impact Results scan and try again.'});",
      "  inventoryTarget=inventoryCandidates[0];",
      " }",
      " const previousInventoryVersion=String(inventoryTarget.version||'').trim();",
      " const inventoryVersionUpdateAt=new Date().toISOString();",
      " if(previousInventoryVersion!==inventoryReportVersion){",
      "  inventoryTarget.versionHistory=Array.isArray(inventoryTarget.versionHistory)?inventoryTarget.versionHistory:[];",
      "  inventoryTarget.versionHistory.push({previousVersion:previousInventoryVersion,newVersion:inventoryReportVersion,updatedAt:inventoryVersionUpdateAt,reportedBy:r.patchReportedBy||'',teamId:r.teamId||'',resultId:r.id,source:'Impact Results patch report'});",
      "  inventoryTarget.versionHistory=inventoryTarget.versionHistory.slice(-50);",
      "  inventoryTarget.previousVersion=previousInventoryVersion;",
      "  inventoryTarget.version=inventoryReportVersion;",
      "  inventoryTarget.versionUpdatedAt=inventoryVersionUpdateAt;",
      "  inventoryTarget.versionUpdatedBy=r.patchReportedBy||'Assigned owning team';",
      "  inventoryTarget.versionUpdatedByTeamId=r.teamId||'';",
      "  inventoryTarget.versionUpdateSource='Impact Results patch report';",
      "  db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];",
      "  db.auditLog.unshift({id:crypto.randomUUID(),event:'Product Inventory version updated',action:'Version Updated',resultId:r.id,cve:r.cve||r.advisoryId||'',product:inventoryTarget.product||r.product||'',component:inventoryTarget.component||r.matched||r.component||'',environment:inventoryTarget.environment||r.environment||'unspecified',teamId:r.teamId||'',teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',previousVersion:previousInventoryVersion,newVersion:inventoryReportVersion,changedBy:r.patchReportedBy||'Assigned owning team',changedAt:inventoryVersionUpdateAt,source:'Impact Results patch report'});",
      "  db.auditLog=db.auditLog.slice(0,5000);",
      " }",
      " r.inventoryPreviousVersion=previousInventoryVersion;",
      " r.inventoryVersion=inventoryReportVersion;",
      " r.inventoryVersionUpdatedAt=inventoryTarget.versionUpdatedAt||inventoryVersionUpdateAt;",
      "}"
    ].join('\n') + '\n';
    route = route.replace(saveAnchor, update + saveAnchor);
    src = src.slice(0, routeStart) + route + src.slice(routeEnd);
    fs.writeFileSync(file, src);
    console.log('Enabled product/component/environment-scoped Product Inventory version updates and history');
  }
}

// Regression coverage: only the matching inventory entry changes, with a version history record.
{
  const file = path.join(root, 'tests/smoke-test.js');
  let tests = fs.readFileSync(file, 'utf8');
  if (!tests.includes('inventory-version-auto-update-regression-v1')) {
    const pendingOld = "let pendingPatch=cveResults.find(x=>x.id===prodFinding.id);assert.equal(pendingPatch.status,'Patch Applied');assert.equal(pendingPatch.patchedVersion,'3.0.3');";
    const pendingNew = "/* inventory-version-auto-update-regression-v1 */\nlet pendingPatch=cveResults.find(x=>x.id===prodFinding.id);assert.equal(pendingPatch.status,'Verified Patched','the reported version is reflected in inventory and can be verified against the fixed version');assert.equal(pendingPatch.patchedVersion,'3.0.3');";
    tests = requireReplace(tests, pendingOld, pendingNew, 'expected post-report scan status');
    const blockStart = tests.indexOf("const fixedInventory=cveInventory.map");
    const oldVerified = "const verified=cveResults.find(x=>x.id===prodFinding.id);assert.equal(verified.status,'Verified Patched');assert.equal(verified.version,'3.0.3');assert.equal(verified.verifiedVersion,'3.0.3');assert.equal(verified.patchedVersion,'3.0.3');assert.ok(verified.verifiedAt);";
    const verifiedStart = tests.indexOf(oldVerified, blockStart);
    if (blockStart < 0 || verifiedStart < 0) throw new Error('Inventory auto-update patch failed: patch verification test block not found');
    const replaceEnd = verifiedStart + oldVerified.length;
    const replacement = [
      "const inventoryAfterPatch=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();",
      "const patchedInventoryItem=inventoryAfterPatch.inventory.find(x=>x.id==='asset-a-prod');assert.ok(patchedInventoryItem,'matching Product A production inventory row must exist');assert.equal(patchedInventoryItem.version,'3.0.3','reported patch version must update Product Inventory automatically');",
      "const lastVersionChange=patchedInventoryItem.versionHistory[patchedInventoryItem.versionHistory.length-1];assert.equal(lastVersionChange.previousVersion,'3.0.1');assert.equal(lastVersionChange.newVersion,'3.0.3');assert.equal(lastVersionChange.resultId,prodFinding.id);",
      "assert.equal(inventoryAfterPatch.inventory.find(x=>x.id==='asset-b-prod').version,'3.0.1','same component in another product must not be changed');",
      "assert.equal(inventoryAfterPatch.inventory.find(x=>x.id==='asset-a-stage').version,'3.0.1','same component in another environment must not be changed');",
      "assert.ok(inventoryAfterPatch.auditLog.some(x=>x.resultId===prodFinding.id&&x.event==='Product Inventory version updated'&&x.previousVersion==='3.0.1'&&x.newVersion==='3.0.3'));",
      "const fixedInventory=cveInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.2'}:x);",
      "r=await post('/api/data',{inventory:fixedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);",
      "r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);",
      "const versionMismatch=cveResults.find(x=>x.id===prodFinding.id);assert.equal(versionMismatch.status,'Validation Pending','inventory must reach the team-reported patched version');",
      "const confirmedInventory=fixedInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.3'}:x);",
      "r=await post('/api/data',{inventory:confirmedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);",
      "r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);",
      oldVerified,
    ].join('\n');
    tests = tests.slice(0, blockStart) + replacement + tests.slice(replaceEnd);
    fs.writeFileSync(file, tests);
    console.log('Added regression tests for scoped inventory updates, unchanged sibling assets and version history');
  }
}

// Make the save confirmation explicit while keeping the existing test-visible success text.
{
  const file = path.join(root, 'public/index.html');
  let html = fs.readFileSync(file, 'utf8');
  const oldToast = "if(window.showToast)window.showToast('Remediation status and notes saved successfully. Inventory verification will confirm the patch.','success');";
  const newToast = "const inventoryNotice=response.result&&response.result.inventoryVersion?' Product Inventory updated to version '+response.result.inventoryVersion+'.':'';if(window.showToast)window.showToast('Remediation status and notes saved successfully.'+inventoryNotice,'success');";
  if (html.includes(oldToast)) html = html.replace(oldToast, newToast);
  else if (!html.includes('Product Inventory updated to version')) throw new Error('Inventory auto-update patch failed: remediation success message not found');
  const scripts = html.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new (require('node:vm').Script)(code,{filename:'inventory-auto-update-ui-'+index+'.js'}));
  fs.writeFileSync(file, html);
  console.log('Updated remediation confirmation and validated inline JavaScript');
}

// Version bump.
{
  const file = path.join(root, 'package.json');
  if (fs.existsSync(file)) {
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    pkg.version = '4.8.5';
    fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + '\n');
  }
}
