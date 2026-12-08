'use strict';

const { parseSbomDocument, summarizeAttackSurface, extractAttackTechniques } = require('../services/sbom');

async function handleSbomRoutes(context = {}) {
  const { req, res, u, a, body, send, requireRole, db, teams, userTeamSet, isCrossTeamUser, crypto, persistInventoryAndQueueImpact, saveDb, teamScopedResults } = context;
  if (!u?.pathname?.startsWith('/api/sbom') && !u?.pathname?.startsWith('/api/attack-surface') && !u?.pathname?.startsWith('/api/mitre')) return false;
  if (!requireRole(a, res, ['admin', 'analyst'])) return true;
  const user = a.user;
  const elevated = isCrossTeamUser(user);
  const allowedTeams = userTeamSet(user);

  if (req.method === 'POST' && u.pathname === '/api/sbom/preview') {
    const values = await body(req);
    try {
      const parsed = parseSbomDocument(values.document);
      send(res, 200, {
        ok: true, format: parsed.format, metadata: parsed.metadata,
        sourceComponentCount: parsed.sourceComponentCount,
        uniqueComponentCount: parsed.uniqueComponentCount,
        components: parsed.components.slice(0, 100)
      });
    } catch (error) {
      send(res, 400, { error: error.message || 'SBOM could not be parsed.' });
    }
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/sbom/import') {
    const values = await body(req);
    const productId = String(values.productId || '');
    const productRecord = (db.products || []).find(item => String(item.id) === productId);
    const product = String(productRecord?.name || values.product || '').trim().slice(0, 200);
    const teamId = String(values.teamId || '');
    const scope = values.scope === 'onprem' ? 'onprem' : 'product';
    const environment = String(values.environment || 'Production').trim().slice(0, 80);
    if (!product) { send(res, 400, { error: 'Select a valid product.' }); return true; }
    if (productId && (!productRecord || String(productRecord.teamId || '') !== String(values.teamId || ''))) { send(res, 400, { error: 'The selected product and team do not match.' }); return true; }
    if (!teamId || !teams.some(team => String(team.id) === teamId)) { send(res, 400, { error: 'Select a valid team for this SBOM.' }); return true; }
    if (!elevated && !allowedTeams.has(teamId)) { send(res, 403, { error: 'You can only import an SBOM for your assigned team.' }); return true; }
    let parsed;
    try { parsed = parseSbomDocument(values.document); }
    catch (error) { send(res, 400, { error: error.message || 'SBOM could not be parsed.' }); return true; }

    const target = scope === 'onprem' ? (db.onPremInventory = Array.isArray(db.onPremInventory) ? db.onPremInventory : []) : (db.inventory = Array.isArray(db.inventory) ? db.inventory : []);
    const identity = row => [row.productId || row.product, row.component, row.version, row.teamId].map(value => String(value || '').trim().toLowerCase()).join('|');
    const existing = new Set(target.map(identity));
    const sbomId = crypto.randomUUID();
    const imported = [], duplicates = [];
    for (const component of parsed.components) {
      const row = {
        id: crypto.randomUUID(), productId: productId || '', product, component: component.component, version: component.version,
        componentVendor: component.componentVendor, componentAliases: component.componentAliases,
        purl: component.purl, cpe: component.cpe, hashes: component.hashes || [], environment, teamId,
        scope: scope === 'onprem' ? 'onprem' : 'product',
        sbomId, sbomFormat: parsed.format, sbomType: component.sbomType,
        licenses: component.licenses,
        assetCriticality: component.assetCriticality,
        internetFacing: component.internetFacing,
        inventorySource: 'SBOM import', importedAt: new Date().toISOString()
      };
      const key = identity(row);
      if (existing.has(key)) { duplicates.push(component.component + (component.version ? '@' + component.version : '')); continue; }
      existing.add(key); imported.push(row);
    }
    db.sbomDocuments = Array.isArray(db.sbomDocuments) ? db.sbomDocuments : [];
    const documentRecord = {
      id: sbomId, format: parsed.format, name: parsed.metadata.name || product,
      specVersion: parsed.metadata.specVersion, fingerprint: parsed.fingerprint,
      sourceComponentCount: parsed.sourceComponentCount, uniqueComponentCount: parsed.uniqueComponentCount,
      importedCount: imported.length, duplicateCount: duplicates.length, product, teamId, scope,
      componentsWithHashes: parsed.components.filter(component => component.hashes?.length).length,
      hashCount: parsed.components.reduce((sum, component) => sum + (component.hashes?.length || 0), 0),
      importedBy: user.id, importedAt: new Date().toISOString()
    };
    db.sbomDocuments.unshift(documentRecord);
    db.sbomDocuments = db.sbomDocuments.slice(0, 500);
    let jobs = [];
    if (imported.length) {
      target.push(...imported);
      jobs = await persistInventoryAndQueueImpact(imported, 'sbom-import');
    }
    else saveDb();
    db.auditLog = Array.isArray(db.auditLog) ? db.auditLog : [];
    db.auditLog.unshift({
      id: crypto.randomUUID(), event: 'SBOM imported', action: 'SBOM imported',
      actorId: user.id, actor: user.displayName || user.username || user.email,
      product, teamId, details: parsed.format + ': ' + imported.length + ' components added, ' + duplicates.length + ' duplicates skipped',
      createdAt: new Date().toISOString()
    });
    saveDb();
    send(res, 201, {
      ok: true, sbom: documentRecord, imported: imported.length,
      duplicatesSkipped: duplicates.length, duplicateComponents: duplicates.slice(0, 100),
      analysisQueued: jobs.length > 0, analysisJobs: jobs
    });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/sbom/documents') {
    const docs = Array.isArray(db.sbomDocuments) ? db.sbomDocuments : [];
    send(res, 200, { items: docs.filter(item => elevated || allowedTeams.has(String(item.teamId || ''))).slice(0, 200) });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/attack-surface/summary') {
    const inventory = [...(db.inventory || []), ...(db.onPremInventory || [])]
      .filter(item => elevated || allowedTeams.has(String(item.teamId || '')));
    send(res, 200, summarizeAttackSurface(inventory));
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/mitre/coverage') {
    const findings = typeof teamScopedResults === 'function' ? (teamScopedResults(user) || []) : [];
    const advisories = Array.isArray(db.advisories) ? db.advisories : [];
    const techniques = extractAttackTechniques([...advisories, ...findings]);
    send(res, 200, { techniques, mappedRecords: techniques.reduce((sum, item) => sum + item.count, 0), unmappedFindings: findings.filter(row => !row.attackTechniques && !row.mitreAttack && !row.mitreTechniques && !row.attackTechnique).length });
    return true;
  }
  send(res, 404, { error: 'SBOM or security coverage endpoint not found.' });
  return true;
}

module.exports = { handleSbomRoutes };
