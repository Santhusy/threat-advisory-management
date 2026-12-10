'use strict';

function buildReportsPayload(db, snapshotWarning, user) {
  const elevated = ['admin', 'superadmin'].includes(String(user?.role || '').toLowerCase());
  const allowedTeams = new Set((user?.teamIds || []).map(value => String(value)));
  const owns = row => !!row && allowedTeams.has(String(row.teamId || ''));
  const allInventory = (db.inventory || []);
  const allOnPremInventory = (db.onPremInventory || []);
  const inventory = allInventory.concat(allOnPremInventory);
  const inventoryById = new Map(inventory.map(item => [String(item.id || ''), item]).filter(([id]) => id));
  const norm = value => String(value || '').trim().toLowerCase();
  const productRecords = db.products || [];
  const productsById = new Map(productRecords.map(product => [String(product.id || ''), product]).filter(([id]) => id));
  const productsByName = new Map(productRecords.map(product => [norm(product.name), product]).filter(([name]) => name));
  const matchInventory = row => {
    const id = String(row.inventoryItemId || row.inventoryId || row.inventoryComponentId || '').trim();
    if (id && inventoryById.has(id)) return inventoryById.get(id);
    // "matched" is the inventory component name; "component" may be the advisory's name.
    const component = norm(row.matched || row.component || row.componentName);
    if (!component) return null;
    const productId = String(row.productId || row.productMasterId || '').trim();
    const product = norm(row.product);
    let candidates = inventory.filter(item => norm(item.component) === component &&
      (!productId || [item.productId, item.productMasterId].some(value => String(value || '') === productId)) &&
      (!product || norm(item.product) === product));
    if (row.teamId) {
      const teamCandidates = candidates.filter(item => String(item.teamId || '') === String(row.teamId));
      if (teamCandidates.length) candidates = teamCandidates;
    }
    return candidates.length === 1 ? candidates[0] : null;
  };
  const teamsById = new Map((db.teams || []).map(team => [String(team.id || ''), team]));
  const normalizedResults = (db.results || []).map(row => {
    const inventoryItem = matchInventory(row);
    const productId = String(row.productId || row.productMasterId || inventoryItem?.productId || inventoryItem?.productMasterId || '');
    const productRecord = (productId && productsById.get(productId)) || productsByName.get(norm(row.product || inventoryItem?.product));
    // Resolve ownership from the actual inventory record first, then its product master.
    const teamId = String(inventoryItem?.teamId || row.teamId || productRecord?.teamId || '');
    const team = teamsById.get(teamId);
    return {
      ...row,
      inventoryItemId: row.inventoryItemId || inventoryItem?.id || '',
      product: row.product || inventoryItem?.product || productRecord?.name || '',
      productId: productId || productRecord?.id || '',
      component: inventoryItem?.component || row.matched || row.component || row.componentName || '',
      teamId,
      teamName: team?.name || team?.displayName || team?.teamName || row.teamName || ''
    };
  });
  const results = normalizedResults.filter(row => {
    if (!elevated && !owns(row)) return false;
    const status = String(row.status || '').trim().toLowerCase();
    const verdict = String(row.verdict || '').trim().toLowerCase();
    if (status === 'verified patched') return true;
    if (['not affected', 'accepted risk', 'false positive', 'n/a', 'closed'].includes(status)) return false;
    return verdict === 'impacted' || ['open', 'acknowledged', 'in progress', 'patch applied', 'patched', 'validation pending'].includes(status);
  }).map(row => row.status === 'Patched' ? { ...row, status: 'Patch Applied' } : row);

  const scopedInventory = inventory.filter(row => elevated || owns(row));
  const productIds = new Set(scopedInventory.flatMap(row => [row.productId, row.productMasterId].filter(Boolean).map(String)));
  const products = (db.products || []).filter(row => elevated ||
    owns(row) || productIds.has(String(row.id || '')));
  const cves = new Set(results.map(row => String(row.cve || row.advisoryId || '').trim().toUpperCase()).filter(Boolean));
  const components = new Set(scopedInventory.map(row => String(row.component || '').trim().toLowerCase()).filter(Boolean));
  const advisories = (db.advisories || []).filter(row => {
    if (elevated) return true;
    const cve = String(row.cve || row.advisoryId || row.id || '').trim().toUpperCase();
    const component = String(row.component || '').trim().toLowerCase();
    return (cve && cves.has(cve)) || (component && components.has(component));
  });
  const resultIds = new Set(results.map(row => String(row.id || '')));
  const auditLog = (db.auditLog || []).filter(row => elevated || owns(row) || resultIds.has(String(row.resultId || '')));
  const teams = (db.teams || []).filter(team => elevated || allowedTeams.has(String(team.id || '')));

  return {
    generatedAt: new Date().toISOString(),
    snapshotWarning,
    scope: elevated ? 'organization' : 'team',
    teamIds: elevated ? [] : [...allowedTeams],
    snapshots: elevated ? (db.reportSnapshots || []).slice().sort((x, y) => String(x.date).localeCompare(String(y.date))) : [],
    results,
    advisories,
    inventory: allInventory.filter(row => elevated || owns(row)),
    onPremInventory: allOnPremInventory.filter(row => elevated || owns(row)),
    products,
    teams,
    sbomDocuments: (db.sbomDocuments || []).filter(row => elevated || owns(row)),
    auditLog
  };
}

async function handleReportsRoute({ req, res, u, a, requireRole, recordReportSnapshot, db, send }) {
  if (req.method !== 'POST' || u.pathname !== '/api/reports/generate') return false;
  if (!requireRole(a, res, ['admin', 'superadmin', 'analyst', 'viewer'])) return true;

  const elevated = ['admin', 'superadmin'].includes(String(a.user?.role || '').toLowerCase());
  let snapshotWarning = '';
  if (elevated) {
    try {
      recordReportSnapshot();
    } catch (error) {
      snapshotWarning = String(error.message || error);
      console.error('Reports snapshot warning:', snapshotWarning);
    }
  }
  send(res, 200, buildReportsPayload(db, snapshotWarning, a.user));
  return true;
}

module.exports = { buildReportsPayload, handleReportsRoute };
