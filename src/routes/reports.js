'use strict';


function buildTeamInventoryReportPayload(db, user, requestedTeamId = "") {
  const role = String(user?.role || "").toLowerCase();
  const elevated = role === "admin" || role === "superadmin";
  const userTeamIds = Array.isArray(user?.teamIds) ? user.teamIds.map(String) : [];
  const allowedTeamIds = elevated
    ? (db.teams || []).map(team => String(team.id))
    : userTeamIds;
  const selectedTeamIds = requestedTeamId && elevated
    ? allowedTeamIds.filter(id => id === String(requestedTeamId))
    : allowedTeamIds;
  const selected = new Set(selectedTeamIds);
  const teams = (db.teams || []).filter(team => selected.has(String(team.id)));
  const inventory = [
    ...(Array.isArray(db.inventory) ? db.inventory : []),
    ...(Array.isArray(db.onPremInventory) ? db.onPremInventory : [])
  ].filter(item => selected.has(String(item.teamId || "")));
  const productIds = new Set(inventory.map(item => String(item.productId || item.productMasterId || "")).filter(Boolean));
  const productNames = new Set(inventory.map(item => String(item.product || "").trim().toLowerCase()).filter(Boolean));
  const products = (Array.isArray(db.products) ? db.products : []).filter(product =>
    selected.has(String(product.teamId || "")) ||
    productIds.has(String(product.id || "")) ||
    productNames.has(String(product.name || "").trim().toLowerCase())
  );
  return {
    generatedAt: new Date().toISOString(),
    scope: "team-inventory-only",
    teams,
    inventory,
    products
  };
}

function buildReportsPayload(db, snapshotWarning) {
  const results = (db.results || []).filter(row => {
    const status = String(row.status || '').trim().toLowerCase();
    const verdict = String(row.verdict || '').trim().toLowerCase();
    if (status === 'verified patched') return true;
    if (['not affected', 'accepted risk', 'false positive', 'n/a', 'closed'].includes(status)) return false;
    return verdict === 'impacted' || ['open', 'acknowledged', 'in progress', 'patch applied', 'validation pending'].includes(status);
  });

  return {
    generatedAt: new Date().toISOString(),
    snapshotWarning,
    snapshots: (db.reportSnapshots || []).slice().sort((x, y) => String(x.date).localeCompare(String(y.date))),
    results,
    advisories: db.advisories || [],
    inventory: db.inventory || [],
    onPremInventory: db.onPremInventory || [],
    products: db.products || [],
    teams: db.teams || [],
    sbomDocuments: db.sbomDocuments || [],
    auditLog: db.auditLog || []
  };
}

async function handleReportsRoute({ req, res, u, a, requireRole, recordReportSnapshot, db, send }) {
  if (req.method !== 'GET' || !['/api/reports/data', '/api/reports/team-data'].includes(u.pathname)) return false;
  if (u.pathname === '/api/reports/team-data') {
    if (!requireRole(a, res, ['admin', 'analyst', 'viewer'])) return true;
    const requestedTeamId = String(u.searchParams?.get('teamId') || '');
    send(res, 200, buildTeamInventoryReportPayload(db, a.user, requestedTeamId));
    return true;
  }
  if (!requireRole(a, res, ['admin'])) return true;

  let snapshotWarning = '';
  try {
    recordReportSnapshot();
  } catch (error) {
    snapshotWarning = String(error.message || error);
    console.error('Reports snapshot warning:', snapshotWarning);
  }
  send(res, 200, buildReportsPayload(db, snapshotWarning));
  return true;
}

module.exports = { buildReportsPayload, buildTeamInventoryReportPayload, handleReportsRoute };
