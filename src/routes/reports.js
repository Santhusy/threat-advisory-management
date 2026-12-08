'use strict';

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
  if (req.method !== 'GET' || u.pathname !== '/api/reports/data') return false;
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

module.exports = { buildReportsPayload, handleReportsRoute };
