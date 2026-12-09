'use strict';

function handleInventoryTemplateRoute({ req, res, u, download, csvBuffer }) {
  if (req.method !== 'GET' || u.pathname !== '/api/inventory-template') return false;
  const rows = [{ Component: 'nginx', Version: '1.24.0', UsedFor: 'Web server', Environment: 'Production', Deployment: 'SaaS' }];
  download(res, 'product-inventory-template.csv', csvBuffer(rows), 'text/csv; charset=utf-8');
  return true;
}

function buildInventoryImpactRefreshPayload({ snapshot, db, user, teamScopedResults, isCrossTeamUser, userTeamSet, norm }) {
  const components = new Set((snapshot?.components || []).map(norm).filter(Boolean));
  const product = norm(snapshot?.product || '');
  const canSeeInventory = item => isCrossTeamUser(user) || userTeamSet(user).has(String(item.teamId || ''));
  const inventory = !product || !components.size ? [] : (db.inventory || []).filter(item =>
    canSeeInventory(item) && norm(item.product) === product && components.has(norm(item.component))
  );
  const scopedResults = teamScopedResults(user) || [];
  const results = !product || !components.size ? [] : scopedResults.filter(row =>
    norm(row.product) === product &&
    [row.matched, row.component].some(value => components.has(norm(value)))
  );
  return {
    ok: true,
    jobId: snapshot?.jobId || null,
    status: snapshot?.status || 'Idle',
    updatedAt: db.updatedAt || null,
    product: snapshot?.product || '',
    components: [...components],
    inventory,
    results,
    remediationSummary: {
      total: scopedResults.length,
      patched: scopedResults.filter(row => row.status === 'Verified Patched').length,
      patchApplied: scopedResults.filter(row => row.status === 'Patch Applied').length,
      validationPending: scopedResults.filter(row => row.status === 'Validation Pending').length,
      open: scopedResults.filter(row => ['Open', 'Acknowledged', 'In Progress'].includes(row.status || 'Open')).length
    }
  };
}

function redactImpactScanStatus(snapshot, user) {
  if (['admin', 'superadmin'].includes(String(user?.role || '').toLowerCase())) return snapshot;
  const {
    components, pendingComponents, product, pendingProduct,
    imported, pendingImported, source, lastError, ...visible
  } = snapshot || {};
  return {
    ...visible,
    lastError: lastError ? 'Impact analysis reported an error. Contact an administrator for details.' : ''
  };
}

function handleInventoryStatusRoutes({ req, res, u, a, send, impactScanStatusSnapshot }) {
  if (req.method === 'GET' && (u.pathname === '/api/scan/status' || u.pathname === '/api/inventory-upload/status')) {
    send(res, 200, redactImpactScanStatus(impactScanStatusSnapshot(), a?.user));
    return true;
  }
  return false;
}

module.exports = { handleInventoryTemplateRoute, handleInventoryStatusRoutes, redactImpactScanStatus, buildInventoryImpactRefreshPayload };
