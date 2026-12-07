'use strict';

function handleInventoryTemplateRoute({ req, res, u, download, csvBuffer }) {
  if (req.method !== 'GET' || u.pathname !== '/api/inventory-template') return false;
  const rows = [{ Component: 'nginx', Version: '1.24.0', UsedFor: 'Web server', Environment: 'Production' }];
  download(res, 'product-inventory-template.csv', csvBuffer(rows), 'text/csv; charset=utf-8');
  return true;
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

module.exports = { handleInventoryTemplateRoute, handleInventoryStatusRoutes, redactImpactScanStatus };
