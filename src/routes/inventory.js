'use strict';

function handleInventoryTemplateRoute({ req, res, u, download, csvBuffer }) {
  if (req.method !== 'GET' || u.pathname !== '/api/inventory-template') return false;
  const rows = [{ Component: 'nginx', Version: '1.24.0', UsedFor: 'Web server', Environment: 'Production' }];
  download(res, 'product-inventory-template.csv', csvBuffer(rows), 'text/csv; charset=utf-8');
  return true;
}

function handleInventoryStatusRoutes({ req, res, u, send, impactScanStatusSnapshot }) {
  if (req.method === 'GET' && (u.pathname === '/api/scan/status' || u.pathname === '/api/inventory-upload/status')) {
    send(res, 200, impactScanStatusSnapshot());
    return true;
  }
  return false;
}

module.exports = { handleInventoryTemplateRoute, handleInventoryStatusRoutes };
