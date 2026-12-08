'use strict';

const { readFrontendSource, readRouteSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const { createReportingService } = require('../src/services/reporting');

const frontend = readFrontendSource();
const server = readServerSource();
const reportsRoute = readRouteSource('reports.js');
const reportingService = readServiceSource('reporting.js');

test('Admin Reports remain elevated while team users receive a dedicated scoped report module', () => {
  const app = frontend.slice(frontend.indexOf('const NAV_ITEMS'), frontend.indexOf('const EMPTY_SUMMARY'));
  assert.ok(app.includes('id: "reports"'));
  assert.match(app, /\{ id: \"reports\", label: \"Reports\", icon: \"▥\" \}/);
  assert.ok(frontend.includes('function ReportsPage({ user })'));
  assert.ok(reportsRoute.includes("u.pathname !== '/api/reports/data'"));
  assert.ok(reportsRoute.includes("requireRole(a, res, ['admin'])"));
  assert.ok(reportsRoute.includes("'/api/reports/team-data'"));
  assert.ok(reportsRoute.includes('buildTeamInventoryReportPayload'));
  assert.ok(frontend.includes('function TeamReportsPage({ user })'));
  assert.ok(frontend.includes('case \"reports\": return admin ? <ReportsPage user={user} /> : <TeamReportsPage user={user} />;'));
  assert.ok(server.includes('handleReportsRoute'));
});

test('React Reports includes security posture and inventory health metrics', () => {
  const start = frontend.indexOf('function ReportsPage({ user })');
  const end = frontend.indexOf('\nfunction AdministrationPage', start);
  const reports = frontend.slice(start, end);
  for (const marker of [
    'Security Posture', 'Inventory Health', 'Total findings',
    'Verified patched findings', 'CISA KEV', 'High EPSS', 'Data completeness',
    'Potential duplicates', 'Missing inventory information', 'Component support lifecycle', 'EOL passed', 'EOL due ≤90d', 'Missing CPE/PURL',
    'End of support passed', 'Support due within 90 days', 'Lifecycle date missing', 'Missing CPE / PURL',
    'Not updated in 90 days', 'Finding age profile', 'Download CSV', 'Export Excel', 'Print / Save PDF'
  ]) assert.ok(reports.includes(marker), 'Missing report content: ' + marker);
  assert.ok(reportingService.includes('reportsMetricSnapshot'));
  assert.ok(reportingService.includes('missingInventoryFields'));
  assert.ok(reportingService.includes('staleInventory'));
  assert.ok(reportingService.includes('inventoryWithoutUpdateDate'));
  assert.equal(frontend.includes('SBOM inventory coverage'), false);
  assert.equal(frontend.includes('SBOM-covered components'), false);
});

test('Vulnerability trends support monthly, quarterly, yearly and custom date ranges', () => {
  const start = frontend.indexOf('function ReportsPage({ user })');
  const end = frontend.indexOf('\nfunction AdministrationPage', start);
  const reports = frontend.slice(start, end);
  for (const marker of [
    'Monthly', 'Quarterly', 'Yearly', 'Custom date range',
    'Last 12 months', 'Period-wise trend details',
    'postureHistory', 'inventoryHistory', 'Identified vs. verified patched'
  ]) assert.ok(reports.includes(marker), 'Missing trend feature: ' + marker);
});

test('Historical backlog uses daily snapshots and never fabricates older periods', () => {
  assert.ok(reportingService.includes('db.reportSnapshots'));
  assert.ok(reportingService.includes('configureDailyReportSnapshots'));
  assert.ok(reportsRoute.includes('snapshotWarning'));
  assert.ok(reportsRoute.includes('Reports snapshot warning:'));
  assert.ok(reportingService.includes('60*60*1000'));
});

test('Reports exports CSV and Excel and supports print-to-PDF', () => {
  const start = frontend.indexOf('function ReportsPage({ user })');
  const end = frontend.indexOf('\nfunction AdministrationPage', start);
  const reports = frontend.slice(start, end);
  for (const marker of ['Download CSV', 'Export Excel', 'Print / Save PDF', 'application/vnd.ms-excel', 'text/csv;charset=utf-8', 'window.print()']) {
    assert.ok(reports.includes(marker), 'Missing report export: ' + marker);
  }
});

test('Reports are read-only and the API authenticates before dispatch', () => {
  const auth = server.indexOf('const a=await requireAuth(req,res);if(!a)return;');
  const endpoint = server.indexOf('handleReportsRoute({req,res,u,a,requireRole,recordReportSnapshot,db,send})');
  assert.ok(auth >= 0 && endpoint > auth);
  assert.ok(reportsRoute.includes("requireRole(a, res, ['admin'])"));
  assert.ok(frontend.includes('api("/api/reports/data")'));
  assert.ok(reportsRoute.includes("req.method !== 'GET'"));
  assert.ok(!frontend.includes('saveReport'));
});

test('report snapshot calculation handles populated CVE, severity, EPSS and inventory records', () => {
  const db = {
    advisories: [
      { cve: 'CVE-2026-10001', severity: 'Critical', cvss: 9.8, epss: 0.72, kev: true },
      { cve: 'CVE-2026-10002', severity: 'High', cvss: 7.5 }
    ],
    results: [
      { id: 'finding-1', cve: 'CVE-2026-10001', severity: 'Critical', cvss: 9.8, epss: 0.72, kev: true, status: 'Open' },
      { id: 'finding-2', cve: 'CVE-2026-10002', severity: 'High', cvss: 7.5, status: 'Verified Patched' }
    ],
    inventory: [
      { id: 'asset-1', product: 'Example Platform', component: 'Web Server', version: '1.2.3', environment: 'Production', teamId: 'team-1' },
      { id: 'asset-2', product: 'Example Platform', component: 'Database', version: '4.5.6', environment: 'Production', teamId: 'team-1' },
      { id: 'asset-3', product: '', component: 'Cache', version: '1.0', environment: 'Test', teamId: 'team-1' }
    ],
    onPremInventory: []
  };
  const reporting = createReportingService({ getDb: () => db, saveDb: () => {} });
  const result = reporting.reportsMetricSnapshot();
  assert.equal(result.totalFindings, 2);
  assert.equal(result.criticalFindings, 1);
  assert.equal(result.highFindings, 1);
  assert.equal(result.openFindings, 1);
  assert.equal(result.verifiedPatched, 1);
  assert.equal(result.kevFindings, 1);
  assert.equal(result.highEpssFindings, 1);
  assert.equal(result.totalInventory, 3);
  assert.equal(result.completeInventory, 2);
  assert.equal(result.incompleteInventory, 1);
});

test('inventory coverage reports CPE/PURL identifier gaps, ownership gaps and lifecycle dates without inventing lifecycle data', () => {
  const today = new Date().toISOString().slice(0, 10);
  const future = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
  const later = new Date(Date.now() + 180 * 86400000).toISOString().slice(0, 10);
  const db = { advisories: [], results: [], inventory: [
    { id: 'past', product: 'A', component: 'lib-a', version: '1.0', environment: 'Prod', teamId: 't1', cpe: 'cpe:2.3:a:vendor:lib-a:*:*:*:*:*:*:*:*', endOfLifeDate: '2020-01-01' },
    { id: 'soon', product: 'A', component: 'lib-b', version: '2.0', environment: 'Prod', teamId: 't1', purl: 'pkg:npm/lib-b@2.0', endOfSupportDate: future, spocId: 'u1' },
    { id: 'later', product: 'B', component: 'lib-c', version: '3.0', environment: 'Test', teamId: 't2', cpe: 'cpe:2.3:a:vendor:lib-c:*:*:*:*:*:*:*:*', endOfLifeDate: later }
  ], products: [{ id: 'product-b', name: 'B', spocId: 'u2' }], onPremInventory: [] };
  const result = createReportingService({ getDb: () => db, saveDb: () => {} }).reportsMetricSnapshot();
  assert.equal(result.eolExpired, 1);
  assert.equal(result.eolUpcoming, 1);
  assert.equal(result.eolScheduled, 1);
  assert.equal(result.eolUnknown, 0);
  assert.equal(result.missingIdentifiers, 0);
  assert.equal(result.missingCpe, 1);
  assert.equal(result.missingPurl, 2);
  assert.equal(result.missingSpoc, 1);
});


test('report snapshots retain finding-age metrics without SLA tracking', () => {
  const now = Date.now();
  const db = {
    advisories: [],
    results: [
      { id: 'older', cve: 'CVE-2026-1111', verdict: 'Impacted', status: 'Open', identifiedAt: new Date(now - 100 * 86400000).toISOString() },
      { id: 'recent', cve: 'CVE-2026-2222', verdict: 'Impacted', status: 'Acknowledged', identifiedAt: new Date(now - 45 * 86400000).toISOString() },
      { id: 'in-progress', cve: 'CVE-2026-3333', verdict: 'Impacted', status: 'In Progress' },
      { id: 'open', cve: 'CVE-2026-4444', verdict: 'Impacted', status: 'Open' }
    ],
    inventory: [], onPremInventory: []
  };
  const metrics = createReportingService({ getDb: () => db, saveDb: () => {} }).reportsMetricSnapshot();
  assert.equal('slaOverdue' in metrics, false);
  assert.equal('slaDueSoon' in metrics, false);
  assert.equal('pendingExceptions' in metrics, false);
  assert.equal('approvedExceptions' in metrics, false);
  assert.equal(metrics.agingOver30Days, 2);
  assert.equal(metrics.agingOver60Days, 1);
  assert.equal(metrics.agingOver90Days, 1);
});


test('Team report API exposes only inventory for the authenticated user team scope', () => {
  const { buildTeamInventoryReportPayload } = require('../src/routes/reports');
  const db = {
    teams: [{ id: 'team-a', name: 'Team A' }, { id: 'team-b', name: 'Team B' }],
    inventory: [
      { id: 'a1', teamId: 'team-a', product: 'Platform A', component: 'nginx' },
      { id: 'b1', teamId: 'team-b', product: 'Platform B', component: 'openssl' }
    ],
    onPremInventory: [{ id: 'a2', teamId: 'team-a', product: 'Platform A', component: 'postgres' }],
    products: [{ id: 'p-a', teamId: 'team-a', name: 'Platform A' }, { id: 'p-b', teamId: 'team-b', name: 'Platform B' }],
    advisories: [{ id: 'secret-advisory' }], results: [{ id: 'secret-finding' }]
  };
  const payload = buildTeamInventoryReportPayload(db, { role: 'analyst', teamIds: ['team-a'] });
  assert.deepEqual(payload.teams.map(team => team.id), ['team-a']);
  assert.deepEqual(payload.inventory.map(row => row.id).sort(), ['a1', 'a2']);
  assert.deepEqual(payload.products.map(product => product.id), ['p-a']);
  assert.equal(Object.hasOwn(payload, 'advisories'), false);
  assert.equal(Object.hasOwn(payload, 'results'), false);
  const adminPayload = buildTeamInventoryReportPayload(db, { role: 'admin' }, 'team-b');
  assert.deepEqual(adminPayload.inventory.map(row => row.id), ['b1']);
});

test('Super Admin accounts have no Remove action and cannot be deleted by API', () => {
  assert.ok(frontend.includes('String(row.role || "").toLowerCase() !== "superadmin"'));
  assert.ok(server.includes("if(target.role==='superadmin')return send(res,403,{error:'Super Admin accounts cannot be removed.'})"));
});
