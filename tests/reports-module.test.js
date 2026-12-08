'use strict';

const { readFrontendSource, readRouteSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const { createReportingService } = require('../src/services/reporting');

const modules = readFrontendSource('ModulePages.jsx');
const server = readServerSource();
const reportsRoute = readRouteSource('reports.js');
const reportingService = readServiceSource('reporting.js');

test('Reports is a separate Admin and Super Admin-only React module', () => {
  const app = readFrontendSource('App.jsx');
  assert.ok(app.includes('id: "reports"'));
  assert.ok(app.includes('admin: true'));
  assert.ok(modules.includes('function ReportsPage({ user })'));
  assert.ok(reportsRoute.includes("u.pathname !== '/api/reports/data'"));
  assert.ok(reportsRoute.includes("requireRole(a, res, ['admin'])"));
  assert.ok(server.includes('handleReportsRoute({req,res,u,a,requireRole,recordReportSnapshot,db,send})'));
});

test('Reports includes security posture, inventory health and trend metrics', () => {
  for (const marker of ['Security Posture', 'Inventory Health', 'Total findings', 'Critical', 'High', 'Verified patched', 'CISA KEV', 'High EPSS', 'Data completeness', 'Potential duplicates', 'Missing inventory information']) {
    assert.ok(modules.includes(marker), 'Missing report content: ' + marker);
  }
  assert.ok(reportingService.includes('reportsMetricSnapshot'));
  assert.ok(reportingService.includes('missingInventoryFields'));
  assert.ok(reportingService.includes('staleInventory'));
  assert.ok(reportingService.includes('inventoryWithoutUpdateDate'));
});

test('Vulnerability trends support monthly, quarterly, yearly and custom date ranges', () => {
  for (const marker of ['Monthly', 'Quarterly', 'Yearly', 'Custom date range', 'Last 12 months', 'reportsBuckets', 'Finding identified', 'Patch verified', 'Period-wise trend details']) {
    assert.ok(modules.includes(marker), 'Missing trend feature: ' + marker);
  }
});

test('historical reports use persisted snapshots and do not fabricate older periods', () => {
  assert.ok(reportingService.includes('db.reportSnapshots'));
  assert.ok(reportingService.includes('configureDailyReportSnapshots'));
  assert.ok(reportsRoute.includes('snapshotWarning'));
  assert.ok(reportsRoute.includes('Reports snapshot warning:'));
  assert.ok(reportingService.includes('60*60*1000'));
  assert.ok(modules.includes('no backlog values are estimated'));
  assert.ok(modules.includes('Not available'));
});

test('Reports exports CSV and Excel and supports print-to-PDF', () => {
  for (const marker of ['Download CSV', 'Export Excel', 'Print / Save PDF', 'application/vnd.ms-excel', 'text/csv;charset=utf-8', 'window.print()']) {
    assert.ok(modules.includes(marker), 'Missing export option: ' + marker);
  }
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
