'use strict';

const {
  readFrontendSource, readRouteSource, readServerSource, readServiceSource
} = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const { createReportingService } = require('../src/services/reporting');

const html = readFrontendSource();
const server = readServerSource();
const reportsRoute = readRouteSource('reports.js');
const reportingService = readServiceSource('reporting.js');

test('Reports is a separate Admin and Super Admin-only sidebar module', () => {
  assert.ok(html.includes('data-page="reports" class="adminOnly"'));
  assert.ok(html.includes('<section class="page adminOnly" id="reports">'));
  assert.ok(html.includes("reports:'Reports'"));
  assert.ok(html.includes("document.querySelector(\"[data-page=\\\"reports\\\"]\")?.addEventListener(\"click\",loadThreaviseReports)"));
  assert.ok(reportsRoute.includes("u.pathname !== '/api/reports/data'"));
  assert.ok(reportsRoute.includes("requireRole(a, res, ['admin'])"));
  assert.ok(server.includes('handleReportsRoute({req,res,u,a,requireRole,recordReportSnapshot,db,send})'));
});

test('Reports includes Security Posture and Inventory Health metrics', () => {
  for (const marker of [
    'Security Posture', 'Inventory Health', 'Total Findings', 'Critical', 'High',
    'Verified Patched', 'CISA KEV', 'High EPSS', 'Data Completeness',
    'Potential Duplicates', 'Missing inventory information'
  ]) {
    assert.ok(html.includes(marker), 'Missing report content: ' + marker);
  }
  assert.ok(reportingService.includes('reportsMetricSnapshot'));
  assert.ok(reportingService.includes('missingInventoryFields'));
  assert.ok(reportingService.includes('staleInventory'));
  assert.ok(reportingService.includes('inventoryWithoutUpdateDate'));
  assert.ok(html.includes('Not Updated >90 Days'));
  assert.ok(html.includes('Month-wise security posture'));
  assert.ok(html.includes('Month-wise inventory health'));
});

test('Vulnerability trends support monthly, quarterly, yearly and custom date ranges', () => {
  for (const marker of [
    'Monthly', 'Quarterly', 'Yearly', 'Custom date range', 'Last 12 months',
    'reportsBuckets', 'Finding identified', 'Patch verified', 'Period-wise trend details',
    'Month-wise security posture', 'Month-wise inventory health', 'reportsSnapshotRows'
  ]) {
    assert.ok(html.includes(marker), 'Missing trend feature: ' + marker);
  }
});

test('Historical backlog is based on daily snapshots and does not fabricate older months', () => {
  assert.ok(reportingService.includes('db.reportSnapshots'));
  assert.ok(reportingService.includes('configureDailyReportSnapshots'));
  assert.ok(reportsRoute.includes('snapshotWarning'));
  assert.ok(reportsRoute.includes('Reports snapshot warning:'));
  assert.ok(reportingService.includes('60*60*1000'));
  assert.ok(html.includes('Month-end backlog snapshots start when this Reports feature is deployed'));
  assert.ok(html.includes('Not available'));
});

test('Reports export data as CSV and Excel and support print-to-PDF', () => {
  for (const marker of [
    'Download CSV', 'Export Excel', 'Print / Save PDF',
    'application/vnd.ms-excel', 'text/csv;charset=utf-8', 'window.print()'
  ]) {
    assert.ok(html.includes(marker), 'Missing export option: ' + marker);
  }
});

test('Reports are read-only and inventory completeness does not claim vulnerability scan coverage', () => {
  assert.ok(html.includes('READ ONLY'));
  assert.ok(html.includes('does not imply that every component has been assessed against every advisory'));
  assert.ok(!html.includes('saveReport') && !html.includes('updateInventoryFromReport'));
});

test('Reports API authenticates the request before invoking the extracted route module', () => {
  const auth = server.indexOf('const a=await requireAuth(req,res);if(!a)return;');
  const endpoint = server.indexOf('handleReportsRoute({req,res,u,a,requireRole,recordReportSnapshot,db,send})');
  assert.ok(auth >= 0 && endpoint > auth,
    'the Reports handler must be dispatched after authentication initializes the request context');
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
