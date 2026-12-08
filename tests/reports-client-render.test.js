'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('React Reports renders security posture, inventory health and vulnerability trend views', () => {
  const modules = fs.readFileSync('frontend/src/ModulePages.jsx', 'utf8');
  const start = modules.indexOf('function ReportsPage({ user })');
  const end = modules.indexOf('\nfunction AdministrationPage', start);
  assert.ok(start >= 0 && end > start, 'React Reports page must be defined');
  const reports = modules.slice(start, end);
  for (const marker of [
    'Security Posture', 'Inventory Health', 'Vulnerability Trend Analysis',
    'Current year', 'Monthly', 'Quarterly', 'Yearly', 'Custom date range',
    'Last 12 months', 'Severity distribution', 'Findings by team',
    'Findings by product', 'Missing inventory information',
    'Download CSV', 'Export Excel', 'Print / Save PDF'
  ]) assert.ok(reports.includes(marker), 'Missing React report feature: ' + marker);
  assert.ok(reports.includes('api("/api/reports/data"'));
  assert.ok(reports.includes('window.print()'));
});

\ntest('Team users receive a polished inventory-only team report with filters and CSV export', () => {
  const modules = fs.readFileSync('frontend/src/ModulePages.jsx', 'utf8');
  const start = modules.indexOf('function TeamReportsPage({ user })');
  const end = modules.indexOf('function ReportsPage({ user })', start);
  assert.ok(start >= 0 && end > start, 'Team inventory report must be defined before the admin report page');
  const report = modules.slice(start, end);
  for (const marker of [
    '/api/reports/team-data', 'Team Inventory Report', 'Team-scoped access',
    'Inventory components', 'Inventory by product', 'Inventory by environment',
    'Team inventory register', 'Download CSV', 'No inventory is assigned to this team.'
  ]) assert.ok(report.includes(marker), 'Missing team report feature: ' + marker);
  assert.ok(!report.includes('/api/feeds/'));
  assert.ok(!report.includes('/api/advisories/'));
});
