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
    'Last 12 months', 'Component severity distribution', 'Components by team',
    'Components by product', 'Missing inventory information',
    'Download CSV', 'Export Excel', 'Print / Save PDF'
  ]) assert.ok(reports.includes(marker), 'Missing React report feature: ' + marker);
  assert.ok(reports.includes('api("/api/reports/generate"'));
  assert.ok(reports.includes('window.print()'));
});


test('Reports does not render the MITRE ATT&CK technique coverage widget', () => {
  const modules = fs.readFileSync('frontend/src/ModulePages.jsx', 'utf8');
  const start = modules.indexOf('function ReportsPage({ user })');
  const end = modules.indexOf('\nfunction AdministrationPage', start);
  const reports = modules.slice(start, end);
  assert.equal(reports.includes('MITRE ATT&CK technique coverage'), false);
  assert.equal(reports.includes('attackTechniqueCounts'), false);
});
