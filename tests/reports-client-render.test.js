'use strict';

const { readFrontendSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('React Reports supports posture, inventory health and trend reporting', () => {
  const modules = readFrontendSource('ModulePages.jsx');
  assert.ok(modules.includes('function ReportsPage({ user })'));
  for (const marker of [
    'Security Posture', 'Inventory Health', 'Vulnerability Trend Analysis',
    'Total findings', 'Total inventory', 'New finding events',
    'Verified patch events', 'Period-wise security posture',
    'Period-wise inventory health', 'Period-wise trend details'
  ]) assert.ok(modules.includes(marker), 'Missing Reports content: ' + marker);
});

test('React Reports provides monthly, quarterly, yearly and custom date filters', () => {
  const modules = readFrontendSource('ModulePages.jsx');
  for (const marker of ['monthly', 'quarterly', 'yearly', 'Custom date range', 'Last 12 months', 'Current year', 'Previous year', 'customFrom', 'customTo']) {
    assert.ok(modules.includes(marker), 'Missing report filter: ' + marker);
  }
});

test('React Reports supports CSV, Excel and print-to-PDF exports', () => {
  const modules = readFrontendSource('ModulePages.jsx');
  for (const marker of ['Download CSV', 'Export Excel', 'Print / Save PDF', 'application/vnd.ms-excel', 'text/csv;charset=utf-8', 'window.print()']) {
    assert.ok(modules.includes(marker), 'Missing report export: ' + marker);
  }
  assert.ok(modules.includes('does not mean every component has been assessed against every advisory'));
});
