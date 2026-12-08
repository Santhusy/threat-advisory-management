'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource } = require('./helpers/application-source');

test('React dashboard renders the prioritized CVE / EPSS watchlist and sortable risk values', () => {
  const app = readFrontendSource('App.jsx');
  for (const marker of [
    'High-risk CVE / EPSS watchlist', 'Total watchlist CVEs', 'Critical + High',
    'CISA KEV', 'High EPSS', 'watchlist', 'watchSort', 'epss-desc', 'epss-asc',
    'cvss-desc', 'cvss-asc', 'watchPageSize', 'Previous', 'Next'
  ]) assert.ok(app.includes(marker), 'Missing React watchlist feature: ' + marker);
  assert.ok(app.includes('watchSort.endsWith("asc")'));
  assert.ok(app.includes('EPSS is a probability signal, not proof of exploitation'));
});

test('React impact scan request is separate from the independent threat-feed refresh action', () => {
  const app = readFrontendSource('App.jsx');
  const modules = readFrontendSource('ModulePages.jsx');
  assert.ok(app.includes('api("/api/scan"'));
  assert.ok(modules.includes('api("/api/feeds/refresh"'));
  assert.ok(modules.includes('api("/api/feeds/status"'));
});
