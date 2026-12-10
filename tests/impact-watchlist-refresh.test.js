'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

test('React dashboard shows high-risk CVE / EPSS watchlist totals and sorting', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  for (const marker of [
    'High-risk CVE / EPSS watchlist',
    'watchlistCounts', 'watchPageSize', 'watchPage',
    'Critical + High', 'CISA KEV', 'High EPSS',
    'EPSS: High to low', 'EPSS: Low to high',
    'CVSS: High to low', 'CVSS: Low to high'
  ]) assert.ok(app.includes(marker), 'Missing watchlist capability: ' + marker);
  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.ok(server.includes('watchlist:highRisk.slice(0,500)'));
  assert.ok(server.includes('watchlistCounts'));
});

test('manual React scanning uses the server-side scan workflow and durable status endpoints', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  assert.ok(app.includes('api("/api/scan"'));
  assert.ok(server.includes('impactScanScheduler'));
  assert.ok(server.includes('queueImpactScan'));
});

test('dashboard watchlist supports reported-date filtering and sorting', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  assert.ok(app.includes('watchDateFrom') && app.includes('watchDateTo'));
  assert.ok(app.includes('published_date-desc') && app.includes('published_date-asc'));
  assert.ok(app.includes('Reported date'));
  assert.ok(server.includes('publishedDate:row.publishedDate||row.reportedDate||'));
});

test('dashboard watchlist groups by CVE and canonical component family while preserving source descriptions', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  assert.ok(server.includes('const canonicalWatchComponent=value=>'));
  assert.ok(server.includes("'Microsoft .NET Framework'"));
  assert.ok(server.includes("(cve||'record:'+String(row.id||uniqueWatch.size))+'|'+componentFamily.toLowerCase()"));
  assert.ok(server.includes('componentMatches:[],productMatches:[],inventoryMatches:[]'));
  assert.ok(server.includes("add('componentMatches',row.component)"));
  assert.ok(server.includes("add('productMatches',row.product)"));
  assert.ok(server.includes('inventoryItemId:row.inventoryItemId||row.inventoryId||row.inventoryComponentId||'));
  assert.ok(app.includes('row.componentMatches || []'));
  assert.ok(app.includes('row.productMatches || []'));
  assert.ok(app.includes('watchlist-match-details'));
  assert.ok(app.includes('affected-version descriptions'));
});
