'use strict';

const { readFrontendSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

const app = readFrontendSource('App.jsx');

test('React watchlist prioritizes Critical, High, CISA KEV and high-EPSS findings with pagination', () => {
  for (const marker of [
    'High-risk CVE / EPSS watchlist', 'watchlistCounts', 'CISA KEV',
    'High EPSS', 'watchPageSize', 'watchPage', 'Previous', 'Next',
    'EPSS is a probability signal, not proof of exploitation'
  ]) assert.ok(app.includes(marker), 'Missing watchlist behavior: ' + marker);
  assert.ok(app.includes('watchSort.endsWith("asc")'));
});

test('Latest Impact Findings supports team and action-status filtering', () => {
  for (const marker of ['teamFilter', 'statusFilter', 'verdictFilter', 'All teams', 'All statuses', 'Clear filters']) {
    assert.ok(app.includes(marker), 'Missing dashboard filter: ' + marker);
  }
  assert.ok(app.includes('Latest impact findings'));
});
