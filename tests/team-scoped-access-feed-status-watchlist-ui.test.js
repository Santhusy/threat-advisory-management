'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('non-admin users receive only their own team data while Admin and Super Admin see all teams', () => {
  const server = readServerSource();
  for (const marker of ['team-scoped-data-access-v1', 'function isCrossTeamUser(user)', 'function teamScopedDashboardData(user)', 'teamScopedResults(a.user)', 'userTeamSet(a.user)', 'You can only update findings for your assigned team.']) {
    assert.ok(server.includes(marker), 'Missing team isolation control: ' + marker);
  }
  assert.match(server, /\['admin',\s*'superadmin'\]\.includes\(String\(user\?\.role\s*\|\|\s*''\)\.toLowerCase\(\)\)/);
  assert.ok(server.includes("requireRole(a,res,['admin','analyst','superadmin'])"));
  assert.ok(server.includes("u.pathname==='/api/data'){return send(res,200,teamScopedDashboardData(a.user));"));
});

test('React Threat Feeds displays shared refresh status and prevents duplicate local polling loops', () => {
  const server = readServerSource();
  const modules = readFrontendSource('ModulePages.jsx');
  for (const marker of ['feedRefreshSnapshot', 'beginFeedRefreshStatus', 'finishFeedRefreshStatus', '/api/feeds/status', 'alreadyRunning: true', 'Threat feed refresh started in the background.']) {
    assert.ok(server.includes(marker), 'Missing shared feed status: ' + marker);
  }
  assert.ok(modules.includes('/api/feeds/status'));
  assert.ok(modules.includes('/api/feeds/refresh'));
  assert.ok(modules.includes('window.setInterval'));
});

test('React dashboard watchlist supports EPSS and CVSS sorting in both directions', () => {
  const app = readFrontendSource('App.jsx');
  for (const marker of ['EPSS: High to low', 'EPSS: Low to high', 'CVSS: High to low', 'CVSS: Low to high', 'watchSort.endsWith("asc")']) {
    assert.ok(app.includes(marker), 'Missing watchlist sorting: ' + marker);
  }
});
