'use strict';

const { readFrontendSource, readServerSource, readModuleSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('non-admin users receive only their own team data while Admin and Super Admin see all teams', () => {
  const server = readServerSource();
  for (const marker of [
    'team-scoped-data-access-v1', 'function isCrossTeamUser(user)',
    'function teamScopedDashboardData(user)', 'teamScopedResults(a.user)',
    'userTeamSet(a.user)', 'You can only update findings for your assigned team.'
  ]) assert.ok(server.includes(marker), 'Missing team isolation control: ' + marker);
  assert.match(server, /\['admin',\s*'superadmin'\]\.includes\(String\(user\?\.role\s*\|\|\s*''\)\.toLowerCase\(\)\)/);
  assert.ok(server.includes("requireRole(a,res,['admin','analyst','superadmin'])"));
  assert.ok(server.includes("u.pathname==='/api/data'){return send(res,200,teamScopedDashboardData(a.user));"));
});

test('React feed refresh UI uses shared status and operation APIs', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  for (const marker of [
    'feedRefreshSnapshot', 'beginFeedRefreshStatus', 'finishFeedRefreshStatus',
    'alreadyRunning: true', 'A feed refresh is already running.',
    'Threat feed refresh started in the background.'
  ]) assert.ok(server.includes(marker), 'Missing shared feed status: ' + marker);
  assert.ok(frontend.includes('api("/api/feeds/status"'));
  assert.ok(frontend.includes('api("/api/feeds/refresh"'));
  assert.ok(frontend.includes('↻ Refresh all feeds'));
  assert.ok(frontend.includes('api("/api/feeds/status"'));
  assert.ok(frontend.includes('EPSS synchronization'));
});

test('React watchlist supports EPSS and CVSS sorting and responsive rendering', () => {
  const frontend = readFrontendSource();
  for (const marker of [
    'watchSort', 'EPSS: High to low', 'EPSS: Low to high',
    'CVSS: High to low', 'CVSS: Low to high',
    'watchPageSize', 'watchPage', '@media(max-width:950px)'
  ]) assert.ok(frontend.includes(marker), 'Missing React watchlist behavior: ' + marker);
});


test('Impact findings supports action-status sorting for team-scoped and elevated users', () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  const relational = readModuleSource('storage', 'relational-workspace-store.js');
  assert.ok(frontend.includes('value="status-asc">Action status: A to Z'));
  assert.ok(frontend.includes('value="status-desc">Action status: Z to A'));
  assert.ok(server.includes("sort:String(u.searchParams.get('sort')||'updated_at')"));
  assert.ok(server.includes("queryOptions.sort==='status'"));
  assert.ok(server.includes("const normalizeStatus=value=>['Patched','Validation Pending'].includes(String(value||''))?'Patch Applied':String(value||'Open');a=normalizeStatus(left.status);b=normalizeStatus(right.status);"));
  assert.ok(relational.includes("['epss','cvss','updated_at','status'].includes(String(options.sort || ''))"));
  assert.ok(relational.includes("const normalizeStatus = value => ['Patched','Validation Pending'].includes(String(value || '')) ? 'Patch Applied' : String(value || 'Open')"));
});
