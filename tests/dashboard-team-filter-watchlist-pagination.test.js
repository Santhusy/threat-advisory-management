'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

test('React dashboard limits the watchlist to high-risk entries and supports pagination and sorting', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  for (const marker of [
    'High-risk CVE / EPSS watchlist',
    'watchPageSize', 'watchPage', 'setWatchPage',
    'EPSS: High to low', 'EPSS: Low to high',
    'CVSS: High to low', 'CVSS: Low to high',
    'High EPSS', 'Critical', 'High'
  ]) assert.ok(app.includes(marker), 'Missing React dashboard watchlist behavior: ' + marker);
  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.ok(server.includes('watchlist:highRisk.slice(0,500)'));
  assert.ok(app.includes('EPSS is a probability signal, not proof of exploitation'));
});

test('Latest Impact Findings are filterable by team and action status', () => {
  const app = readFrontendSource();
  assert.ok(app.includes('const [teamFilter, setTeamFilter] = useState("")'));
  assert.ok(app.includes('setTeamFilter('));
  assert.ok(app.includes('statusFilter'));
  assert.ok(app.includes('verdictFilter'));
  assert.ok(app.includes('Latest impact findings'));
  assert.ok(app.includes('All teams'));
  assert.ok(app.includes('teamStatusSummary'));
});


test('Latest impact findings hides organization-wide Team and Product filters from team users', () => {
  const app = readFrontendSource();
  assert.ok(app.includes('{isElevated(user) && <label>Team <select value={latestTeamFilter}'));
  assert.ok(app.includes('{isElevated(user) && <label>Product <select value={latestProductFilter}'));
  assert.ok(app.includes('function isElevated(user)'));
  assert.ok(app.includes('const latestFindings = latestFindingBase.filter(row =>'));
  assert.ok(app.includes('teamStatusSummary'));
});
