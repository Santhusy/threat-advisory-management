'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const modulePages = fs.readFileSync(
  path.join(process.cwd(), 'frontend/src/ModulePages.jsx'),
  'utf8'
);

test('Threat Feeds keeps the persisted last-run timestamp synchronized after refresh', () => {
  const start = modulePages.indexOf('function ThreatIntelligencePage(');
  const end = modulePages.indexOf('\nfunction ', start + 1);
  assert.ok(start >= 0 && end > start, 'Threat Intelligence page must exist');
  const page = modulePages.slice(start, end);

  assert.match(page, /if \(!isFeeds\) return undefined;/);
  assert.match(page, /api\("\/api\/feeds\/status"\)/);
  assert.match(page, /admin \? api\("\/api\/schedule"(?:,\s*\{[^}]*\})?\)/);
  assert.match(page, /window\.setInterval\(refreshFeedState, 15000\)/);
  assert.match(page, /lastRun: latestSchedule\.lastRun \|\| null/);
  assert.match(page, /value=\{dateLabel\(schedule\.lastRun \|\| status\.lastCompletedAt\)\}/);
  assert.match(page, /setSchedule\(current => \(\{/);
});
