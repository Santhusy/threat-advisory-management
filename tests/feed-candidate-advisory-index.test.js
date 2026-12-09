'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('feed candidate enrichment and advisory upsert reuse one CVE index', () => {
  const source = fs.readFileSync('src/services/feed-ingestion.js', 'utf8');
  const start = source.indexOf('async function runAllFeeds');
  const end = source.indexOf('return {\\n    URLS,', start);
  assert.ok(start >= 0 && end > start, 'runAllFeeds source should be present');
  const refresh = source.slice(start, end);
  assert.match(refresh, /const advisoriesByCve=new Map\\(\\)/);
  assert.match(refresh, /advisoriesByCve\\.get\\(key\\)/);
  assert.match(refresh, /const rows=advisoriesByCve\\.get\\(id\\)\\|\\|\\[\\]/);
  assert.match(refresh, /upsertAdvisory\\(rec,epssMap\\.get\\(id\\),kev,news,rec\\.source,advisoriesByCve\\)/);
  assert.doesNotMatch(refresh, /db\\.advisories\\.(?:find|filter)\\(/);

  const upsertStart = source.indexOf('function upsertAdvisory');
  const upsertEnd = source.indexOf('function queueFeedImpactScan', upsertStart);
  assert.ok(upsertStart >= 0 && upsertEnd > upsertStart, 'indexed upsert implementation should be present');
  const upsert = source.slice(upsertStart, upsertEnd);
  assert.match(upsert, /advisoriesByCve\\.get\\(String\\(cve\\|\\|''\\)\\.toUpperCase\\(\\)\\)/);
  assert.doesNotMatch(upsert, /db\\.advisories\\.(?:find|filter)\\(/);
  assert.match(upsert, /cveRows\\.push\\(existing\\)/);
  assert.match(upsert, /cveRows\\.push\\(prior\\)/);
});
