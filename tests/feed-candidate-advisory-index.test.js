'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('feed candidate enrichment builds one advisory index instead of rescanning all advisories per CVE', () => {
  const source = fs.readFileSync('src/services/feed-ingestion.js', 'utf8');
  const start = source.indexOf('async function runAllFeeds');
  const end = source.indexOf('return {\n    URLS,', start);
  assert.ok(start >= 0 && end > start, 'runAllFeeds source should be present');
  const refresh = source.slice(start, end);
  assert.match(refresh, /const advisoriesByCve=new Map\(\)/);
  assert.match(refresh, /advisoriesByCve\.get\(key\)/);
  assert.match(refresh, /const rows=advisoriesByCve\.get\(id\)\|\|\[\]/);
  assert.match(refresh, /const existing=\(advisoriesByCve\.get\(id\)\|\|\[\]\)\[0\]/);
  assert.doesNotMatch(refresh, /db\.advisories\.filter\(a=>String\(a\.cve\|\|' '\)\.toUpperCase\(\)===id\)/);
});
