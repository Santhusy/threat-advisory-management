'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');

test('React API transport does not clear a valid session on transient server errors', async () => {
  const apiSource = readFrontendSource('api.js');
  const context = { window: { localStorage: { getItem: () => 'session-token', removeItem: () => { throw new Error('token must not be cleared'); } } }, fetch: async () => ({ ok: false, status: 503, json: async () => ({ error: 'Temporary upstream failure' }) }) };
  vm.createContext(context);
  const executable = apiSource.replace(/^export /gm, '');
  vm.runInContext(executable + '\nthis.apiUnderTest=api;', context);
  const error = await context.apiUnderTest('/api/feeds/status').then(() => '', value => value.message);
  assert.match(error, /Temporary upstream failure/);
});

test('EPSS refresh queries local CVEs and never expands the full CSV archive', () => {
  const server = readServerSource();
  const feedIngestion = readServiceSource('feed-ingestion.js');
  const start = feedIngestion.indexOf('async function syncEpssScores(force=true){');
  const end = feedIngestion.indexOf('\nfunction markSource(', start);
  assert.ok(start >= 0 && end > start);
  const sync = feedIngestion.slice(start, end);
  assert.ok(sync.includes("URLS.epss+'?cve='") && sync.includes("batch.join(',')"));
  assert.ok(sync.includes('AbortSignal.timeout(30000)'));
  assert.equal(sync.includes('gunzipSync'), false);
  assert.equal(sync.includes('arrayBuffer()'), false);
  for (const marker of ['signal:AbortSignal.timeout(30000)', 'Fetching NVD published vulnerabilities', 'FIRST EPSS:']) {
    assert.ok(server.includes(marker), 'Missing bounded refresh behavior: ' + marker);
  }
});
