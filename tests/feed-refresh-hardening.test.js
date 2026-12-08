'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('FIRST EPSS refresh queries only tracked CVEs in bounded batches', () => {
  const server = readServerSource();
  const feedIngestion = readServiceSource('feed-ingestion.js');
  const start = feedIngestion.indexOf('async function syncEpssScores(force=true){');
  const end = feedIngestion.indexOf('\nfunction markSource(', start);
  assert.ok(start >= 0 && end > start);
  const sync = feedIngestion.slice(start, end);
  assert.ok(server.includes('epss-local-batch-lookup-v1'));
  assert.ok(sync.includes("URLS.epss+'?cve='"));
  assert.ok(sync.includes("batch.join(',')"));
  assert.ok(sync.includes('offset+=70'));
  assert.ok(sync.includes('/^CVE-\\d{4}-\\d{4,7}$/'));
  assert.ok(sync.includes('AbortSignal.timeout(30000)'));
  assert.equal(sync.includes('gunzipSync'), false);
  assert.equal(sync.includes('arrayBuffer()'), false);
});

test('feed provider requests have timeouts and expose their processing phase', () => {
  const server = readServerSource();
  assert.ok(server.includes('signal:AbortSignal.timeout(30000)'));
  for (const phase of ['Fetching CISA KEV', 'Fetching CVE Program updates', 'Fetching NVD published vulnerabilities', 'Fetching configured RSS feeds', 'Fetching configured custom sources']) {
    assert.ok(server.includes(phase), 'Missing feed phase: ' + phase);
  }
});

test('React Threat Feeds refresh is non-blocking and polls the existing status endpoint', () => {
  const modules = readFrontendSource('ModulePages.jsx');
  assert.ok(modules.includes('/api/feeds/status'));
  assert.ok(modules.includes('/api/feeds/refresh'));
  assert.ok(modules.includes('async function refreshFeeds()'));
  assert.ok(modules.includes('window.setInterval'));
  assert.ok(modules.includes('Threat feed refresh'));
  assert.ok(modules.includes('refreshFeeds'));
});

test('React feed and scanner screens preserve their separate operations', () => {
  const modules = readFrontendSource('ModulePages.jsx');
  const app = readFrontendSource('App.jsx');
  assert.ok(modules.includes('/api/feeds/refresh'));
  assert.ok(modules.includes('/api/feeds/status'));
  assert.ok(app.includes('/api/scan'));
});
