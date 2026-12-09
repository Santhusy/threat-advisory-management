'use strict';

const { readFrontendSource, readServerSource, readServiceSource, readRouteSource } = require('./helpers/application-source');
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
  assert.ok(feedIngestion.includes("async function fetchEpssBatch(batch"));
  assert.ok(feedIngestion.includes("batch.join(',')"));
  assert.ok(sync.includes('offset+=25'));
  assert.ok(sync.includes('/^CVE-\\d{4}-\\d{4,7}$/'));
  assert.ok(sync.includes('fetchEpssBatch(batch'));
  assert.equal(sync.includes('gunzipSync'), false);
  assert.equal(sync.includes('arrayBuffer()'), false);
});


test('FIRST EPSS lookups use smaller batches, a longer timeout and transient retries', () => {
  const feedIngestion = readServiceSource('feed-ingestion.js');
  assert.match(feedIngestion, /async function fetchEpssBatch\(batch/);
  assert.match(feedIngestion, /AbortSignal\.timeout\(60000\)/);
  assert.match(feedIngestion, /offset\+=25/);
  assert.match(feedIngestion, /i\+=25/);
  assert.ok(feedIngestion.includes("error?.name==='TimeoutError'"), 'EPSS retries must recognize AbortSignal timeout errors');
  assert.match(feedIngestion, /FIRST EPSS lookup failed after 4 attempts/);
  assert.match(feedIngestion, /EPSS LOOKUP ERROR for batch/);
});

test('feed provider requests have timeouts and expose their current processing phase', () => {
  const feedIngestion = readServiceSource('feed-ingestion.js');
  assert.ok(feedIngestion.includes("signal:AbortSignal.timeout(30000)"));
  for (const phase of [
    'Fetching CISA KEV', 'Fetching CVE Program updates',
    'Fetching NVD published vulnerabilities', 'Fetching RSS feed',
    'Fetching custom source', 'Fetching CVE Program details:',
    'Persisting feed results to PostgreSQL'
  ]) assert.ok(feedIngestion.includes(phase), 'Missing feed processing phase: ' + phase);
});

test('React Threat Intelligence refresh is non-blocking and uses the shared feed status API', () => {
  const frontend = readFrontendSource();
  assert.ok(frontend.includes('api("/api/feeds/refresh"'));
  assert.ok(frontend.includes('api("/api/feeds/status"'));
  assert.ok(frontend.includes('Feed configuration'));
  assert.ok(frontend.includes('Source refresh history'));
  assert.ok(frontend.includes('EPSS synchronization'));
});

test('React Impact Scanner starts the backend scan and renders operation status', () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  assert.ok(frontend.includes('api("/api/scan"'));
  assert.ok(server.includes('impactScanScheduler'));
  assert.ok(server.includes('queueImpactScan'));
});

test('feed refresh API fallback interval matches the 15-minute scheduler minimum', () => {
  const routes = readRouteSource('feeds.js');
  assert.ok(routes.includes('Number(settings.refreshMinutes) || 15'));
  assert.equal(routes.includes('Number(settings.refreshMinutes) || 10'), false);
  assert.equal(routes.includes('Number(settings.refreshMinutes) || 60'), false);
  assert.ok(routes.includes('intervalMinutes: Number(settings.refreshMinutes) || 15'));
});

test('React Threat Feeds uses the 15-minute default and API fallback', () => {
  const frontend = readFrontendSource();
  assert.ok(frontend.includes('refreshMinutes: 15'));
  assert.ok(frontend.includes('Number(scheduleValue.refreshMinutes) || 15'));
  assert.equal(frontend.includes('refreshMinutes: 60'), false);
  assert.equal(frontend.includes('Number(scheduleValue.refreshMinutes) || 60'), false);
});

test('daily EPSS synchronization waits while an impact scan is queued or running', () => {
  const scheduler = readServiceSource('feed-refresh-scheduler.js');
  assert.ok(scheduler.includes('const impact = getImpactScanScheduler?.()'));
  assert.ok(scheduler.includes('impactStatus.running || impactStatus.queued'));
  assert.ok(scheduler.includes('impact?.isActive?.()'));
});

test('NVD timeout and transient network failures are retried without aborting the feed cycle', () => {
  const feedIngestion = readServiceSource('feed-ingestion.js');
  assert.match(feedIngestion, /async function fetchJsonWithHeaders\(url,headers=\{\}\)/);
  assert.match(feedIngestion, /AbortSignal\.timeout\(60000\)/);
  assert.match(feedIngestion, /error\?\.name==='TimeoutError'/);
  assert.match(feedIngestion, /request failed after 4 attempts/);
  assert.match(feedIngestion, /NIST NVD did not complete; other feeds and cached advisory data were processed/);
  assert.match(feedIngestion, /const requiredCoreSources=enabledCoreSources\.filter\(id=>id!=='nvd'\)/);
  assert.match(feedIngestion, /partial:optionalSourceFailures\.length>0/);
});

