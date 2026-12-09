'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const ingestion = fs.readFileSync('src/services/feed-ingestion.js', 'utf8');
const scheduler = fs.readFileSync('src/services/feed-refresh-scheduler.js', 'utf8');
const routes = fs.readFileSync('src/routes/feeds.js', 'utf8');
const frontend = fs.readFileSync('frontend/src/ModulePages.jsx', 'utf8');

test('feed refresh reports progress after custom-source collection during CVE enrichment and persistence', () => {
  for (const phase of [
    'Preparing CVE enrichment',
    'Fetching CVE Program details:',
    'Fetched CVE Program details:',
    'Preparing EPSS lookups',
    'Applying vulnerability intelligence:',
    'Reconciling advisory retention',
    'Queueing inventory impact analysis',
    'Persisting feed results to PostgreSQL',
    'Threat feed collection complete'
  ]) assert.ok(ingestion.includes(phase), 'Missing refresh phase: ' + phase);
});

test('configured RSS and custom sources report the current item and position', () => {
  assert.match(ingestion, /Fetching RSS feed \$\{index\+1\}\/\$\{enabledRssFeeds\.length\}/);
  assert.match(ingestion, /Fetching custom source \$\{index\+1\}\/\$\{enabledCustomSources\.length\}/);
  assert.match(ingestion, /Fetching \$\{source\.name\} details: \$\{completedDetails\}\/\$\{detailRows\.length\}/);
  assert.match(ingestion, /Math\.min\(4,enabledRssFeeds\.length\)/);
  assert.match(ingestion, /Math\.min\(4,enabledCustomSources\.length\)/);
});

test('upstream retry delays are capped and visible in refresh progress', () => {
  assert.match(ingestion, /Math\.min\(60000,Math\.max\(retryAfter\*1000/);
  assert.ok(ingestion.includes('Retrying ${host} after HTTP'));
});

test('CVE detail fallback failures are retained in the refresh log', () => {
  assert.match(ingestion, /async function getCveRecord\(id,log=\[\]\)/);
  assert.match(ingestion, /CVE detail retrieval failed for '\+id/);
  assert.match(ingestion, /getCveRecord\(id,log\)/);
});

test('automatic scheduler reports failed runs instead of always marking them completed', () => {
  assert.match(scheduler, /let failure = null;/);
  assert.match(scheduler, /failure = error;/);
  assert.match(scheduler, /finishFeedRefreshStatus\(failure\)/);
});

test('feed status polling has a timeout and exposes polling failures', () => {
  assert.match(frontend, /AbortSignal\.timeout\(10000\)/);
  assert.match(frontend, /pollingError: shortError\(pollError\)/);
  assert.match(frontend, /status\.pollingError \|\| status\.phase/);
});

test('manual source-test endpoints have bounded request timeouts', () => {
  assert.match(routes, /ThreatAdvisoryImpactScanner\/2\.1'\}, signal: AbortSignal\.timeout\(15000\)/);
  assert.match(routes, /signal: AbortSignal\.timeout\(15000\)/);
});


test('manual feed refresh does not report success when a core source collection is partial', () => {
  const manualStart = routes.indexOf("if (req.method === 'POST' && u.pathname === '/api/feeds/refresh')");
  const manualEnd = routes.indexOf("if (req.method === 'GET' && u.pathname === '/api/source-catalog')", manualStart);
  assert.ok(manualStart >= 0 && manualEnd > manualStart, 'manual refresh route should be present');
  const manual = routes.slice(manualStart, manualEnd);
  assert.match(manual, /result = await runAllFeeds\(true\);[\s\S]*?if \(result\?\.partial\)/);
  assert.match(manual, /lastFeedRunStatus = 'Failed'/);
  assert.match(manual, /finishFeedRefreshStatus\(failure\)/);
});
