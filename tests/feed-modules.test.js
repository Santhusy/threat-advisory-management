'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');
const {norm} = require('../src/domain/versioning');
const {createFeedIngestionService} = require('../src/services/feed-ingestion');
const {createFeedRefreshScheduler} = require('../src/services/feed-refresh-scheduler');
const {handleFeedRoutes} = require('../src/routes/feeds');

function makeFeedService(overrides = {}) {
  const db = {advisories: [], results: [], feedLog: [], ...overrides.db};
  const settings = {lookbackDays: 30, sourceEnabled: {epss: true}, ...overrides.settings};
  const service = createFeedIngestionService({
    db, settings, DATA: '/tmp/threavise-feed-test', read: () => ({}), write: () => {},
    path, crypto, norm,
    cleanXml: value => String(value || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(),
    feedItems: () => [], cvesIn: () => [], parseCve5: () => null, parseNvdItem: () => null,
    parseEuvdIds: () => [], normalizeRecord: value => ({...value}),
    priorityFor: () => 'Unrated', exploitationSignal: () => 'Not available',
    scan: () => [], queueImpactScan: () => ({jobId: 'test-feed-scan'}), saveDb: () => {}, saveSettings: () => {},
    setFeedRefreshPhase: () => {}, ...overrides.dependencies
  });
  return {service, db, settings};
}

test('feed ingestion exposes deterministic CERT-In advisory and detail parsers', () => {
  const {service} = makeFeedService();
  const html = '<div><a href="/s2cMainServlet?pageid=PUBVLNOTES01&amp;VLCODE=CIVN-2026-12345">CERT-In Vulnerability Note CIVN-2026-12345 Example Server</a><span>December 1, 2026</span></div>';
  const rows = service.certInAdvisoryRows(html, 'https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, 'CIVN-2026-12345');
  assert.match(rows[0].url, /VLCODE=CIVN-2026-12345/);

  const detail = service.parseCertInDetail(
    '<h2>Software Affected</h2><p>Example Server prior to 1.2.3</p><h2>Overview</h2><p>Example issue.</p><h2>Description</h2><p>Details.</p>',
    {url: 'https://www.cert-in.org.in/detail', publishedAt: 'December 1, 2026'}
  );
  assert.equal(detail.components.length, 1);
  assert.equal(detail.components[0].name, 'Example Server');
  assert.equal(detail.components[0].affected, '<1.2.3');
  assert.equal(detail.overview, 'Example issue.');
});

test('feed ingestion source health updates retain a normalized status and record count', () => {
  const {service, settings} = makeFeedService();
  service.markSource('certin', 'Failed', 'Upstream unavailable', 0);
  assert.equal(settings.sourceMeta.certin.lastStatus, 'Failed');
  assert.equal(settings.sourceMeta.certin.lastError, 'Upstream unavailable');
  assert.equal(settings.sourceMeta.certin.lastRecords, 0);
  assert.ok(settings.sourceMeta.certin.lastChecked);
});

test('feed ingestion queues its full impact scan through the shared scheduler', async () => {
  const queuedScans = [];
  const directScanCalls = [];
  const {service} = makeFeedService({
    db: {advisories: [{id: 'FEED-CVE-2026-12345-Google-Chrome', cve: 'CVE-2026-12345', component: 'Google Chrome', scanStatus: 'Pending', needsComponent: false}]},
    settings: {
      useKev: false, useEuvd: false, autoPromote: true, autoScan: true,
      sourceEnabled: {cisaKev: false, cveProgram: false, nvd: false, euvd: false, epss: true},
      rssFeeds: [], customSources: []
    },
    dependencies: {
      scan: () => { directScanCalls.push(true); return []; },
      queueImpactScan: options => {
        queuedScans.push(options);
        return {jobId: 'feed-scan-123', status: 'Queued'};
      }
    }
  });

  const result = await service.runAllFeeds(true);

  assert.deepEqual(directScanCalls, [], 'feed ingestion must not invoke the scanner directly');
  assert.deepEqual(queuedScans, [{source: 'feed-refresh'}]);
  assert.equal(result.scanQueued, true);
  assert.equal(result.scanJobId, 'feed-scan-123');
  assert.equal(result.scanned, 0, 'the feed response must not claim the asynchronous scan has already completed');
});

test('feed ingestion respects the automatic scan setting', async () => {
  const queuedScans = [];
  const {service} = makeFeedService({
    settings: {
      useKev: false, useEuvd: false, autoPromote: true, autoScan: false,
      sourceEnabled: {cisaKev: false, cveProgram: false, nvd: false, euvd: false, epss: true},
      rssFeeds: [], customSources: []
    },
    dependencies: {queueImpactScan: options => {queuedScans.push(options); return {jobId: 'unexpected'};}}
  });

  const result = await service.runAllFeeds(true);

  assert.deepEqual(queuedScans, []);
  assert.equal(result.scanQueued, false);
  assert.equal(result.scanJobId, null);
});

test('feed refresh scheduler initializes feed and daily EPSS schedules without overlapping state', () => {
  const settings = {autoRefresh: true, refreshMinutes: 30, sourceEnabled: {epss: false}};
  const intervals = [];
  const timeouts = [];
  let saves = 0;
  let busy = false;
  const timer = (callback, delay) => ({callback, delay, unref() {}});
  const scheduler = createFeedRefreshScheduler({
    getSettings: () => settings,
    saveSettings: () => { saves += 1; },
    isFeedRunBusy: () => busy,
    setFeedRunBusy: value => { busy = value; },
    beginFeedRefreshStatus: () => {},
    finishFeedRefreshStatus: () => {},
    setFeedRefreshPhase: () => {},
    runAllFeeds: async () => {},
    syncEpssScores: async () => {},
    getImpactScanScheduler: () => ({status: () => ({running: false}), isActive: () => false}),
    setIntervalImpl: (callback, delay) => { intervals.push({callback, delay}); return timer(callback); },
    clearIntervalImpl: () => {},
    setTimeoutImpl: (callback, delay) => { const value = timer(callback, delay); timeouts.push(value); return value; }
  });

  scheduler.configureAutoRefresh();
  scheduler.configureDailyEpssSync();
  assert.ok(settings.nextFeedRun);
  assert.equal(timeouts.length, 1);
  assert.equal(timeouts[0].delay, 30 * 60 * 1000);
  assert.equal(intervals.length, 1);
  assert.equal(intervals[0].delay, 60 * 1000);
  assert.ok(saves >= 2);
  assert.equal(busy, false);
});

test('feed route module returns the existing refresh snapshot endpoint response', async () => {
  let response;
  const handled = await handleFeedRoutes({
    req: {method: 'GET'}, res: {}, u: {pathname: '/api/feeds/status'},
    a: {user: {role: 'admin'}},
    feedRefreshState: {snapshot: () => ({running: true, phase: 'Fetching NVD'})},
    send: (_res, status, payload) => {response = {status, payload};}
  });
  assert.equal(handled, true);
  assert.deepEqual(response, {status: 200, payload: {running: true, phase: 'Fetching NVD'}});
});

test('feed route module validates refresh intervals before updating the scheduler', async () => {
  let response;
  let configured = 0;
  const handled = await handleFeedRoutes({
    req: {method: 'POST'}, res: {}, u: {pathname: '/api/schedule'},
    a: {user: {role: 'admin'}}, requireRole: () => true,
    body: async () => ({refreshMinutes: 5, autoRefresh: true}),
    feedRefreshScheduler: {configureAutoRefresh: () => {configured += 1;}},
    send: (_res, status, payload) => {response = {status, payload};}
  });
  assert.equal(handled, true);
  assert.equal(configured, 0);
  assert.equal(response.status, 400);
  assert.match(response.payload.error, /between 15 and 1440/);
});
