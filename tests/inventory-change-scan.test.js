'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createImpactScanScheduler } = require('../src/services/impact-scan-scheduler');
const { impactIdentityKeys, buildAdvisoryIdentityIndex } = require('../src/services/impact-scanner');
const { norm } = require('../src/domain/versioning');


test('component matching does not confuse the owning application product with the affected software', () => {
  const inventoryKeys = impactIdentityKeys({
    product: 'Finance Portal',
    component: 'Google Chrome'
  }, norm, true);
  const advisoryKeys = impactIdentityKeys({
    vendor: 'Google',
    product: 'Chrome',
    component: 'Chrome',
    aliases: 'Google Chrome'
  }, norm);
  assert.ok(inventoryKeys.includes('google chrome'));
  assert.equal(inventoryKeys.includes('finance portal'), false);
  assert.ok(advisoryKeys.includes('google chrome'));
});

test('inventory changes merge into one component-scoped scan while feeds are busy', () => {
  const settings = {};
  const scanCalls = [];
  const scheduler = createImpactScanScheduler({
    getSettings: () => settings,
    saveSettings: () => {},
    isFeedRunBusy: () => true,
    scan: async options => { scanCalls.push(options); return []; }
  });

  const first = scheduler.queueInventoryChangeScan('Payments API', ['OpenSSL', 'Nginx']);
  const second = scheduler.queueInventoryChangeScan('Payments API', ['nginx', 'curl']);

  assert.equal(first.status, 'Queued');
  assert.equal(first.waitingForFeeds, true);
  assert.equal(first.source, 'inventory-change');
  assert.equal(second.jobId, first.jobId);
  assert.equal(second.status, 'Queued');
  assert.equal(second.waitingForFeeds, true);
  assert.equal(second.product, 'Payments API');
  assert.deepEqual(new Set(second.components), new Set(['openssl', 'nginx', 'curl']));
  assert.equal(scanCalls.length, 0);
  assert.equal(settings.impactScanJobStatus.status, 'Queued');
});



test('a feed-triggered full scan includes inventory added while the feed lock is held', () => {
  let feedBusy = true;
  const scheduler = createImpactScanScheduler({
    getSettings: () => ({}),
    saveSettings: () => {},
    isFeedRunBusy: () => feedBusy,
    scan: async () => []
  });

  const feedJob = scheduler.queueImpactScanJob({source: 'feed-refresh'});
  const inventoryJob = scheduler.queueInventoryChangeScan('IT-INFRA', ['Google Chrome'], 'inventory-single-change');

  assert.equal(feedJob.status, 'Queued');
  assert.equal(feedJob.waitingForFeeds, true);
  assert.equal(inventoryJob.jobId, feedJob.jobId);
  assert.equal(inventoryJob.components, null, 'the queued full scan must remain a full scan');
  assert.equal(inventoryJob.waitingForFeeds, true);
  assert.equal(inventoryJob.source, 'inventory-single-change');
});

test('inventory changes arriving during a full scan are processed in a serialized follow-up scan', async () => {
  const previousTestMode = process.env.TREAVISE_SCAN_TEST_MODE;
  process.env.TREAVISE_SCAN_TEST_MODE = '1';
  let feedBusy = true;
  let activeScans = 0;
  let maxActiveScans = 0;
  const calls = [];
  let releaseFirst;
  let releaseSecond;
  const firstGate = new Promise(resolve => { releaseFirst = resolve; });
  const secondGate = new Promise(resolve => { releaseSecond = resolve; });

  const scheduler = createImpactScanScheduler({
    getSettings: () => ({}),
    saveSettings: () => {},
    isFeedRunBusy: () => feedBusy,
    scan: async options => {
      activeScans += 1;
      maxActiveScans = Math.max(maxActiveScans, activeScans);
      calls.push(options);
      try {
        if (calls.length === 1) await firstGate;
        else if (calls.length === 2) await secondGate;
      } finally {
        activeScans -= 1;
      }
    }
  });

  const waitFor = async (condition, message) => {
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline) {
      if (condition()) return;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    throw new Error(message);
  };

  try {
    const feedJob = scheduler.queueImpactScanJob({source: 'feed-refresh'});
    feedBusy = false;
    scheduler.schedule();
    await waitFor(() => calls.length === 1, 'The queued full scan did not start.');

    const inventoryJob = scheduler.queueInventoryChangeScan('IT-INFRA', ['Google Chrome'], 'inventory-single-change');
    assert.equal(inventoryJob.jobId, feedJob.jobId);
    assert.equal(inventoryJob.status, 'Running');
    assert.equal(inventoryJob.queued, true);
    assert.deepEqual(inventoryJob.pendingComponents, ['google chrome']);

    releaseFirst();
    await waitFor(() => calls.length === 2, 'The targeted follow-up scan did not start.');
    assert.deepEqual(calls[0], {source: 'feed-refresh'});
    assert.deepEqual(calls[1], {components: ['google chrome'], source: 'inventory-single-change'});
    assert.equal(maxActiveScans, 1, 'two impact scans must never run concurrently');

    releaseSecond();
    await waitFor(() => scheduler.snapshot().status === 'Completed', 'The follow-up scan did not complete.');
    assert.equal(activeScans, 0);
    assert.equal(maxActiveScans, 1);
  } finally {
    releaseFirst();
    releaseSecond();
    if (previousTestMode === undefined) delete process.env.TREAVISE_SCAN_TEST_MODE;
    else process.env.TREAVISE_SCAN_TEST_MODE = previousTestMode;
  }
});

test('large Google Chrome advisory indexes yield to the event loop while they are built', async () => {
  const advisories = Array.from({length: 1500}, (_, index) => ({
    cve: 'CVE-2026-' + String(index + 1).padStart(6, '0'),
    component: 'Google Chrome'
  }));
  let eventLoopContinued = false;
  setImmediate(() => { eventLoopContinued = true; });

  const index = await buildAdvisoryIdentityIndex(advisories, norm);

  assert.equal(eventLoopContinued, true);
  assert.equal(index.get('google chrome').length, advisories.length);
});
