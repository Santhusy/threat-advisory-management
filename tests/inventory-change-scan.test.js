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
