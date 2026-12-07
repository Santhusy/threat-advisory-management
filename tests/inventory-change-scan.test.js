'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createImpactScanScheduler } = require('../src/services/impact-scan-scheduler');
const { impactIdentityKeys } = require('../src/services/impact-scanner');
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

