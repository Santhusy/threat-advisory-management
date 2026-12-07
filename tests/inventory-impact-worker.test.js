'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createPostgresStateStore } = require('../src/storage/postgres-state-store');
const { createInventoryImpactWorker } = require('../src/services/inventory-impact-worker');

function inventoryItem(id, updatedAt = '2026-12-07T10:00:00.000Z') {
  return { id, product: 'IT-INFRA', component: 'Google Chrome', version: '120.0', environment: 'Production', teamId: 'team-1', spocId: 'user-1', updatedAt, analysisStatus: 'Pending' };
}

function jobFor(item, jobId = 'job-1') {
  return {
    jobId,
    jobKey: item.id + ':' + item.updatedAt,
    componentId: item.id,
    inventoryRevision: item.updatedAt,
    product: item.product,
    component: item.component,
    scope: 'product',
    source: 'inventory-add',
    maxAttempts: 4
  };
}

test('inventory impact worker processes only the queued inventory ID and saves component findings', async () => {
  const store = createPostgresStateStore({ connectionString: '' });
  const item = inventoryItem('inventory-1');
  const db = { inventory: [item], onPremInventory: [], results: [] };
  await store.persistDocumentAndEnqueueImpactJobs('workspace', db, [jobFor(item)]);

  const worker = createInventoryImpactWorker({
    queue: store,
    getDb: () => db,
    saveDb: () => {},
    scan: async options => {
      assert.deepEqual(options, { inventoryItemIds: ['inventory-1'] });
      db.results = [{ id: 'finding-1', inventoryItemId: 'inventory-1', verdict: 'IMPACTED' }];
    },
    logger: { error: () => {}, warn: () => {} }
  });

  assert.equal(await worker.runOnce(), true);
  assert.equal(item.analysisStatus, 'Completed');
  assert.equal(item.analysisMatchCount, 1);
  assert.equal(db.results[0].inventoryItemId, item.id);
  assert.equal(store.getStatus().impactJobs[0].status, 'Completed');
});

test('inventory impact worker retries failed analysis without losing the saved component', async () => {
  const store = createPostgresStateStore({ connectionString: '' });
  const item = inventoryItem('inventory-2');
  const db = { inventory: [item], onPremInventory: [], results: [] };
  await store.persistDocumentAndEnqueueImpactJobs('workspace', db, [jobFor(item, 'job-2')]);

  const worker = createInventoryImpactWorker({
    queue: store,
    getDb: () => db,
    saveDb: () => {},
    scan: async () => { throw new Error('Temporary scanner failure'); },
    logger: { error: () => {}, warn: () => {} }
  });

  await worker.runOnce();
  assert.equal(item.analysisStatus, 'Pending');
  assert.equal(item.analysisError, 'Temporary scanner failure');
  assert.equal(store.getStatus().impactJobs[0].status, 'Pending');
  assert.equal(db.inventory.length, 1);
});

test('a stale inventory revision is skipped when a newer revision has been queued', async () => {
  const store = createPostgresStateStore({ connectionString: '' });
  const item = inventoryItem('inventory-3', '2026-12-07T11:00:00.000Z');
  const db = { inventory: [item], onPremInventory: [], results: [] };
  await store.persistDocumentAndEnqueueImpactJobs('workspace', db, [
    jobFor({ ...item, updatedAt: '2026-12-07T10:00:00.000Z' }, 'job-old')
  ]);
  let scans = 0;
  const worker = createInventoryImpactWorker({
    queue: store,
    getDb: () => db,
    saveDb: () => {},
    scan: async () => { scans += 1; },
    logger: { error: () => {}, warn: () => {} }
  });

  await worker.runOnce();
  assert.equal(scans, 0);
  assert.equal(item.analysisStatus, 'Pending');
  assert.equal(store.getStatus().impactJobs[0].status, 'Completed');
});
