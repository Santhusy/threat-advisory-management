'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  readFrontendSource,
  readMarkup,
  readServerSource,
  readServiceSource
} = require('./helpers/application-source');

const server = readServerSource();
const storage = require('../src/storage/postgres-state-store').createPostgresStateStore({ connectionString: '' });
const worker = readServiceSource('inventory-impact-worker.js');
const scanScheduler = readServiceSource('impact-scan-scheduler.js');
const frontend = readFrontendSource();
const markup = readMarkup();

test('idle inventory worker backs off beyond Neon scale-to-zero and still has fast retry paths', () => {
  assert.doesNotMatch(worker, /pollIntervalMs/);
  assert.ok(worker.includes('queue.getNextImpactJobDelay(leaseMs)'));
  assert.ok(worker.includes('No durable job means no polling.'));
  assert.match(worker, /retryIntervalMs\\s*=\\s*15\\s*\\*\\s*1000/);
  assert.match(worker, /failedJobRetryIntervalMs\\s*=\\s*60\\s*\\*\\s*1000/);
  assert.match(worker, /if \\(cycleFailed\\) schedule\\(retryIntervalMs\\)/);
  assert.match(worker, /retryIntervalMs\s*=\s*15\s*\*\s*1000/);
  assert.match(worker, /failedJobRetryIntervalMs\s*=\s*60\s*\*\s*1000/);
  assert.match(worker, /const nextDelay = cycleFailed \? retryIntervalMs/);
  assert.ok(server.includes('inventoryImpactWorker?.wake()'), 'new inventory saves must still wake the worker immediately');
});

test('inventory worker is woken when feed and impact scan gates are cleared', () => {
  assert.ok(server.includes('if(inventoryImpactWorker)inventoryImpactWorker.wake()'));
  assert.ok(server.includes('onIdle:()=>inventoryImpactWorker?.wake()'));
  assert.ok(scanScheduler.includes('onIdle = () => {}'));
  assert.ok(scanScheduler.includes('onIdle()'));
});

test('PostgreSQL operations recover from Neon idle-compute disconnects', () => {
  assert.ok(storage.enabled === false, 'test uses the JSON-mode store so no external Neon connection is opened');
  const storeSource = require('node:fs').readFileSync('src/storage/postgres-state-store.js', 'utf8');
  assert.ok(storeSource.includes('withConnectionRetry'));
  assert.ok(storeSource.includes("'57P01'"));
  assert.ok(storeSource.includes("'08006'"));
  assert.ok(storeSource.includes("withConnectionRetry('get-session'"));
  assert.ok(storeSource.includes("withConnectionRetry('flush-state-documents'"));
  assert.ok(storeSource.includes('async function checkHealth()'));
});

test('Super Admin can check the running application database target without exposing credentials', () => {
  assert.ok(server.includes("u.pathname==='/api/admin/storage-health'"));
  const routeStart = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/admin/storage-health')");
  const routeEnd = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config')", routeStart);
  assert.ok(routeStart >= 0 && routeEnd > routeStart);
  const route = server.slice(routeStart, routeEnd);
  assert.ok(route.includes("requireRole(a,res,['superadmin'])"));
  assert.ok(route.includes('postgresStateStore.checkHealth()'));
  assert.ok(!route.includes('connectionString'));
  assert.ok(!/password\\s*:/i.test(route));
  assert.ok(markup.includes('id="storageHealthStatus"'));
  assert.ok(markup.includes('onclick="checkStorageHealth()"'));
  assert.ok(frontend.includes("api('/api/admin/storage-health'"));
  assert.ok(frontend.includes('Database connection check failed.'));
});
