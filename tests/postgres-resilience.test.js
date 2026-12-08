'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  readFrontendSource,
  readServerSource,
  readServiceSource
} = require('./helpers/application-source');

const server = readServerSource();
const storage = require('../src/storage/postgres-state-store').createPostgresStateStore({ connectionString: '' });
const worker = readServiceSource('inventory-impact-worker.js');
const scanScheduler = readServiceSource('impact-scan-scheduler.js');
const frontend = readFrontendSource();

test('idle inventory worker sleeps on an empty queue and schedules durable pending work', () => {
  assert.doesNotMatch(worker, /pollIntervalMs/);
  assert.ok(worker.includes('queue.getNextImpactJobDelay(leaseMs)'));
  assert.ok(worker.includes('No durable job means no polling.'));
  assert.ok(worker.includes('retryIntervalMs = 15 * 1000'));
  assert.ok(worker.includes('failedJobRetryIntervalMs = 60 * 1000'));
  assert.ok(worker.includes('if (cycleFailed) schedule(retryIntervalMs)'));
  assert.ok(server.includes('inventoryImpactWorker?.wake()'));
});

test('inventory worker is woken when feed and impact scan gates are cleared', () => {
  assert.ok(server.includes('if(inventoryImpactWorker)inventoryImpactWorker.wake()'));
  assert.ok(server.includes('onIdle:()=>inventoryImpactWorker?.wake()'));
  assert.ok(scanScheduler.includes('onIdle = () => {}'));
  assert.ok(scanScheduler.includes('onIdle()'));
});

test('PostgreSQL connection interruptions are retried without exposing credentials', () => {
  assert.equal(storage.enabled, false, 'test uses JSON mode and must not open an external PostgreSQL connection');
  const storeSource = require('node:fs').readFileSync('src/storage/postgres-state-store.js', 'utf8');
  assert.ok(storeSource.includes('withConnectionRetry'));
  assert.ok(storeSource.includes("'57P01'"));
  assert.ok(storeSource.includes("'08006'"));
  assert.ok(storeSource.includes("'CONNECTION_CLOSED'"));
  assert.ok(storeSource.includes("withConnectionRetry('get-session'"));
  assert.ok(storeSource.includes("withConnectionRetry('flush-storage'"));
  assert.ok(storeSource.includes("withConnectionRetry('claim-impact-job'"));
  assert.ok(storeSource.includes("withConnectionRetry('complete-impact-job'"));
  assert.ok(storeSource.includes("withConnectionRetry('fail-impact-job'"));
  assert.ok(storeSource.includes("withConnectionRetry('heartbeat-impact-job'"));
  assert.ok(storeSource.includes('postgresModule.default || postgresModule'));
  assert.ok(storeSource.includes('WHERE status = \'Processing\' AND locked_by = ${worker}'));
  assert.ok(storeSource.includes('relationalWorkspaceStore.writePrepared'));
  assert.ok(storeSource.includes('async function checkHealth(options = {})'));
  assert.ok(storeSource.includes('const probeSql = createClient(connectionString'));
  assert.ok(storeSource.includes('probeSql.end({ timeout: 1 })'));
});

test('Super Admin storage diagnostics are bounded and available from React Configurations', () => {
  assert.ok(server.includes("u.pathname==='/api/admin/storage-health'"));
  const routeStart = server.indexOf("u.pathname==='/api/admin/storage-health'");
  const authGate = server.indexOf("const a=await requireAuth(req,res);if(!a)return;");
  const routeEnd = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config')", routeStart);
  assert.ok(routeStart >= 0 && authGate > routeStart);
  assert.ok(routeEnd > routeStart);
  const route = server.slice(routeStart, routeEnd);
  assert.ok(route.includes('cachedSessionUser(req)'));
  assert.ok(route.includes("healthUser.role!=='superadmin'"));
  assert.ok(route.includes('postgresStateStore.checkHealth({timeoutMs:8000})'));
  assert.ok(route.includes('probeTimeoutMs=11000'));
  assert.equal(route.includes('connectionString'), false);
  assert.ok(!/password\s*:/i.test(route));
  assert.ok(frontend.includes('api("/api/admin/storage-health")'));
  assert.ok(frontend.includes('function checkStorageHealth()'));
  assert.ok(frontend.includes('Super Admin'));
});
