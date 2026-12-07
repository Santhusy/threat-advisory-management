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

test('idle inventory worker sleeps on an empty queue and schedules durable pending work', () => {
  assert.doesNotMatch(worker, /pollIntervalMs/);
  assert.ok(worker.includes('queue.getNextImpactJobDelay(leaseMs)'));
  assert.ok(worker.includes('No durable job means no polling.'));
  assert.ok(worker.includes('retryIntervalMs = 15 * 1000'));
  assert.ok(worker.includes('failedJobRetryIntervalMs = 60 * 1000'));
  assert.ok(worker.includes('if (cycleFailed) schedule(retryIntervalMs)'));
  assert.ok(server.includes('inventoryImpactWorker?.wake()'), 'new inventory saves must wake the worker immediately');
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
  assert.ok(storeSource.includes("withConnectionRetry('flush-storage'"));
  assert.ok(storeSource.includes("relationalWorkspaceStore.writePrepared"));
  assert.ok(storeSource.includes('async function checkHealth(options = {})'));
  assert.ok(storeSource.includes("const probeSql = createClient(connectionString"));
  assert.ok(storeSource.includes("probeSql.end({ timeout: 1 })"));
});

test('Super Admin database diagnostics bypass database-backed session lookup and always return a bounded response', () => {
  assert.ok(server.includes("u.pathname==='/api/admin/storage-health'"));
  const routeStart = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/admin/storage-health')");
  const authGate = server.indexOf("const a=await requireAuth(req,res);if(!a)return;");
  const routeEnd = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config')", routeStart);
  assert.ok(routeStart >= 0 && authGate > routeStart, 'health route must run before database-backed session validation');
  assert.ok(routeEnd > routeStart);
  const route = server.slice(routeStart, routeEnd);
  assert.ok(route.includes('cachedSessionUser(req)'));
  assert.ok(route.includes("healthUser.role!=='superadmin'"));
  assert.ok(route.includes('postgresStateStore.checkHealth({timeoutMs:8000})'));
  assert.ok(route.includes('probeTimeoutMs=11000'));
  assert.ok(route.includes('timedOut?504:503'));
  assert.ok(!route.includes('connectionString'));
  assert.ok(!/password\\s*:/i.test(route));
  assert.ok(markup.includes('id="storageHealthStatus"'));
  assert.ok(markup.includes('id="storageHealthButton"'));
  assert.ok(markup.includes('onclick="checkStorageHealth()"'));
  assert.ok(frontend.includes("api('/api/admin/storage-health'"));
  assert.ok(frontend.includes("undefined,'GET',14000"));
  assert.ok(frontend.includes('button.disabled=true'));
  assert.ok(frontend.includes('button.disabled=false'));
  assert.ok(frontend.includes('Request timed out after '));
  const apiStart = frontend.indexOf('async function api(url,body,method,timeoutMs=0){');
  const apiEnd = frontend.indexOf('function showAuth(setup){',apiStart);
  const apiHelper = frontend.slice(apiStart,apiEnd);
  assert.ok(apiHelper.indexOf('result=await response.json()') < apiHelper.indexOf('if(timer)window.clearTimeout(timer)'),
    'browser request timeout must remain active while reading the response body');
});
