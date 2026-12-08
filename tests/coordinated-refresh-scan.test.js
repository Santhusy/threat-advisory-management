'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const server = readServerSource();
const app = readFrontendSource('App.jsx');
const modules = readFrontendSource('ModulePages.jsx');
const scheduler = readServiceSource('impact-scan-scheduler.js');
const feedScheduler = readServiceSource('feed-refresh-scheduler.js');
const feedIngestion = readServiceSource('feed-ingestion.js');

test('feed-triggered impact scans are queued through the shared impact scan scheduler', () => {
  assert.ok(feedIngestion.includes("queueImpactScan({source:'feed-refresh'})"));
  assert.ok(feedIngestion.includes('scanQueued:impactScan.scanQueued'));
  assert.equal(feedIngestion.includes('const rows=scan()'), false);
  assert.ok(server.includes('queueImpactScan:options=>{if(!impactScanScheduler)'));
});

test('inventory changes are saved with durable per-component jobs', () => {
  const store = fs.readFileSync('src/storage/postgres-state-store.js', 'utf8');
  const worker = readServiceSource('inventory-impact-worker.js');
  assert.ok(server.includes('persistInventoryAndQueueImpact'));
  assert.ok(server.includes("persistInventoryAndQueueImpact(added,'inventory-add')"));
  assert.ok(server.includes("persistInventoryAndQueueImpact([item],'inventory-update')"));
  assert.ok(server.includes("persistInventoryAndQueueImpact(added,'inventory-csv-upload')"));
  assert.ok(server.includes("persistDocumentAndEnqueueImpactJobs('workspace',db,jobs)"));
  assert.ok(store.includes('CREATE TABLE IF NOT EXISTS threavise_impact_jobs'));
  assert.ok(store.includes('FOR UPDATE SKIP LOCKED'));
  assert.ok(worker.includes('queue.claimImpactJob'));
  assert.ok(worker.includes('queue.completeImpactJob'));
  assert.ok(server.includes("u.pathname==='/api/inventory-analysis-status'"));
});

test('feed refresh and inventory analysis remain independent and coordinate scanner access', () => {
  assert.ok(server.includes('isFeedRunBusy:()=>feedRunBusy||!!inventoryImpactWorker?.isActive()'));
  assert.ok(server.includes('canRun:()=>!feedRunBusy&&!impactScanScheduler?.isActive()'));
  assert.ok(server.includes('inventoryImpactWorker.start()'));
  assert.ok(feedIngestion.includes("queueImpactScan({source:'feed-refresh'})"));
  assert.ok(feedScheduler.includes('impactScanScheduler.isActive()'));
});

test('React Product Inventory presents component-level automatic analysis state', () => {
  assert.ok(modules.includes('/api/inventory-analysis-status?ids='));
  assert.ok(modules.includes('analysisStatus'));
  assert.ok(modules.includes('New or updated components are automatically compared'));
  assert.ok(modules.includes('Loading Product Inventory'));
});

test('React inventory view uses paginated, team-scoped inventory data', () => {
  assert.ok(modules.includes('/api/inventory-items?'));
  assert.ok(modules.includes('pageSize'));
  assert.ok(modules.includes('teamFilter'));
  assert.ok(modules.includes('productFilter'));
});

test('React feed screen polls status and exposes a manual refresh action', () => {
  assert.ok(modules.includes('/api/feeds/status'));
  assert.ok(modules.includes('/api/feeds/refresh'));
  assert.ok(modules.includes('window.setInterval'));
  assert.ok(modules.includes('refreshFeeds'));
});

test('React dashboard refresh remains bounded and does not poll the complete workspace', () => {
  assert.ok(app.includes('/api/dashboard-summary'));
  assert.ok(app.includes('60000'));
  assert.equal(app.includes('/api/dashboard-data'), false);
  assert.equal(app.includes('/api/data'), false);
});

test('inventory scan jobs persist the due time and resume after restart', () => {
  assert.ok(scheduler.includes('settings.impactScanJobStatus=impactScanStatusSnapshot()'));
  assert.ok(scheduler.includes('restoredImpactScanJob'));
  assert.ok(scheduler.includes('Resuming an interrupted impact scan.'));
  assert.ok(scheduler.includes("if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()"));
  assert.ok(scheduler.includes('pendingDueAt'));
  assert.ok(scheduler.includes('saveSettings()'));
});

test('feed refresh has priority and scan scheduling resumes only after feed completion', () => {
  assert.ok(scheduler.includes('if(isFeedRunBusy()){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true}'));
  assert.ok(server.includes('if(impactScanScheduler)impactScanScheduler.schedule()'));
  assert.ok(server.includes('impactScanScheduler.isActive()'));
  assert.ok(server.includes('impactScanScheduler.status().running'));
  assert.ok(feedScheduler.includes('setTimeoutImpl(configureAutoRefresh, 60000)'));
});

test('incremental follow-up scans merge uploads and retain one visible job until queued components finish', () => {
  assert.ok(scheduler.includes('pendingComponents'));
  assert.ok(scheduler.includes('pendingDueAt'));
  assert.ok(scheduler.includes('mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components)'));
  assert.ok(scheduler.includes('await scan(components?{components}:{})'));
  assert.ok(scheduler.includes("status:'Queued',queued:true,running:false"));
});

test('coordinated scan scheduling is part of tracked source and CI uses the short test debounce', () => {
  const build = fs.readFileSync('build.sh', 'utf8');
  assert.ok(scheduler.includes('threavise-coordinated-scan-debounce-v1'));
  assert.ok(scheduler.includes("process.env.TREAVISE_SCAN_TEST_MODE==='1')return 25"));
  assert.ok(scheduler.includes("source==='inventory-single-change'||normalizeImpactScanComponents(components).length<=1?500:300000"));
  assert.ok(build.includes("find src -type f -name '*.js'"));
  assert.ok(build.includes('TREAVISE_SCAN_TEST_MODE=1 npm test'));
});
