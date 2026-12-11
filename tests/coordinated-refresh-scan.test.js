'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const frontend = readFrontendSource();
const server = readServerSource();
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
});

test('React Product Inventory uploads CSV and polls durable component analysis status', () => {
  assert.ok(frontend.includes('async function uploadCsv(event)'));
  assert.ok(frontend.includes('api("/api/inventory-upload"'));
  assert.ok(frontend.includes('const csv = await upload.file.text()'));
  assert.ok(frontend.includes('Impact analysis has been queued automatically.'));
  assert.ok(frontend.includes('api("/api/inventory-analysis-status?ids="'));
  assert.ok(frontend.includes('analysisStatus'));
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
  assert.ok(feedScheduler.includes('impact?.isActive?.()'));
  assert.ok(feedScheduler.includes('const BUSY_RETRY_MS = 60 * 1000;'));
  assert.ok(feedScheduler.includes('scheduleFeedRefresh(BUSY_RETRY_MS)'));
  assert.ok(feedScheduler.includes('return runScheduledRefresh();'));
  assert.ok(feedScheduler.includes('scheduleFeedRefresh(failure ? FAILURE_RETRY_MS : refreshIntervalMs())'));
  assert.ok(feedScheduler.includes('impactStatus.running || impactStatus.queued'));
});

test('incremental follow-up scans merge uploads and retain a visible job until queued components finish', () => {
  assert.ok(scheduler.includes('pendingComponents'));
  assert.ok(scheduler.includes('pendingDueAt'));
  assert.ok(scheduler.includes('mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components)'));
    assert.ok(scheduler.includes('await scan(components?{components,source:impactScanJobStatus.source}:{source:impactScanJobStatus.source})'));
  assert.ok(scheduler.includes("status:'Queued',queued:true,running:false"));
});

test('React inventory polling updates component analysis states without a full workspace reload', () => {
  assert.ok(frontend.includes('pendingKey = pendingIds.join(",")'));
  assert.ok(frontend.includes('api("/api/inventory-analysis-status?ids="'));
  assert.ok(frontend.includes('previous.inventory.map(item => byId.has(String(item.id))'));
  assert.ok(frontend.includes('document.visibilityState !== "visible"'));
});

test('React dashboard refresh is bounded and the server exposes compact page data', () => {
  const app = fs.readFileSync('frontend/src/App.jsx', 'utf8');
  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.ok(app.includes('}, 60000)'));
  assert.ok(app.includes('document.visibilityState'));
  assert.ok(server.includes("u.pathname==='/api/dashboard-summary'"));
  assert.ok(server.includes('watchlist:highRisk.slice(0,500)'));
});

test('coordinated scan scheduler is part of the build and CI uses the short test debounce', () => {
  const build = fs.readFileSync('build.sh', 'utf8');
  assert.ok(scheduler.includes('threavise-coordinated-scan-debounce-v1'));
  assert.ok(scheduler.includes("process.env.TREAVISE_SCAN_TEST_MODE==='1')return 25"));
  assert.ok(scheduler.includes("source==='inventory-single-change'||normalizeImpactScanComponents(components).length<=1?500:300000"));
  assert.ok(build.includes("find src -type f -name '*.js'"));
  assert.doesNotMatch(build, /src\/public|cp -a/);
  assert.ok(build.includes('TREAVISE_SCAN_TEST_MODE=1 npm test'));
});


test('inventory removal archives linked findings and preserves their audit history', () => {
  const source = readServiceSource('inventory-removal.js');
  assert.ok(source.includes("result.verdict = 'INVENTORY REMOVED'"));
  assert.ok(source.includes("result.status = 'N/A'"));
  assert.ok(source.includes("appendRemediationAudit(result, 'Inventory component removed'"));
  const server = readServerSource();
  assert.ok(server.includes('archiveInventoryFindings(db,removed,appendRemediationAudit)'));
  assert.ok(server.includes("String(row.verdict||'').toUpperCase()==='INVENTORY REMOVED'"));
});
