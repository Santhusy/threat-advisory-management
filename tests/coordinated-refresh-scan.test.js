'use strict';

const {
  readFrontendSource, readServerSource, readServiceSource
} = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const server = readServerSource();
const scheduler = readServiceSource('impact-scan-scheduler.js');
const feedScheduler = readServiceSource('feed-refresh-scheduler.js');
const feedIngestion = readServiceSource('feed-ingestion.js');

test('feed-triggered impact scans are queued through the shared impact scan scheduler', () => {
  assert.ok(feedIngestion.includes("queueImpactScan({source:'feed-refresh'})"));
  assert.ok(feedIngestion.includes('scanQueued:impactScan.scanQueued'));
  assert.equal(feedIngestion.includes('const rows=scan()'), false,
    'feed ingestion must not start an independent asynchronous scan');
  assert.ok(server.includes('queueImpactScan:options=>{if(!impactScanScheduler)'));
});

test('inventory uploads debounce for 300 seconds and reset the due time on every upload', () => {
  assert.ok(scheduler.includes('function queueInventoryUploadScan(imported,productName,components)'));
  assert.ok(scheduler.includes('function inventoryChangeDebounceMs(components,source)'));
  assert.ok(scheduler.includes('debounceMs:inventoryChangeDebounceMs(components,source)'));
  assert.ok(scheduler.includes("process.env.TREAVISE_SCAN_TEST_MODE==='1')return 25"));
  assert.ok(scheduler.includes("source==='inventory-single-change'||normalizeImpactScanComponents(components).length<=1?500:300000"));
  assert.ok(scheduler.includes("return queueInventoryChangeScan(productName,components,'inventory-upload',imported)"));
  assert.ok(scheduler.includes('dueAt=new Date(Date.now()+Math.max(0,Number(meta.debounceMs)||0)).toISOString()'));
  assert.ok(scheduler.includes('const mergedComponents=mergeImpactScanComponents(impactScanJobStatus.components,components)'));
  assert.ok(scheduler.includes('components:mergedComponents,source:mergedSource'));
});


test('single component changes start promptly while multi-component batches retain the debounce window', () => {
  assert.ok(scheduler.includes("source==='inventory-single-change'||normalizeImpactScanComponents(components).length<=1?500:300000"));
  assert.ok(server.includes("added.length===1?'inventory-single-change':'inventory-bulk-change'"));
  assert.ok(server.includes("queueInventoryChangeScan(product.name,[previousComponent,component],'inventory-single-change')"));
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
  assert.ok(feedScheduler.includes('impactScanScheduler.isActive()'));
  assert.ok(feedScheduler.includes('setTimeoutImpl(configureAutoRefresh, 60000)'));
  assert.ok(feedScheduler.includes('impactScanScheduler.status().running'));
});

test('incremental follow-up scans merge uploads and retain the same visible job until all queued components finish', () => {
  assert.ok(scheduler.includes('pendingComponents'));
  assert.ok(scheduler.includes('pendingDueAt'));
  assert.ok(scheduler.includes('mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components)'));
  assert.ok(scheduler.includes('await scan(components?{components}:{})'));
  assert.ok(scheduler.includes("status:'Queued',queued:true,running:false"));
});

test('completed inventory scans refresh shared workspace data on every active page', () => {
  const html = readFrontendSource();
  const start = html.indexOf('window.monitorInventoryUploadScan=async function(jobId){');
  const end = html.indexOf('/* bulk-inventory-text-upload-v1 */', start);
  assert.ok(start >= 0 && end > start, 'inventory scan monitor must be present');
  const monitor = html.slice(start, end);
  assert.ok(monitor.includes("if(state.status==='Completed')"));
  assert.ok(monitor.includes('window.refreshThreaviseDataOnce(refreshKey)'),
    'a completed inventory scan must refresh the shared results cache');
  assert.ok(monitor.includes("if(!refreshed&&!window.__threaviseRefreshGate?.paused&&typeof reload==='function')await reload()"),
    'the monitor must fall back to a direct workspace reload when the coordinator misses a short scan');
  assert.ok(monitor.includes('window.refreshInventoryImpactData(state.jobId)'),
    'the monitor must try the component delta before a full workspace reload');
  assert.ok(monitor.includes("active.id==='products'"),
    'the inventory page must redraw after the refreshed workspace is loaded');
});

test('single-component scan refresh uses a compact component delta instead of reloading the whole workspace', () => {
  const html = readFrontendSource();
  const start = html.indexOf('window.refreshInventoryImpactData=async function(jobId){');
  const end = html.indexOf('window.monitorInventoryUploadScan=async function(jobId){', start);
  assert.ok(start >= 0 && end > start, 'targeted inventory impact refresh helper must be present');
  const targeted = html.slice(start, end);
  assert.ok(targeted.includes('/api/inventory-impact-refresh?jobId='));
  assert.ok(targeted.includes('db.inventory='));
  assert.ok(targeted.includes('db.results='));
  assert.ok(targeted.includes('renderInventoryTable()'));
  assert.ok(targeted.includes('renderImpactResultsTable()'));
  assert.equal(/await reload\(\)/.test(targeted), false, 'targeted refresh must not download the whole workspace');
  assert.ok(html.includes("refreshKey.indexOf('scan:')===0"));
  assert.ok(html.includes('window.refreshInventoryImpactData(jobId)'));
});

test('automatic page data refresh is paused during feed and scan activity and refreshed after completion', () => {
  const html = readFrontendSource();
  assert.ok(html.includes('threavise-operation-refresh-coordinator-v1'));
  assert.ok(html.includes("request('/api/feeds/status')"));
  assert.ok(html.includes("request('/api/scan/status')"));
  assert.ok(html.includes('window.__threaviseRefreshGate?.paused'));
  assert.ok(html.includes('window.refreshThreaviseDataOnce'));
  assert.ok(html.includes('setInterval(poll,4000)'));
  assert.ok(html.includes("window.refreshThreaviseDataOnce('feed:'+completed.lastCompletedAt)"));
  assert.ok(html.includes('window.refreshThreaviseDataOnce(refreshKey)'));
  assert.ok(html.includes("const refreshKey='scan:'+String(state.jobId||jobId||'unknown')"));
});

test('coordinated scan scheduling is part of tracked source and CI uses the short test debounce', () => {
  const build = fs.readFileSync('build.sh', 'utf8');
  assert.ok(scheduler.includes('threavise-coordinated-scan-debounce-v1'));
  assert.ok(scheduler.includes("process.env.TREAVISE_SCAN_TEST_MODE==='1')return 25"));
  assert.ok(scheduler.includes("source==='inventory-single-change'||normalizeImpactScanComponents(components).length<=1?500:300000"));
  assert.ok(build.includes("find src -type f -name '*.js'"));
  assert.ok(build.includes('cp -a src/public/. public/'));
  assert.ok(build.includes('TREAVISE_SCAN_TEST_MODE=1 npm test'));
});
