'use strict';

const {
  readRouteSource, readServerSource, readServiceSource
} = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const server = readServerSource();
const scanner = readServiceSource('impact-scanner.js');
const scheduler = readServiceSource('impact-scan-scheduler.js');
const inventoryRoutes = readRouteSource('inventory.js');

test('impact scan yields to the Node.js event loop in bounded batches', () => {
  const start = scanner.indexOf('async function scan(options = {}) {');
  const end = scanner.indexOf('return { scan };', start);
  assert.ok(start >= 0 && end > start, 'the extracted impact scan implementation must be present');

  const scan = scanner.slice(start, end);
  assert.ok(scan.includes('await new Promise(resolve=>setImmediate(resolve))'), 'scan must yield to the event loop');
  assert.ok(scan.includes('__impactScanned%5===0'), 'scan must yield after bounded advisory batches');
  assert.ok(scan.includes('__impactMatches%200===0'), 'scan must yield during large inventory-match batches');
  assert.ok(scan.includes('updateImpactScanProgress('), 'scan must publish progress');
  assert.ok(scan.includes('scanComponents'), 'scan should accept a targeted component set');
  assert.ok(scan.includes('scanAdvisories'), 'scan should evaluate only matching advisories during an inventory upload');
  assert.ok(scan.includes('allPreviousResults.filter'), 'targeted scans must retain unrelated historical findings without copying the full result set');
  assert.ok(scan.includes('for(const old of previousScanResults)'), 'targeted scans should build previous-result maps only from the selected component');
  assert.ok(scan.includes('advisoryRowsForComponents'), 'component backfills should use the cached advisory identity index');
  assert.ok(scan.includes('if(!scanComponents)dedupeAdvisoryRecords()'), 'component backfills must not deduplicate the complete historical advisory dataset');
  assert.ok(scan.includes('impactIdentityKeys'), 'component matching should include normalized identity aliases');
  assert.ok(
    scan.includes('filter(x=>!scanComponents||scanComponents.has(norm(x.component)))'),
    'targeted scans should limit inventory indexing to uploaded components'
  );
});

test('manual scans and bulk inventory uploads share one restart-safe scan scheduler', () => {
  assert.ok(scheduler.includes('function queueImpactScanJob('));
  assert.ok(scheduler.includes('function queueInventoryUploadScan('));
  assert.ok(scheduler.includes('settings.impactScanJobStatus=impactScanStatusSnapshot()'),
    'scan job status must be persisted');
  assert.ok(scheduler.includes('Resuming an interrupted impact scan.'),
    'queued/running scans must be recoverable after restart');
  assert.ok(scheduler.includes('function recoveredComponents(job)'),
    'a restart must recover components queued during an active scan');
  assert.ok(scheduler.includes("if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()"),
    'interrupted queued scans must resume on server startup');
  assert.ok(scheduler.includes('function waitForImpactScanJob('));
  assert.match(inventoryRoutes, /u\.pathname\s*===\s*['"]\/api\/scan\/status['"]/);
  assert.match(inventoryRoutes, /u\.pathname\s*===\s*['"]\/api\/inventory-upload\/status['"]/);
  assert.ok(server.includes('createImpactScanScheduler('));
  assert.ok(server.includes('impactScanScheduler.queueImpactScanJob({source:\'manual\'})'));
  assert.ok(server.includes('await impactScanScheduler.waitForJob(job.jobId)'));
  assert.ok(server.includes('impactScanScheduler.queueInventoryUploadScan('));
});

test('feed refresh is coordinated with the extracted impact scan scheduler', () => {
  assert.ok(server.includes('impactScanScheduler.isActive()'));
  assert.ok(server.includes('impactScanScheduler.status().running'));
  assert.ok(server.includes('if(impactScanScheduler)impactScanScheduler.schedule()'));
});

test('the tracked build validates all extracted JavaScript services', () => {
  const build = fs.readFileSync('build.sh', 'utf8');
  assert.ok(build.includes("find src -type f -name '*.js'"));
  assert.ok(build.includes('node --check "$asset"'));
  for (const module of ['impact-scanner.js', 'impact-scan-scheduler.js']) {
    assert.ok(fs.existsSync('src/services/' + module), 'Missing extracted module: ' + module);
  }
});
