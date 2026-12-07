'use strict';

const {
  readFrontendSource, readRouteSource, readServerSource, readServiceSource
} = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('impact scan indexes inventory components instead of searching the full inventory for every advisory', () => {
  const scanner = readServiceSource('impact-scanner.js');
  assert.ok(scanner.includes('bulk-inventory-indexed-scan-v1'));
  assert.ok(scanner.includes('for(const key of impactIdentityKeys(item,norm,true))'));
  assert.ok(scanner.includes('inventoryByComponent.get(key)'));
  assert.ok(scanner.includes('productByName.get(norm(i.product))'));
  assert.ok(scanner.includes('ownerByIdentity.get(norm(i.owner))'));

  const start = scanner.indexOf('async function scan(options = {}) {');
  const end = scanner.indexOf('return { scan };', start);
  assert.ok(start >= 0 && end > start, 'the extracted impact scanner must expose its scan implementation');
  const scan = scanner.slice(start, end);
  assert.equal(scan.includes('allInventory.filter(i=>component===norm(i.component))'), false);
});

test('CSV inventory upload atomically saves rows and queues per-component analysis', () => {
  const server = readServerSource();
  const start = server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){");
  const end = server.indexOf('/* inventory-delta-import-with-automatic-analysis-v2 */', start);
  assert.ok(start >= 0 && end > start, 'inventory upload route must exist');
  const route = server.slice(start, end);
  assert.ok(route.includes("typeof b.csv==='string'"));
  assert.ok(route.includes("persistInventoryAndQueueImpact(added,'inventory-csv-upload')"));
  assert.ok(route.includes('analysisJobs'));
  assert.equal(route.includes('await scan('), false);
  const store = fs.readFileSync('src/storage/postgres-state-store.js', 'utf8');
  assert.ok(store.includes('persistDocumentAndEnqueueImpactJobs'));
  assert.ok(store.includes('threavise_impact_jobs'));
});

test('Inventory CSV upload shows automatic background analysis status', () => {
  const html = readFrontendSource();
  assert.ok(html.includes('bulk-inventory-text-upload-v1'));
  assert.ok(html.includes('const csv=await file.text()'));
  assert.ok(html.includes("api('/api/inventory-upload',{csv,teamId,productId,spocId})"));
  const start = html.indexOf('function uploadInventoryCsv()');
  const end = html.indexOf("document.getElementById('inventoryXlsx').onchange", start);
  const handler = html.slice(start, end);
  assert.equal(handler.includes('arrayBuffer()'), false);
  assert.equal(handler.includes('btoa('), false);
  assert.ok(handler.includes('applyInventorySaveResult(result)'));
  assert.ok(handler.includes('Impact analysis has been queued automatically.'));
});
test('Inventory CSV upload saves plain UTF-8 rows and leaves impact scanning to the user', () => {
  const html = readFrontendSource();
  assert.ok(html.includes('bulk-inventory-text-upload-v1'));
  assert.ok(html.includes('const csv=await file.text()'));
  assert.ok(html.includes("api('/api/inventory-upload',{csv,teamId,productId,spocId})"));
  assert.ok(html.includes('Run Impact Scan'));

  const start = html.indexOf('function uploadInventoryCsv()');
  const end = html.indexOf("document.getElementById('inventoryXlsx').onchange", start);
  const handler = html.slice(start, end);
  assert.equal(handler.includes('arrayBuffer()'), false);
  assert.equal(handler.includes('btoa('), false);
  assert.ok(handler.includes('applyInventorySaveResult(result)'));
  assert.ok(handler.includes('Run Impact Scan when you are ready.'));
  assert.equal(handler.includes('monitorInventoryUploadScan'), false);
  assert.equal(handler.includes('refreshThreaviseDataOnce'), false);
});
