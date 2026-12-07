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

test('CSV inventory upload saves rows and queues impact scan instead of running scan inside the request', () => {
  const server = readServerSource();
  const start = server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){");
  const end = server.indexOf('/* bulk-inventory-async-scan-v1 */', start);
  assert.ok(start >= 0 && end > start, 'inventory upload route must exist');

  const route = server.slice(start, end);
  assert.ok(route.includes("typeof b.csv==='string'"));
  assert.ok(route.includes('impactScanScheduler.queueInventoryUploadScan(added.length,productMaster.name,added.map(x=>x.component))'));
  assert.ok(route.includes('jobId:scanJob.jobId'));
  assert.ok(route.includes('scanQueued:true'));
  assert.equal(route.includes('const results=scan()'), false);

  const inventoryRoutes = readRouteSource('inventory.js');
  assert.match(inventoryRoutes, /u\.pathname\s*===\s*['"]\/api\/inventory-upload\/status['"]/);
  assert.ok(server.includes('impactScanStatusSnapshot:impactScanScheduler.snapshot'));
});

test('Inventory CSV upload sends plain UTF-8 text and shows asynchronous scan progress', () => {
  const html = readFrontendSource();
  assert.ok(html.includes('bulk-inventory-text-upload-v1'));
  assert.ok(html.includes('const csv=await file.text()'));
  assert.ok(html.includes("api('/api/inventory-upload',{csv,teamId,productId,spocId})"));
  assert.ok(html.includes("request('/api/inventory-upload/status')"));
  assert.ok(html.includes('inventoryScanProgressBanner'));
  assert.ok(html.includes('Impact analysis running:'));

  const start = html.indexOf('const csv=await file.text()');
  const end = html.indexOf('/* bulk-inventory-text-upload-v1 */', start);
  const handler = html.slice(start, end);
  assert.equal(handler.includes('arrayBuffer()'), false);
  assert.equal(handler.includes('btoa('), false);
  assert.ok(handler.includes("window.refreshThreaviseDataOnce('inventory:'+result.jobId)"),
    'inventory refresh must wait until feed refresh is complete');
  assert.ok(
    handler.indexOf("window.refreshThreaviseDataOnce('inventory:'+result.jobId)") < handler.indexOf('monitorInventoryUploadScan(result.jobId)'),
    'inventory table refresh must be requested after upload save and before scan monitoring'
  );
});
