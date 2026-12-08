'use strict';

const { readFrontendSource, readRouteSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('impact scan indexes inventory components instead of searching the full inventory for every advisory', () => {
  const scanner = readServiceSource('impact-scanner.js');
  assert.ok(scanner.includes('bulk-inventory-indexed-scan-v1'));
  assert.ok(scanner.includes('for(const key of impactIdentityKeys(item,norm,true))'));
  assert.ok(scanner.includes('inventoryByComponent.get(key)'));
  assert.ok(scanner.includes('productByName.get(norm(i.product))'));
  assert.ok(scanner.includes('ownerByIdentity.get(norm(i.owner))'));
  const start = scanner.indexOf('async function scan(options = {}) {');
  const end = scanner.indexOf('return { scan };', start);
  assert.ok(start >= 0 && end > start);
  assert.equal(scanner.slice(start, end).includes('allInventory.filter(i=>component===norm(i.component))'), false);
});

test('CSV inventory upload atomically saves rows and queues per-component analysis', () => {
  const server = readServerSource();
  const start = server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){");
  const end = server.indexOf('/* inventory-delta-import-with-automatic-analysis-v2 */', start);
  assert.ok(start >= 0 && end > start);
  const route = server.slice(start, end);
  assert.ok(route.includes("typeof b.csv==='string'"));
  assert.ok(route.includes("persistInventoryAndQueueImpact(added,'inventory-csv-upload')"));
  assert.ok(route.includes('analysisJobs'));
  assert.equal(route.includes('await scan('), false);
  const store = fs.readFileSync('src/storage/postgres-state-store.js', 'utf8');
  assert.ok(store.includes('persistDocumentAndEnqueueImpactJobs'));
  assert.ok(store.includes('threavise_impact_jobs'));
});

test('React Product Inventory uploads CSV as text and reports automatic background analysis', () => {
  const frontend = readFrontendSource();
  assert.ok(frontend.includes('async function uploadCsv(event)'));
  assert.ok(frontend.includes('const csv = await upload.file.text()'));
  assert.ok(frontend.includes('api("/api/inventory-upload"'));
  assert.ok(frontend.includes('Impact analysis has been queued automatically.'));
  assert.ok(frontend.includes('api("/api/inventory-analysis-status?ids="'));
  assert.ok(frontend.includes('analysisStatus'));
});
