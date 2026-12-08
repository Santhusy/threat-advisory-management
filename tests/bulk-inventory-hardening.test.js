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

test('Bulk CSV inventory upload and SBOM import are removed from the application', () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  assert.equal(server.includes("u.pathname==='/api/inventory-upload'"), false);
  assert.equal(server.includes('inventory-csv-upload'), false);
  assert.equal(server.includes('parseCsv'), false);
  assert.equal(frontend.includes('async function uploadCsv(event)'), false);
  assert.equal(frontend.includes('Bulk inventory upload'), false);
  assert.equal(frontend.includes('SBOM import'), false);
  assert.equal(frontend.includes('Preview SBOM'), false);
  assert.ok(frontend.includes('api("/api/inventory-analysis-status?ids="'));
});
