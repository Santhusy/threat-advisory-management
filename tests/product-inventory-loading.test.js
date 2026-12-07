'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

const frontend = readFrontendSource();
const server = readServerSource();

test('Product and Inventory tabs reload their own data when selected', () => {
  assert.match(frontend, /function showModuleTab\(parent,tab\)[\s\S]*?if\(parent==='products'\)[\s\S]*?renderProducts\(\)[\s\S]*?loadInventoryData\(\)/);
  assert.match(frontend, /async function renderProducts\(\)[\s\S]*?api\('\/api\/products',undefined,'GET',15000\)/);
  assert.match(frontend, /async function loadInventoryData\(\)[\s\S]*?renderInventoryTable\(\)/);
  assert.match(frontend, /async function renderInventoryTable\(\)[\s\S]*?api\('\/api\/inventory-items\?'/);
  assert.match(frontend, /Loading Product Inventory/);
  assert.match(frontend, /Unable to load Product Inventory/);
});

test('Product Inventory has a compact team-scoped API independent of dashboard data', () => {
  const routeStart = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/inventory-items')");
  const routeEnd = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/products')", routeStart);
  assert.ok(routeStart >= 0, 'The dedicated inventory GET route must exist.');
  assert.ok(routeEnd > routeStart, 'The dedicated route must end before Product Management.');
  const route = server.slice(routeStart, routeEnd);
  assert.match(route, /isCrossTeamUser\(a\.user\)/);
  assert.match(route, /userTeamSet\(a\.user\)/);
  assert.match(route, /postgresStateStore\.listInventory\(queryOptions\)/);
  assert.match(route, /postgresStateStore\.listProducts\(/);
  assert.match(route, /requestedTeam/);
  assert.match(route, /pageSize/);
  assert.match(route, /visibleUsers\.map\(cleanUser\)/);
  assert.doesNotMatch(route, /advisories|results/);
});

test('Pre-existing Product Inventory records without analysis status are queued once at startup', () => {
  assert.match(server, /startup-inventory-backfill/);
  assert.match(server, /!item\.analysisStatus/);
  assert.match(server, /persistInventoryAndQueueImpact\(unanalysedInventory/);
});
