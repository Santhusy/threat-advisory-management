'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

const modules = readFrontendSource('ModulePages.jsx');
const server = readServerSource();

test('React Product and Inventory tabs load their own data through dedicated APIs', () => {
  assert.ok(modules.includes('function ProductManagementPage({ user, initialTab })'));
  assert.ok(modules.includes('function ProductsPage({ user })'));
  assert.ok(modules.includes('function InventoryPage({ user })'));
  assert.ok(modules.includes('/api/products'));
  assert.ok(modules.includes('/api/inventory-items?'));
  assert.ok(modules.includes('Loading Product Inventory'));
  assert.ok(modules.includes('Unable to load Product Inventory'));
});

test('Product Inventory has a compact team-scoped API independent of dashboard data', () => {
  const routeStart = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/inventory-items')");
  const routeEnd = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/products')", routeStart);
  assert.ok(routeStart >= 0);
  assert.ok(routeEnd > routeStart);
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

test('existing Product Inventory records without analysis status are queued once at startup', () => {
  assert.match(server, /startup-inventory-backfill/);
  assert.match(server, /!item\.analysisStatus/);
  assert.match(server, /persistInventoryAndQueueImpact\(unanalysedInventory/);
});
