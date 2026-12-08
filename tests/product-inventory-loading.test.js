'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

const frontend = readFrontendSource();
const server = readServerSource();

test('React Product and Product Inventory use separate paginated APIs and load their own data', () => {
  assert.ok(frontend.includes('function ProductsPage({ user })'));
  assert.ok(frontend.includes('function InventoryPage({ user })'));
  assert.ok(frontend.includes('api("/api/products"'));
  assert.ok(frontend.includes('api("/api/inventory-items?"'));
  assert.ok(frontend.includes('Loading inventory…'));
  assert.ok(frontend.includes('No inventory components match this search.'));
  assert.ok(frontend.includes('ModuleError error={error} retry={load}'));
  assert.ok(frontend.includes('api("/api/inventory-analysis-status?ids="'));
});

test('Product Inventory ignores stale list responses after filters or pages change', () => {
  const start = frontend.indexOf('function InventoryPage({ user })');
  const end = frontend.indexOf('function ', start + 10);
  const page = frontend.slice(start, end);
  assert.match(page, /const loadRequestSequence = useRef\(0\)/);
  assert.match(page, /const requestId = \+\+loadRequestSequence\.current/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setData\(result\)/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setLoading\(false\)/);
  assert.match(page, /return \(\) => \{ loadRequestSequence\.current \+= 1; \}/);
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

test('Pre-existing Product Inventory records without analysis status are queued once at startup', () => {
  assert.match(server, /startup-inventory-backfill/);
  assert.match(server, /!item\.analysisStatus/);
  assert.match(server, /persistInventoryAndQueueImpact\(unanalysedInventory/);
});

test('Administration directory refresh ignores stale responses after newer loads', () => {
  const start = frontend.indexOf('function AdministrationPage(');
  const end = frontend.indexOf('function ', start + 10);
  const page = frontend.slice(start, end);
  assert.match(page, /const loadRequestSequence = useRef\(0\)/);
  assert.match(page, /const directoryRequestSequence = useRef\(0\)/);
  assert.match(page, /if \(directoryRequestId === directoryRequestSequence\.current\)/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setLoading\(false\)/);
  assert.match(page, /const requestId = \+\+directoryRequestSequence\.current/);
  assert.match(page, /if \(requestId === directoryRequestSequence\.current\) \{/);
  assert.match(page, /directoryRequestSequence\.current \+= 1/);
});

test('Product Management ignores stale product-list responses after reload or unmount', () => {
  const start = frontend.indexOf('function ProductsPage({ user })');
  const end = frontend.indexOf('function ', start + 10);
  const page = frontend.slice(start, end);
  assert.match(page, /const loadRequestSequence = useRef\(0\)/);
  assert.match(page, /const requestId = \+\+loadRequestSequence\.current/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setData\(result\)/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setError/);
  assert.match(page, /if \(requestId === loadRequestSequence\.current\) setLoading\(false\)/);
  assert.match(page, /return \(\) => \{ loadRequestSequence\.current \+= 1; \}/);
});
