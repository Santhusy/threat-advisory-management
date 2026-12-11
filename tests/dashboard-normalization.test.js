'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeDashboardResults } = require('../src/services/dashboard-normalization');
const { createTeamAccessService } = require('../src/services/team-access');

const inventory = [{ id: 'inv-a', productId: 'prod-a', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-inventory' }];
const products = [{ id: 'prod-a', name: 'IT-INFRA', teamId: 'team-product' }];
const teams = [{ id: 'team-inventory', name: 'Inventory Team' }, { id: 'team-product', name: 'Product Team' }];

test('dashboard normalization resolves all supported legacy inventory ID aliases', () => {
  for (const field of ['inventoryItemId', 'inventoryId', 'inventoryComponentId']) {
    const [row] = normalizeDashboardResults({
      results: [{ id: field, [field]: 'inv-a', teamId: '', product: 'IT-INFRA', component: 'Chrome advisory label' }],
      inventory, products, teams
    });
    assert.equal(row.inventoryItemId, 'inv-a');
    assert.equal(row.component, 'Google Chrome');
    assert.equal(row.teamId, 'team-inventory');
    assert.equal(row.teamName, 'Inventory Team');
  }
});

test('dashboard normalization resolves legacy rows by matched component and product ownership', () => {
  const [row] = normalizeDashboardResults({
    results: [{ id: 'legacy', matched: 'Google Chrome', component: 'Chromium advisory label', product: 'IT-INFRA' }],
    inventory: [{ id: 'inv-legacy', product: 'IT-INFRA', component: 'Google Chrome', teamId: '' }],
    products, teams
  });
  assert.equal(row.inventoryItemId, 'inv-legacy');
  assert.equal(row.component, 'Google Chrome');
  assert.equal(row.teamId, 'team-product');
  assert.equal(row.teamName, 'Product Team');
});

test('explicit inventory ownership takes precedence over result and product team defaults', () => {
  const [row] = normalizeDashboardResults({
    results: [{ id: 'finding', inventoryItemId: 'inv-a', teamId: 'team-product', product: 'IT-INFRA' }],
    inventory, products, teams
  });
  assert.equal(row.teamId, 'team-inventory');
  assert.equal(row.teamName, 'Inventory Team');
});

test('ambiguous component-only legacy matches are not assigned to an arbitrary inventory item', () => {
  const [row] = normalizeDashboardResults({
    results: [{ id: 'ambiguous', matched: 'Google Chrome', product: 'IT-INFRA' }],
    inventory: [
      { id: 'inv-a', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-inventory' },
      { id: 'inv-b', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-product' }
    ],
    products, teams
  });
  assert.equal(row.inventoryItemId, '');
  assert.equal(row.teamId, '');
  assert.equal(row.teamName, 'Unassigned');
});

test('team-scoped dashboard includes legacy findings through inventory and product ownership', () => {
  const db = {
    results: [{ id: 'legacy', matched: 'Google Chrome', component: 'Chromium advisory label', product: 'IT-INFRA', status: 'Validation Pending' }],
    inventory: [{ id: 'inv-legacy', product: 'IT-INFRA', component: 'Google Chrome', teamId: '' }],
    onPremInventory: [],
    products: [{ id: 'prod-a', name: 'IT-INFRA', teamId: 'team-product' }],
    advisories: [], auditLog: [], notificationQueue: []
  };
  const teams = [{ id: 'team-product', name: 'Product Team' }];
  const service = createTeamAccessService({
    getDb: () => db,
    getTeams: () => teams,
    getSettings: () => ({}),
    norm: value => String(value || '').trim().toLowerCase(),
    cleanUser: user => user
  });
  const dashboard = service.teamScopedDashboardData({ id: 'user-a', role: 'user', teamIds: ['team-product'] });
  assert.equal(dashboard.inventory.length, 1);
  assert.equal(dashboard.results.length, 1);
  assert.equal(dashboard.results[0].inventoryItemId, 'inv-legacy');
  assert.equal(dashboard.results[0].teamId, 'team-product');
  assert.equal(dashboard.results[0].status, 'Validation Pending');
});
