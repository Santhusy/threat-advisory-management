'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { handleSbomRoutes } = require('../src/routes/sbom');

function makeContext({ method = 'GET', url, values = {}, db = {}, elevated = false, allowed = ['team-1'] } = {}) {
  let response, saved = false, queued = [];
  const user = { id: 'user-1', role: elevated ? 'admin' : 'analyst', displayName: 'Analyst' };
  return {
    req: { method }, res: {}, u: new URL(url, 'http://localhost'), a: { user },
    body: async () => values, send: (_res, status, payload) => { response = { status, payload }; },
    requireRole: () => true, db, teams: [{ id: 'team-1' }, { id: 'team-2' }],
    userTeamSet: () => new Set(allowed), isCrossTeamUser: () => elevated,
    crypto: require('node:crypto'),
    persistInventoryAndQueueImpact: async items => { queued = items; return items.map(item => ({ jobId: 'job-' + item.id })); },
    saveDb: () => { saved = true; },
    teamScopedResults: () => [],
    get response() { return response; }, get saved() { return saved; }, get queued() { return queued; }
  };
}

const sample = {
  bomFormat: 'CycloneDX', specVersion: '1.6',
  metadata: { component: { name: 'Payments API' } },
  components: [{ type: 'library', name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2', hashes: [{ alg: 'SHA-256', content: 'd'.repeat(64) }] }]
};

test('SBOM import adds components to the selected product and queues impact analysis', async () => {
  const db = { products: [{ id: 'p1', name: 'Payments API', teamId: 'team-1' }], inventory: [], onPremInventory: [], auditLog: [] };
  const ctx = makeContext({ method: 'POST', url: '/api/sbom/import', values: { document: sample, productId: 'p1', product: 'Payments API', teamId: 'team-1' }, db });
  await handleSbomRoutes(ctx);
  assert.equal(ctx.response.status, 201);
  assert.equal(ctx.response.payload.imported, 1);
  assert.equal(ctx.response.payload.analysisQueued, true);
  assert.equal(db.inventory.length, 1);
  assert.equal(db.inventory[0].purl, 'pkg:npm/express@4.18.2');
  assert.equal(db.inventory[0].teamId, 'team-1');
  assert.deepEqual(db.inventory[0].hashes, [{ algorithm: 'SHA-256', content: 'd'.repeat(64) }]);
  assert.equal(db.sbomDocuments[0].componentsWithHashes, 1);
  assert.equal(db.sbomDocuments[0].hashCount, 1);
  assert.equal(ctx.queued.length, 1);
  assert.equal(db.sbomDocuments.length, 1);
  assert.equal(db.auditLog[0].event, 'SBOM imported');
});

test('SBOM import skips existing component identities instead of duplicating inventory', async () => {
  const existing = { id: 'existing', product: 'Payments API', productId: 'p1', component: 'express', version: '4.18.2', teamId: 'team-1' };
  const db = { products: [{ id: 'p1', name: 'Payments API', teamId: 'team-1' }], inventory: [existing], onPremInventory: [], auditLog: [] };
  const ctx = makeContext({ method: 'POST', url: '/api/sbom/import', values: { document: sample, productId: 'p1', teamId: 'team-1' }, db });
  await handleSbomRoutes(ctx);
  assert.equal(ctx.response.status, 201);
  assert.equal(ctx.response.payload.imported, 0);
  assert.equal(ctx.response.payload.duplicatesSkipped, 1);
  assert.equal(db.inventory.length, 1);
  assert.deepEqual(ctx.queued, []);
});

test('SBOM import enforces team scope and product-team consistency', async () => {
  const db = { products: [{ id: 'p2', name: 'Other product', teamId: 'team-2' }], inventory: [], onPremInventory: [] };
  const forbidden = makeContext({ method: 'POST', url: '/api/sbom/import', values: { document: sample, product: 'Payments API', teamId: 'team-2' }, db, allowed: ['team-1'] });
  await handleSbomRoutes(forbidden);
  assert.equal(forbidden.response.status, 403);

  const mismatch = makeContext({ method: 'POST', url: '/api/sbom/import', values: { document: sample, productId: 'p2', teamId: 'team-1' }, db, elevated: true });
  await handleSbomRoutes(mismatch);
  assert.equal(mismatch.response.status, 400);
});

test('SBOM preview validates supported formats without persisting data', async () => {
  const ctx = makeContext({ method: 'POST', url: '/api/sbom/preview', values: { document: sample }, db: {} });
  await handleSbomRoutes(ctx);
  assert.equal(ctx.response.status, 200);
  assert.equal(ctx.response.payload.uniqueComponentCount, 1);
  assert.equal(ctx.saved, false);
});

test('attack surface and MITRE coverage endpoints return team-scoped data', async () => {
  const db = {
    inventory: [{ id: 'a', teamId: 'team-1', internetFacing: true, assetCriticality: 'Critical' }, { id: 'b', teamId: 'team-2', internetFacing: true }],
    onPremInventory: [], advisories: [{ attackTechniques: ['T1190'] }]
  };
  const ctx = makeContext({ method: 'GET', url: '/api/attack-surface/summary', db, allowed: ['team-1'] });
  await handleSbomRoutes(ctx);
  assert.equal(ctx.response.payload.totalAssets, 1);
  assert.equal(ctx.response.payload.internetFacingAssets, 1);
  const mitre = makeContext({ method: 'GET', url: '/api/mitre/coverage', db, allowed: ['team-1'] });
  await handleSbomRoutes(mitre);
  assert.deepEqual(mitre.response.payload.techniques, [{ id: 'T1190', count: 1 }]);
});
