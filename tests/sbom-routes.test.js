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

test('SBOM preview, import and document endpoints are retired without changing inventory', async () => {
  const db = { inventory: [{ id: 'existing', component: 'nginx' }], sbomDocuments: [] };
  for (const [method, url] of [
    ['POST', '/api/sbom/preview'],
    ['POST', '/api/sbom/import'],
    ['GET', '/api/sbom/documents']
  ]) {
    const ctx = makeContext({ method, url, db });
    await handleSbomRoutes(ctx);
    assert.equal(ctx.response.status, 410);
    assert.match(ctx.response.payload.error, /SBOM import is not supported/i);
  }
  assert.equal(db.inventory.length, 1);
  assert.deepEqual(db.sbomDocuments, []);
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
