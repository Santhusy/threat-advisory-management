'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { handleSbomRoutes } = require('../src/routes/sbom');

function makeContext({ method = 'GET', url, db = {}, allowed = ['team-1'] } = {}) {
  let response;
  const user = { id: 'user-1', role: 'analyst', displayName: 'Analyst' };
  return {
    req: { method }, res: {}, u: new URL(url, 'http://localhost'), a: { user },
    body: async () => ({}), send: (_res, status, payload) => { response = { status, payload }; },
    requireRole: () => true, db, teams: [{ id: 'team-1' }],
    userTeamSet: () => new Set(allowed), isCrossTeamUser: () => false,
    teamScopedResults: () => [],
    get response() { return response; }
  };
}

test('SBOM preview, import and document APIs are retired without modifying inventory', async () => {
  for (const [method, url] of [
    ['POST', '/api/sbom/preview'],
    ['POST', '/api/sbom/import'],
    ['GET', '/api/sbom/documents']
  ]) {
    const db = { inventory: [{ id: 'existing', component: 'nginx' }], sbomDocuments: [] };
    const ctx = makeContext({ method, url, db });
    await handleSbomRoutes(ctx);
    assert.equal(ctx.response.status, 410);
    assert.match(ctx.response.payload.error, /no longer supported/i);
    assert.equal(db.inventory.length, 1);
    assert.deepEqual(db.sbomDocuments, []);
  }
});

test('attack surface and MITRE coverage endpoints remain available and team-scoped', async () => {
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
