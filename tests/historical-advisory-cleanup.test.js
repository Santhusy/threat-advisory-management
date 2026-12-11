'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { handleHistoricalAdvisoryCleanupRoute, buildCleanupPreview } = require('../src/routes/historical-advisory-cleanup');

test('cleanup preview separates unlinked, linked and undated advisories', () => {
  const db = {
    advisories: [
      { id: 'old-free', cve: 'CVE-2025-0001', publishedDate: '2025-04-01' },
      { id: 'old-linked', cve: 'CVE-2025-0002', publishedDate: '2025-04-02' },
      { id: 'no-date', cve: 'CVE-2025-0003' },
      { id: 'outside', cve: 'CVE-2024-0004', publishedDate: '2024-01-01' }
    ],
    results: [{ id: 'finding-1', advisoryId: 'old-linked', cve: 'CVE-2025-0002', status: 'Verified Patched' }]
  };
  assert.deepEqual(buildCleanupPreview(db, '2025-04-01', '2025-04-30'), {
    totalInRange: 2, eligible: 1, protected: 1, missingDate: 1, from: '2025-04-01', to: '2025-04-30'
  });
});

test('cleanup delete removes only unlinked advisories and records an audit event', async () => {
  const db = {
    advisories: [
      { id: 'free', cve: 'CVE-2025-0001', publishedDate: '2025-04-01' },
      { id: 'linked', cve: 'CVE-2025-0002', publishedDate: '2025-04-02' },
      { id: 'undated', cve: 'CVE-2025-0003' }
    ],
    results: [{ id: 'finding-1', advisoryId: 'linked', cve: 'CVE-2025-0002', status: 'Closed' }],
    auditLog: []
  };
  let response;
  let saved = false;
  const handled = await handleHistoricalAdvisoryCleanupRoute({
    req: { method: 'POST' },
    res: {},
    u: { pathname: '/api/admin/advisory-cleanup/delete' },
    a: { user: { role: 'superadmin', id: 'admin-1', username: 'root' } },
    body: async () => ({ dateFrom: '2025-04-01', dateTo: '2025-04-30', confirmation: 'DELETE' }),
    send: (_res, status, payload) => { response = { status, payload }; },
    requireRole: (_a, _res, roles) => roles.includes('superadmin'),
    db,
    saveDb: () => { saved = true; },
    crypto: { randomUUID: () => 'audit-1' }
  });
  assert.equal(handled, true);
  assert.equal(response.status, 200);
  assert.equal(response.payload.deleted, 1);
  assert.equal(response.payload.protected, 1);
  assert.deepEqual(db.advisories.map(item => item.id), ['linked', 'undated']);
  assert.equal(db.results.length, 1);
  assert.equal(db.auditLog[0].id, 'audit-1');
  assert.equal(db.auditLog[0].deletedCount, 1);
  assert.equal(saved, true);
});

test('cleanup requires Super Admin authorization and explicit confirmation', async () => {
  const db = { advisories: [], results: [], auditLog: [] };
  let response;
  await handleHistoricalAdvisoryCleanupRoute({
    req: { method: 'POST' }, res: {}, u: { pathname: '/api/admin/advisory-cleanup/delete' },
    a: { user: { role: 'superadmin' } },
    body: async () => ({ dateFrom: '2025-01-01', dateTo: '2025-01-31', confirmation: '' }),
    send: (_res, status, payload) => { response = { status, payload }; },
    requireRole: (_a, _res, roles) => roles.includes('superadmin'),
    db, saveDb: () => {}, crypto: { randomUUID: () => 'unused' }
  });
  assert.equal(response.status, 400);
  assert.match(response.payload.error, /Type DELETE/);
  assert.equal(db.advisories.length, 0);
});
