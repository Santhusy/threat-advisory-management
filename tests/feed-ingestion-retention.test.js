'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { reconcileAdvisoryRetention } = require('../src/services/feed-ingestion');

const NOW = Date.parse('2026-12-07T12:00:00.000Z');
const recent = new Date(NOW - 24 * 60 * 60 * 1000).toISOString();
const stale = new Date(NOW - 10 * 24 * 60 * 60 * 1000).toISOString();

function advisory(id, source, lastSeenAt, extra = {}) {
  return {
    id,
    cve: id,
    component: 'Example Component',
    source,
    discoverySources: [source],
    lastSeenAt,
    ...extra
  };
}

test('retention removes stale core-feed advisories and related results but preserves inventory', () => {
  const inventory = [
    { id: 'inventory-1', product: 'IT-INFRA', component: 'PingIDM' },
    { id: 'inventory-2', product: 'IT-INFRA', component: 'Chrome' }
  ];
  const products = [{ id: 'product-1', name: 'IT-INFRA' }];
  const db = {
    products,
    inventory,
    advisories: [
      advisory('CVE-2026-10001', 'NIST NVD', stale),
      advisory('CVE-2026-10002', 'CVE Program', recent),
      advisory('CVE-2026-10003', 'NIST NVD', stale),
      advisory('CVE-2026-10004', 'Manual CSV Import', stale)
    ],
    results: [
      { id: 'result-stale', cve: 'CVE-2026-10001', advisoryId: 'CVE-2026-10001' },
      { id: 'result-retained', cve: 'CVE-2026-10002', advisoryId: 'CVE-2026-10002' },
      { id: 'result-shared', cve: 'CVE-2026-10003', advisoryId: 'CVE-2026-10003' }
    ],
    notificationQueue: [
      { id: 'notice-stale', resultId: 'result-stale', cve: 'CVE-2026-10001' },
      { id: 'notice-retained', resultId: 'result-retained', cve: 'CVE-2026-10002' }
    ],
    auditLog: [{ id: 'audit-1', event: 'Finding identified', resultId: 'result-stale' }]
  };

  const beforeInventory = structuredClone(inventory);
  const beforeProducts = structuredClone(products);
  const outcome = reconcileAdvisoryRetention({
    db,
    enabledSources: ['nvd', 'cveProgram', 'cisaKev', 'euvd'],
    successfulSources: ['nvd', 'cveProgram', 'cisaKev', 'euvd'],
    kevIds: [],
    euvdIds: ['CVE-2026-10003'],
    retentionDays: 3,
    now: NOW
  });

  assert.deepEqual(outcome, {
    skipped: false,
    removedAdvisories: 1,
    removedResults: 1
  });
  assert.deepEqual(db.inventory, beforeInventory);
  assert.deepEqual(db.products, beforeProducts);
  assert.deepEqual(db.advisories.map(item => item.cve).sort(), [
    'CVE-2026-10002',
    'CVE-2026-10003',
    'CVE-2026-10004'
  ]);
  assert.deepEqual(db.results.map(item => item.id), ['result-retained', 'result-shared']);
  assert.deepEqual(db.notificationQueue.map(item => item.id), ['notice-retained']);
  assert.equal(db.auditLog.length, 1, 'audit history is retained when feed findings expire');
});

test('retention does not run when an enabled feed fails', () => {
  const old = advisory('CVE-2026-20001', 'NIST NVD', stale);
  const db = { advisories: [old], results: [], inventory: [{ id: 'inv-1' }] };

  const outcome = reconcileAdvisoryRetention({
    db,
    enabledSources: ['nvd', 'cisaKev'],
    successfulSources: ['nvd'],
    retentionDays: 3,
    now: NOW
  });

  assert.equal(outcome.skipped, true);
  assert.equal(outcome.removedAdvisories, 0);
  assert.deepEqual(db.advisories, [old]);
  assert.deepEqual(db.inventory, [{ id: 'inv-1' }]);
});

test('active CISA KEV and ENISA EUVD records are protected even when old', () => {
  const db = {
    advisories: [
      advisory('CVE-2026-30001', 'NIST NVD', stale),
      advisory('CVE-2026-30002', 'CVE Program', stale)
    ],
    results: []
  };

  const outcome = reconcileAdvisoryRetention({
    db,
    enabledSources: ['nvd'],
    successfulSources: ['nvd'],
    kevIds: ['CVE-2026-30001'],
    euvdIds: ['CVE-2026-30002'],
    retentionDays: 3,
    now: NOW
  });

  assert.equal(outcome.removedAdvisories, 0);
  assert.equal(db.advisories.length, 2);
});

test('retention accepts the Set-based KEV and EUVD ID collections created by feed ingestion', () => {
  const db = {
    advisories: [
      advisory('CVE-2026-50001', 'NIST NVD', stale),
      advisory('CVE-2026-50002', 'CVE Program', stale)
    ],
    results: []
  };

  const outcome = reconcileAdvisoryRetention({
    db,
    enabledSources: ['nvd'],
    successfulSources: ['nvd'],
    kevIds: new Set(['CVE-2026-50001']),
    euvdIds: new Set(['CVE-2026-50002']),
    retentionDays: 3,
    now: NOW
  });

  assert.equal(outcome.skipped, false);
  assert.equal(outcome.removedAdvisories, 0);
  assert.deepEqual(db.advisories.map(item => item.cve).sort(), [
    'CVE-2026-50001',
    'CVE-2026-50002'
  ]);
});

test('custom and manually imported advisory records are outside core-feed retention', () => {
  const manual = advisory('CVE-2026-40001', 'Manual CSV Import', stale);
  const custom = advisory('CVE-2026-40002', 'Internal Vendor Feed', stale);
  const db = { advisories: [manual, custom], results: [], inventory: [] };

  const outcome = reconcileAdvisoryRetention({
    db,
    enabledSources: ['nvd'],
    successfulSources: ['nvd'],
    retentionDays: 3,
    now: NOW
  });

  assert.equal(outcome.removedAdvisories, 0);
  assert.equal(db.advisories.length, 2);
});
