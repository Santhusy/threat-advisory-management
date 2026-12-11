'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');
const { norm } = require('../src/domain/versioning');
const { createImpactScanner } = require('../src/services/impact-scanner');
const { createFeedIngestionService } = require('../src/services/feed-ingestion');

function scannerFixture() {
  const db = {
    advisories: [
      { cve: 'CVE-2026-10001', component: 'Google Chrome', severity: 'Critical', cvss: 9.8, affected: '<130', fixed: '130', verdict: 'IMPACTED' },
      { cve: 'CVE-2026-10002', component: 'Google Chrome', severity: 'High', cvss: 8.1, affected: '<130', fixed: '130', verdict: 'IMPACTED' }
    ],
    results: [],
    inventory: [{
      id: 'inventory-chrome-1',
      productId: 'product-browser',
      product: 'Browser Platform',
      componentId: 'component-chrome',
      component: 'Google Chrome',
      version: '120',
      environment: 'SaaS',
      teamId: 'team-it',
      ownerId: 'component-owner',
      owner: 'component.owner@example.com'
    }],
    onPremInventory: [],
    products: [{ id: 'product-browser', name: 'Browser Platform', teamId: 'team-it', spocId: 'product-spoc' }]
  };
  const users = [
    { id: 'component-owner', email: 'component.owner@example.com', teamIds: ['team-it'], active: true },
    { id: 'product-spoc', email: 'product.spoc@example.com', teamIds: ['team-it'], active: true },
    { id: 'team-spoc', email: 'team.spoc@example.com', teamIds: ['team-it'], active: true, isSpoc: true }
  ];
  const notifications = [];
  const scanner = createImpactScanner(() => ({
    db,
    users,
    teams: [{ id: 'team-it', name: 'IT' }],
    crypto,
    norm,
    verCmp: (left, right) => {
      const a = String(left || '').replace(/^v/i, '').split('.').map(Number);
      const b = String(right || '').replace(/^v/i, '').split('.').map(Number);
      for (let i = 0; i < Math.max(a.length, b.length); i++) {
        const delta = (a[i] || 0) - (b[i] || 0);
        if (delta) return Math.sign(delta);
      }
      return 0;
    },
    assess: advisory => ({
      verdict: advisory.verdict || 'IMPACTED',
      versionCheck: advisory.verdict === 'NOT AFFECTED' ? 'Version is at or above fixed version' : 'Version is affected'
    }),
    dedupeAdvisoryRecords: () => {},
    legacyResultTrackingKey: row => [
      String(row.cve || row.advisoryId || '').trim().toUpperCase(),
      norm(row.product),
      norm(row.matched || row.component),
      norm(row.environment || 'unspecified'),
      norm(row.scope || 'product')
    ].join('|'),
    updateImpactScanProgress: () => {},
    resultTrackingKey: (cve, item) => [
      String(cve || '').trim().toUpperCase(),
      String(item.productId || item.productMasterId || item.product),
      String(item.componentId || norm(item.component)),
      norm(item.environment || 'unspecified'),
      norm(item.scope || 'product')
    ].join('|'),
    isActionableVerdict: verdict => ['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH'].includes(verdict),
    priorityFor: () => 'Critical',
    exploitationSignal: () => 'Not exploited',
    logAutomaticRemediationChange: () => {},
    appendRemediationAudit: () => {},
    queueAutomaticAffectedEmail: (result, previous) => {
      if (!['IMPACTED', 'LIKELY IMPACTED'].includes(result.verdict)) {
        result.impactEmailEventKey = '';
        return;
      }
      result.impactEmailEventKey = previous?.impactEmailEventKey || '';
      if (result.impactEmailEventKey) return;
      result.impactEmailEventKey = 'affected:' + result.id + ':' + result.cve;
      notifications.push(result.cve);
    },
    saveDb: () => {},
    flushPersistence: async () => {},
    processImpactEmailOutbox: async () => {}
  }));
  return { db, scanner, notifications };
}

test('repeated scans upsert one finding per inventory component and CVE and retain component ownership', async () => {
  const { db, scanner, notifications } = scannerFixture();

  await scanner.scan();
  const firstIds = new Map(db.results.map(row => [row.cve, row.id]));
  assert.equal(db.results.length, 2);
  assert.deepEqual(notifications.sort(), ['CVE-2026-10001', 'CVE-2026-10002']);
  assert.ok(db.results.every(row => row.assignedTo === 'component-owner'));

  await scanner.scan();
  assert.equal(db.results.length, 2, 'the same feed data must not create duplicate findings');
  for (const row of db.results) assert.equal(row.id, firstIds.get(row.cve));
  assert.equal(notifications.length, 2, 'unchanged findings must not notify again');
});

test('baseline timestamps survive rescans while a newly discovered CVE remains eligible for notification', async () => {
  const { db, scanner, notifications } = scannerFixture();
  await scanner.scan();
  const existing = db.results.find(row => row.cve === 'CVE-2026-10001');
  existing.baselineAt = '2026-12-11T10:00:00.000Z';
  await scanner.scan();
  assert.equal(db.results.find(row => row.cve === 'CVE-2026-10001').baselineAt, '2026-12-11T10:00:00.000Z');

  db.advisories.push({
    cve: 'CVE-2026-10003',
    component: 'Google Chrome',
    severity: 'Critical',
    cvss: 9.5,
    affected: '<130',
    fixed: '130',
    verdict: 'IMPACTED'
  });
  await scanner.scan();
  const newFinding = db.results.find(row => row.cve === 'CVE-2026-10003');
  assert.equal(newFinding.baselineAt || '', '');
  assert.equal(notifications.filter(cve => cve === 'CVE-2026-10003').length, 1);
});

test('a newly discovered CVE creates one new finding without duplicating older component findings', async () => {
  const { db, scanner, notifications } = scannerFixture();
  await scanner.scan();
  const existingIds = new Map(db.results.map(row => [row.cve, row.id]));

  db.advisories.push({
    cve: 'CVE-2026-10003',
    component: 'Google Chrome',
    severity: 'Critical',
    cvss: 9.5,
    affected: '<130',
    fixed: '130',
    verdict: 'IMPACTED'
  });
  await scanner.scan();

  assert.equal(db.results.length, 3);
  for (const [cve, id] of existingIds) {
    assert.equal(db.results.find(row => row.cve === cve)?.id, id);
  }
  assert.equal(new Set(db.results.map(row => row.trackingKey)).size, 3);
  assert.equal(notifications.length, 3);
  assert.equal(notifications.filter(cve => cve === 'CVE-2026-10003').length, 1);
});

test('a finding closes only after fixed-version verification and reopens if the component becomes vulnerable again', async () => {
  const { db, scanner } = scannerFixture();
  db.advisories = [db.advisories[0]];
  await scanner.scan();
  const originalId = db.results[0].id;
  assert.equal(db.results[0].status, 'Open');

  db.inventory[0].version = '130';
  db.advisories[0].verdict = 'NOT AFFECTED';
  await scanner.scan();
  assert.equal(db.results[0].status, 'Verified Patched');
  assert.equal(db.results[0].id, originalId);

  await scanner.scan();
  assert.equal(db.results[0].status, 'Verified Patched');
  assert.equal(db.results.length, 1);

  db.inventory[0].version = '120';
  db.advisories[0].verdict = 'IMPACTED';
  await scanner.scan();
  assert.equal(db.results[0].status, 'Open');
  assert.equal(db.results[0].id, originalId);
});

test('NVD refresh uses a last-modified cursor with overlap after its first publication lookback', async () => {
  const urls = [];
  const settings = { lookbackDays: 30, customSources: [], sourceEnabled: { nvd: true } };
  const service = createFeedIngestionService({
    db: { advisories: [], results: [] },
    settings,
    DATA: '/tmp/threavise-feed-test',
    read: () => ({}),
    write: () => {},
    path,
    crypto,
    norm,
    cleanXml: value => value,
    feedItems: () => [],
    cvesIn: () => [],
    parseCve5: value => value,
    parseNvdItem: () => null,
    parseEuvdIds: () => [],
    normalizeRecord: value => value,
    priorityFor: () => 'Unrated',
    exploitationSignal: () => 'Not exploited',
    queueImpactScan: () => ({}),
    saveDb: () => {},
    saveSettings: () => {},
    setFeedRefreshPhase: () => {},
    fetchImpl: async url => {
      urls.push(String(url));
      return { ok: true, json: async () => ({ vulnerabilities: [], totalResults: 0 }) };
    }
  });

  const cursor = Date.parse('2026-12-10T10:00:00.000Z');
  await service.fetchNvdPublishedCandidates(cursor, [], { lastModifiedSince: cursor });
  const incremental = new URL(urls[0]);
  assert.ok(incremental.searchParams.has('lastModStartDate'));
  assert.ok(incremental.searchParams.has('lastModEndDate'));
  assert.equal(incremental.searchParams.has('pubStartDate'), false);
  assert.equal(incremental.searchParams.get('lastModStartDate'), new Date(cursor - 10 * 60 * 1000).toISOString());

  urls.length = 0;
  await service.fetchNvdPublishedCandidates(cursor, []);
  const initial = new URL(urls[0]);
  assert.ok(initial.searchParams.has('pubStartDate'));
  assert.ok(initial.searchParams.has('pubEndDate'));
  assert.equal(initial.searchParams.has('lastModStartDate'), false);
});
