'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { norm } = require('../src/domain/versioning');
const { createTeamAccessService } = require('../src/services/team-access');
const { createAdvisoryRules } = require('../src/services/advisory-rules');
const { createImpactScanner } = require('../src/services/impact-scanner');
const { createImpactScanScheduler } = require('../src/services/impact-scan-scheduler');

test('team access service limits non-admin users to their assigned team data', () => {
  const db = {
    results: [
      { id: 'r1', teamId: 'team-1', assignedTo: 'user-1', verdict: 'IMPACTED', status: 'Open', cve: 'CVE-2026-10001' },
      { id: 'r2', teamId: 'team-2', assignedTo: 'user-2', verdict: 'IMPACTED', status: 'Open', cve: 'CVE-2026-10002' }
    ],
    inventory: [
      { id: 'i1', product: 'Platform One', component: 'nginx', teamId: 'team-1' },
      { id: 'i2', product: 'Platform Two', component: 'postgres', teamId: 'team-2' }
    ],
    onPremInventory: [],
    products: [
      { id: 'p1', name: 'Platform One', teamId: 'team-1' },
      { id: 'p2', name: 'Platform Two', teamId: 'team-2' }
    ],
    advisories: [
      { cve: 'CVE-2026-10001', component: 'nginx' },
      { cve: 'CVE-2026-10002', component: 'postgres' }
    ],
    auditLog: [
      { id: 'a1', teamId: 'team-1', resultId: 'r1' },
      { id: 'a2', teamId: 'team-2', resultId: 'r2' }
    ],
    notificationQueue: [],
    feedLog: [{ source: 'CISA', time: '2026-12-07T00:00:00Z', added: 1, updated: 2, log: ['internal diagnostic detail'] }],
    impactEmailOutbox: [{ id: 'mail-1', email: 'other-team@example.com', text: 'Private vulnerability details' }],
    reportSnapshots: [{ date: '2026-12-07', metrics: { organizationWide: 99 } }],
    impactNotificationSettings: { enabled: true },
    remediationAuditVersion: 1
  };
  const teams = [{ id: 'team-1', name: 'Infrastructure' }, { id: 'team-2', name: 'Database' }];
  const access = createTeamAccessService({
    getDb: () => db,
    getTeams: () => teams,
    getSettings: () => ({ priorityRules: { epssThreshold: 0.1 } }),
    norm,
    cleanUser: user => ({ id: user.id, role: user.role })
  });
  const analyst = { id: 'user-1', role: 'analyst', teamIds: ['team-1'] };
  const scoped = access.teamScopedDashboardData(analyst);

  assert.deepEqual(scoped.results.map(row => row.id), ['r1']);
  assert.deepEqual(scoped.inventory.map(row => row.id), ['i1']);
  assert.deepEqual(scoped.products.map(row => row.id), ['p1']);
  assert.deepEqual(scoped.teams.map(team => team.id), ['team-1']);
  assert.deepEqual(scoped.auditLog.map(row => row.id), ['a1']);
  assert.deepEqual(scoped.feedLog, []);
  assert.deepEqual(scoped.notifications.map(row => row.id), ['r1']);
  assert.equal(Object.hasOwn(scoped, 'impactEmailOutbox'), false);
  assert.equal(Object.hasOwn(scoped, 'reportSnapshots'), false);
  assert.equal(Object.hasOwn(scoped, 'impactNotificationSettings'), false);
  assert.equal(Object.hasOwn(scoped, 'remediationAuditVersion'), false);
  assert.equal(access.teamScopedResults(analyst).length, 1);
  assert.equal(access.visibleResults(analyst).length, 1);
});


test('Admin dashboard payload exposes only the fields required by the client and trims feed history', () => {
  const db = {
    updatedAt: '2026-12-07T00:00:00Z',
    results: [],
    inventory: [],
    onPremInventory: [],
    products: [],
    advisories: [],
    auditLog: [],
    notificationQueue: [{ id: 'queue-1', status: 'Pending review' }],
    feedLog: Array.from({ length: 20 }, (_, index) => ({
      source: 'Source ' + index,
      time: '2026-12-07T00:00:00Z',
      added: index,
      updated: 0,
      log: ['large internal feed details']
    })),
    impactEmailOutbox: [{ id: 'mail-1', email: 'private@example.com' }],
    reportSnapshots: [{ date: '2026-12-07' }],
    impactNotificationSettings: { enabled: true },
    remediationAuditVersion: 1
  };
  const access = createTeamAccessService({
    getDb: () => db,
    getTeams: () => [],
    getSettings: () => ({ priorityRules: { epssThreshold: 0.1 } }),
    norm,
    cleanUser: user => ({ id: user.id, role: user.role })
  });
  const scoped = access.teamScopedDashboardData({ id: 'admin-1', role: 'superadmin', teamIds: [] });

  assert.equal(scoped.updatedAt, db.updatedAt);
  assert.equal(scoped.notificationQueueCount, 1);
  assert.equal(scoped.feedLog.length, 12);
  assert.deepEqual(Object.keys(scoped.feedLog[0]).sort(), ['added', 'source', 'time', 'updated']);
  for (const privateKey of ['impactEmailOutbox', 'reportSnapshots', 'impactNotificationSettings', 'remediationAuditVersion', 'notificationQueue']) {
    assert.equal(Object.hasOwn(scoped, privateKey), false, 'dashboard payload must omit ' + privateKey);
  }
});

test('advisory rules apply KEV, CVSS and EPSS thresholds and deduplicate component records', () => {
  const db = { products: [], advisories: [
    { cve: 'CVE-2026-12345', component: 'nginx', description: 'First description', source: 'NVD', references: [{ url: 'https://nvd.example/1' }] },
    { cve: 'CVE-2026-12345', component: 'NGINX', severity: 'High', source: 'CERT-In', references: [{ url: 'https://cert.example/1' }] }
  ] };
  const settings = { priorityRules: { epssThreshold: 0.1, critical: { cvss: 9 }, high: { cvss: 7 }, medium: { cvss: 4 }, low: { cvss: 0.1 } } };
  const rules = createAdvisoryRules({
    getDb: () => db,
    getSettings: () => settings,
    getTeams: () => [],
    getUsers: () => [],
    norm,
    crypto
  });

  assert.equal(rules.priorityFor({ cvss: 7.5, epss: 0.11 }), 'Critical');
  assert.equal(rules.priorityFor({ cvss: 7.5, epss: 0.02 }), 'High');
  assert.equal(rules.priorityFor({ cvss: 5.0, epss: 0.02 }), 'Medium');
  assert.equal(rules.priorityFor({ kev: 'Yes', cvss: 5.0 }), 'Critical');
  assert.equal(rules.exploitationSignal({ kev: true }), 'Exploited (CISA KEV)');

  rules.dedupeAdvisoryRecords();
  assert.equal(db.advisories.length, 1);
  assert.equal(db.advisories[0].severity, 'High');
  assert.equal(db.advisories[0].references.length, 2);
  assert.deepEqual(db.advisories[0].discoverySources, ['CERT-In']);
});

test('impact scanner operates with injected state and publishes progress', async () => {
  const db = { advisories: [], results: [], inventory: [], onPremInventory: [], products: [] };
  const progress = [];
  let saved = 0;
  const scanner = createImpactScanner(() => ({
    db,
    users: [],
    teams: [],
    crypto,
    norm,
    verCmp: () => 0,
    assess: () => ({ verdict: 'N/A' }),
    dedupeAdvisoryRecords: () => {},
    legacyResultTrackingKey: () => '',
    updateImpactScanProgress: (...args) => progress.push(args),
    resultTrackingKey: () => '',
    isActionableVerdict: () => false,
    priorityFor: () => 'Unrated',
    exploitationSignal: () => 'Exploitation data unavailable',
    logAutomaticRemediationChange: () => {},
    appendRemediationAudit: () => {},
    queueAutomaticAffectedEmail: () => {},
    saveDb: () => { saved += 1; },
    processImpactEmailOutbox: async () => {}
  }));

  const result = await scanner.scan();
  assert.deepEqual(result, []);
  assert.deepEqual(db.results, []);
  assert.equal(saved, 1);
  assert.ok(progress.length >= 1);
});

test('impact scan scheduler persists queued status and resolves a completed scan', async () => {
  const settings = {};
  const scanned = [];
  let saves = 0;
  const scheduler = createImpactScanScheduler({
    getSettings: () => settings,
    saveSettings: () => { saves += 1; },
    isFeedRunBusy: () => false,
    scan: async options => { scanned.push(options); }
  });

  const keepAlive = setInterval(() => {}, 1000);
  const job = scheduler.queueImpactScanJob({ source: 'test', components: ['nginx'], debounceMs: 0 });
  const completion = await scheduler.waitForJob(job.jobId);
  clearInterval(keepAlive);

  assert.equal(completion.status, 'Completed');
  assert.equal(completion.progress, 100);
  assert.deepEqual(scanned, [{ components: ['nginx'], source: 'test' }]);
  assert.equal(settings.impactScanJobStatus.status, 'Completed');
  assert.ok(saves > 0);
  assert.equal(scheduler.isActive(), false);
});
