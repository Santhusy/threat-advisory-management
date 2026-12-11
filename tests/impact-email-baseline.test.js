'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  baselineExistingImpactFindings,
  getImpactBaselineStatus
} = require('../src/services/impact-email-baseline');
const { handleRemediationNotificationRoutes } = require('../src/routes/remediation');

test('initial baseline marks only open actionable findings and blocks their pending emails', () => {
  const db = {
    results: [
      { id: 'chrome-cve-1', verdict: 'IMPACTED', status: 'Open', impactEmailEventKey: 'event-1' },
      { id: 'nginx-cve-1', verdict: 'LIKELY IMPACTED', status: 'In Progress' },
      { id: 'closed-cve', verdict: 'IMPACTED', status: 'Verified Patched' },
      { id: 'not-affected', verdict: 'NOT AFFECTED', status: 'N/A' }
    ],
    impactEmailOutbox: [
      { id: 'mail-1', resultId: 'chrome-cve-1', eventKey: 'event-1', type: 'affected', status: 'Pending' },
      { id: 'mail-2', resultId: 'closed-cve', eventKey: 'event-2', type: 'affected', status: 'Pending' },
      { id: 'mail-3', resultId: 'chrome-cve-1', eventKey: 'reminder-1', type: 'reminder', status: 'Pending' }
    ],
    auditLog: []
  };

  const result = baselineExistingImpactFindings({
    db, actor: 'Security Admin', now: new Date('2026-12-11T10:00:00.000Z')
  });

  assert.equal(result.baselinedCount, 2);
  assert.equal(result.blockedEmails, 1);
  assert.equal(db.results[0].baselineAt, '2026-12-11T10:00:00.000Z');
  assert.equal(db.results[1].baselineAt, '2026-12-11T10:00:00.000Z');
  assert.equal(db.results[2].baselineAt, undefined);
  assert.equal(db.impactEmailOutbox[0].status, 'Blocked');
  assert.equal(db.impactEmailOutbox[1].status, 'Pending');
  assert.equal(db.impactEmailOutbox[2].status, 'Pending');
  assert.equal(db.results[0].impactEmailEventKey, '');
  assert.equal(db.auditLog.length, 1);
  assert.equal(db.auditLog[0].findingCount, 2);
  assert.equal(getImpactBaselineStatus(db).unbaselinedCount, 0);
});

test('baseline operation is idempotent and new actionable findings remain unbaselined', () => {
  const db = {
    results: [{ id: 'old', verdict: 'IMPACTED', status: 'Open', baselineAt: '2026-12-10T00:00:00.000Z' }],
    impactEmailOutbox: [],
    auditLog: []
  };
  const first = baselineExistingImpactFindings({ db, now: new Date('2026-12-11T10:00:00.000Z') });
  db.results.push({ id: 'new', verdict: 'IMPACTED', status: 'Open' });
  const second = baselineExistingImpactFindings({ db, now: new Date('2026-12-11T11:00:00.000Z') });
  assert.equal(first.baselinedCount, 0);
  assert.equal(second.baselinedCount, 1);
  assert.equal(db.results[0].baselineAt, '2026-12-10T00:00:00.000Z');
  assert.equal(db.results[1].baselineAt, '2026-12-11T11:00:00.000Z');
  assert.equal(db.auditLog.length, 1);
});

test('first enable of email notifications baselines existing findings before enabling delivery', async () => {
  const db = { impactNotificationSettings: { enabled: false }, impactBaseline: null };
  let baselineCalls = 0;
  let response;
  const handled = await handleRemediationNotificationRoutes({
    req: { method: 'POST' }, res: {}, u: { pathname: '/api/admin/impact-email-settings' },
    a: { user: { id: 'admin-1', role: 'admin', displayName: 'Admin User' } },
    requireRole: () => true, body: async () => ({ enabled: true }),
    getImpactNotificationSettings: () => db.impactNotificationSettings,
    getDb: () => db,
    baselineImpactFindings: actor => {
      baselineCalls++;
      assert.equal(actor, 'Admin User');
      db.impactBaseline = { completedAt: '2026-12-11T10:00:00.000Z' };
      return { baselinedCount: 3 };
    },
    smtpIsConfigured: () => false,
    saveDb: () => {},
    processImpactEmailOutbox: () => Promise.resolve(),
    send: (_res, status, payload) => { response = { status, payload }; }
  });
  assert.equal(handled, true);
  assert.equal(baselineCalls, 1);
  assert.equal(db.impactNotificationSettings.enabled, true);
  assert.equal(response.status, 200);
});

test('Admin can inspect and manually run the impact baseline', async () => {
  let response;
  let saved = 0;
  let baselineCalls = 0;
  const deps = {
    req: { method: 'GET' }, res: {}, u: { pathname: '/api/admin/impact-baseline' },
    a: { user: { id: 'admin-1', role: 'admin' } },
    requireRole: () => true,
    getImpactBaselineStatus: () => ({ unbaselinedCount: 4 }),
    baselineImpactFindings: () => { baselineCalls++; return { baselinedCount: 4, blockedEmails: 2 }; },
    saveDb: () => { saved++; },
    send: (_res, status, payload) => { response = { status, payload }; }
  };
  assert.equal(await handleRemediationNotificationRoutes(deps), true);
  assert.deepEqual(response.payload, { baseline: { unbaselinedCount: 4 } });

  deps.req = { method: 'POST' };
  response = null;
  assert.equal(await handleRemediationNotificationRoutes(deps), true);
  assert.equal(baselineCalls, 1);
  assert.equal(saved, 1);
  assert.deepEqual(response.payload, { ok: true, baseline: { baselinedCount: 4, blockedEmails: 2 } });
});
