'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  baselineExistingImpactFindings,
  getImpactBaselineStatus
} = require('../src/services/impact-email-baseline');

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
