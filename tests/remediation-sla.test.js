'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_SLA_POLICY,
  validateSlaPolicy,
  calculateSlaDueAt,
  getRemediationSla,
  createSlaEscalationKey,
  shouldEscalate,
  applySlaDefaults
} = require('../src/services/remediation-sla');

test('default remediation SLA policy is explicit by severity', () => {
  assert.deepEqual(DEFAULT_SLA_POLICY, { Critical: 1, High: 7, Medium: 30, Low: 90 });
});

test('SLA policy validation rejects missing, fractional and out-of-range values', () => {
  assert.equal(validateSlaPolicy(null).ok, false);
  assert.equal(validateSlaPolicy({ ...DEFAULT_SLA_POLICY, Critical: 1.5 }).ok, false);
  assert.equal(validateSlaPolicy({ ...DEFAULT_SLA_POLICY, High: 366 }).ok, false);
  assert.equal(validateSlaPolicy(DEFAULT_SLA_POLICY).ok, true);
});

test('due date uses identified timestamp and remains unchanged after rescans', () => {
  const finding = { id: 'f-1', severity: 'High', identifiedAt: '2026-01-01T00:00:00.000Z' };
  const first = calculateSlaDueAt(finding);
  finding.slaDueAt = first;
  finding.identifiedAt = '2026-01-05T00:00:00.000Z';
  assert.equal(calculateSlaDueAt(finding), first);
  applySlaDefaults(finding);
  assert.equal(finding.slaStartedAt, '2026-01-05T00:00:00.000Z');
  assert.equal(finding.slaDueAt, first);
});

test('severity matching is case-insensitive', () => {
  const due = calculateSlaDueAt({ severity: 'CRITICAL', slaStartedAt: '2026-01-01T00:00:00.000Z' });
  assert.equal(due, '2026-01-02T00:00:00.000Z');
});

test('missing start time is unconfigured rather than inventing a due date', () => {
  assert.equal(calculateSlaDueAt({ severity: 'Critical' }), null);
  assert.equal(getRemediationSla({ severity: 'Critical' }, { now: '2026-01-01T00:00:00Z' }).state, 'Unconfigured');
});

test('SLA state handles on-track, due-soon, overdue and completed boundaries', () => {
  const base = { id: 'f-2', severity: 'Critical', slaDueAt: '2026-01-02T00:00:00.000Z' };
  assert.equal(getRemediationSla(base, { now: '2026-01-01T00:00:00.000Z' }).state, 'Due Soon');
  assert.equal(getRemediationSla(base, { now: '2026-01-01T00:00:01.000Z' }).state, 'Due Soon');
  assert.equal(getRemediationSla(base, { now: '2026-01-02T00:00:00.000Z' }).state, 'Overdue');
  assert.equal(getRemediationSla({ ...base, status: 'Verified Patched' }, { now: '2026-01-03T00:00:00.000Z' }).state, 'Completed');
});

test('approved unexpired exceptions pause SLA; pending or expired exceptions do not', () => {
  const finding = {
    id: 'f-3', severity: 'High', slaDueAt: '2026-01-02T00:00:00.000Z',
    slaException: { status: 'Approved', expiresAt: '2026-01-10T00:00:00.000Z' }
  };
  assert.equal(getRemediationSla(finding, { now: '2026-01-03T00:00:00.000Z' }).state, 'Paused');
  finding.slaException.status = 'Pending';
  assert.equal(getRemediationSla(finding, { now: '2026-01-03T00:00:00.000Z' }).state, 'Overdue');
  finding.slaException = { status: 'Approved', expiresAt: '2026-01-02T00:00:00.000Z' };
  assert.equal(getRemediationSla(finding, { now: '2026-01-03T00:00:00.000Z' }).state, 'Overdue');
});

test('escalation key is deterministic and suppresses duplicate notifications', () => {
  const finding = { id: 'f-4' };
  const snapshot = { state: 'Overdue', dueAt: '2026-01-02T00:00:00.000Z' };
  const key = createSlaEscalationKey(finding, snapshot);
  assert.equal(key, 'f-4:Overdue:2026-01-02T00:00:00.000Z');
  assert.equal(shouldEscalate(finding, snapshot), true);
  finding.slaLastEscalationKey = key;
  assert.equal(shouldEscalate(finding, snapshot), false);
  assert.equal(createSlaEscalationKey(finding, { state: 'On Track' }), '');
});
