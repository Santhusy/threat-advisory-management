'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { assignComponentRemediationCycles } = require('../src/services/component-remediation-cycles');
const { componentTrackKey } = require('../src/services/component-remediation-queue');

const row = (id, overrides = {}) => ({
  id, cve: 'CVE-' + id, inventoryItemId: 'chrome', deployment: 'SaaS',
  environment: 'production', reportedDate: '2026-12-01',
  verdict: 'IMPACTED', status: 'Open', ...overrides
});

test('multiple affected CVEs share one active component remediation cycle', () => {
  const rows = [row('one'), row('two', { reportedDate: '2026-12-02' }), row('three')];
  assignComponentRemediationCycles(rows, { trackKeyFor: componentTrackKey });
  assert.equal(new Set(rows.map(item => item.remediationCycleId)).size, 1);
  assert.ok(rows.every(item => item.remediationCycleStatus === 'Active'));
});

test('a newly affected CVE joins an existing active cycle', () => {
  const first = row('one');
  assignComponentRemediationCycles([first], { trackKeyFor: componentTrackKey });
  const second = row('two', { reportedDate: '2026-12-10' });
  const rows = [first, second];
  assignComponentRemediationCycles(rows, { trackKeyFor: componentTrackKey });
  assert.equal(second.remediationCycleId, first.remediationCycleId);
});

test('all unresolved CVEs are consolidated under one active component work item', () => {
  const rows = [
    row('one', { remediationCycleId: 'RC-OLD-A' }),
    row('two', { remediationCycleId: 'RC-OLD-B' })
  ];
  assignComponentRemediationCycles(rows, { trackKeyFor: componentTrackKey });
  assert.equal(rows[0].remediationCycleId, rows[1].remediationCycleId);
});

test('a new CVE starts a fresh cycle after all prior cycle findings are terminal', () => {
  const old = row('old', { remediationCycleId: 'RC-OLD', remediationCycleStatus: 'Active', status: 'Verified Patched' });
  const fresh = row('fresh', { reportedDate: '2026-12-11' });
  const rows = [old, fresh];
  assignComponentRemediationCycles(rows, { trackKeyFor: componentTrackKey });
  assert.equal(old.remediationCycleId, 'RC-OLD');
  assert.notEqual(fresh.remediationCycleId, 'RC-OLD');
  assert.equal(fresh.remediationCycleStatus, 'Active');
});

test('a remediation cycle closes when all linked CVEs become terminal', () => {
  const rows = [
    row('one', { remediationCycleId: 'RC-ONE', status: 'Verified Patched' }),
    row('two', { remediationCycleId: 'RC-ONE', status: 'Not Affected' })
  ];
  assignComponentRemediationCycles(rows, { trackKeyFor: componentTrackKey });
  assert.ok(rows.every(item => item.remediationCycleStatus === 'Closed'));
});

test('SaaS and On-premises use independent remediation cycles', () => {
  const rows = [row('saas'), row('onprem', { deployment: 'On-premises' })];
  assignComponentRemediationCycles(rows, { trackKeyFor: componentTrackKey });
  assert.notEqual(rows[0].remediationCycleId, rows[1].remediationCycleId);
});
