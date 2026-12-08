'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('remediation audit history records ownership and remediation lifecycle events', () => {
  const server = readServerSource();
  for (const marker of [
    'appendRemediationAudit', 'Finding identified',
    'Assignment tracking started', 'Reassigned', 'Acknowledged',
    'Status updated', 'Patch details submitted', 'Patch verified',
    'Finding reopened', 'remediationUpdatedBy'
  ]) assert.ok(server.includes(marker), 'Missing server audit event behavior: ' + marker);
});

test('React remediation views display assignment, patch and status history', () => {
  const frontend = readFrontendSource();
  assert.ok(frontend.includes('Remediation history ·'));
  assert.ok(frontend.includes('previousAssignee'));
  assert.ok(frontend.includes('Patched version'));
  assert.ok(frontend.includes('previousStatus'));
  assert.ok(frontend.includes('Not recorded for this event'));
  assert.ok(frontend.includes('/api/remediation/history?resultId='));
});
