'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('React remediation timeline and backend cover ownership and remediation lifecycle', () => {
  const server = readServerSource();
  const modules = readFrontendSource('ModulePages.jsx');
  const app = readFrontendSource('App.jsx');
  for (const marker of ['remediation-audit-trail-v1', 'appendRemediationAudit', 'Finding identified', 'Assignment tracking started', 'Reassigned', 'Acknowledged', 'Status updated', 'Patch details submitted', 'Patch verified', 'Finding reopened', 'remediationUpdatedBy']) {
    assert.ok(server.includes(marker), 'Missing audit event: ' + marker);
  }
  assert.ok(modules.includes('/api/remediation/history?resultId='));
  assert.ok(modules.includes('Current action status'));
  assert.ok(modules.includes('previousAssignee'));
  assert.ok(modules.includes('Patched version'));
  assert.ok(app.includes('Remediation audit history ·'));
});
