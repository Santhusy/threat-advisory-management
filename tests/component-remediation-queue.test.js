'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { prioritizeComponentRemediation } = require('../src/services/component-remediation-queue');

test('one newest unresolved applicable CVE is primary per component and deployment track', () => {
  const rows = [
    { id: 'old', inventoryItemId: 'chrome', deployment: 'saas', reportedDate: '2026-12-01', verdict: 'IMPACTED', status: 'Open' },
    { id: 'new', inventoryItemId: 'chrome', deployment: 'saas', reportedDate: '2026-12-10', verdict: 'IMPACTED', status: 'Open' },
    { id: 'onprem', inventoryItemId: 'chrome', deployment: 'on-premises', reportedDate: '2026-12-09', verdict: 'IMPACTED', status: 'Open' }
  ];
  const result = prioritizeComponentRemediation(rows);
  assert.equal(result.find(row => row.id === 'new').isPrimaryRemediationAssignment, true);
  assert.equal(result.find(row => row.id === 'old').remediationAssignmentPriority, 'Background Finding');
  assert.equal(result.find(row => row.id === 'onprem').isPrimaryRemediationAssignment, true);
});

test('terminal and non-applicable CVEs cannot become the primary remediation assignment', () => {
  const rows = [
    { id: 'patched', inventoryItemId: 'chrome', reportedDate: '2026-12-10', verdict: 'IMPACTED', status: 'Verified Patched' },
    { id: 'not-affected', inventoryItemId: 'chrome', reportedDate: '2026-12-11', verdict: 'NOT AFFECTED', status: 'Open' },
    { id: 'open', inventoryItemId: 'chrome', reportedDate: '2026-12-09', verdict: 'LIKELY IMPACTED', status: 'Open' }
  ];
  const result = prioritizeComponentRemediation(rows);
  assert.equal(result.find(row => row.id === 'open').isPrimaryRemediationAssignment, true);
  assert.equal(result.find(row => row.id === 'patched').remediationAssignmentPriority, 'No Active Assignment');
});

test('older unresolved findings remain visible as background findings and are not closed', () => {
  const rows = [
    { id: 'older', inventoryItemId: 'openssl', reportedDate: '2026-12-01', verdict: 'IMPACTED', status: 'Open' },
    { id: 'newer', inventoryItemId: 'openssl', reportedDate: '2026-12-02', verdict: 'IMPACTED', status: 'Open' }
  ];
  const result = prioritizeComponentRemediation(rows);
  assert.equal(result.length, 2);
  assert.equal(result.find(row => row.id === 'older').status, 'Open');
  assert.equal(result.find(row => row.id === 'older').remediationAssignmentPriority, 'Background Finding');
});
