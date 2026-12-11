'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

test('dashboard findings include the complete remediation lifecycle, including acknowledged and reopened findings', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  for (const status of [
    'OPEN', 'ACKNOWLEDGED', 'IN PROGRESS', 'PATCH APPLIED',
    'VALIDATION PENDING', 'VERIFIED PATCHED', 'NOT AFFECTED',
    'ACCEPTED RISK', 'FALSE POSITIVE'
  ]) {
    assert.ok(server.includes("'" + status + "'"), 'Server dashboard filter is missing ' + status);
  }
  for (const status of [
    'open', 'acknowledged', 'in progress', 'patch applied',
    'validation pending', 'verified patched', 'not affected',
    'accepted risk', 'false positive'
  ]) {
    assert.ok(frontend.includes('"' + status + '"'), 'React dashboard filter is missing ' + status);
  }
});

test('dashboard findings expose the latest remediation timestamp and actor for consistent component grouping', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  assert.ok(server.includes('remediationUpdatedAt:row.remediationUpdatedAt||row.updatedAt||'));
  assert.ok(server.includes('const resultActivityAt=row=>Math.max(0,...['));
  assert.ok(server.includes('row.remediationUpdatedAt,row.identifiedAt,row.updatedAt,row.publishedDate,row.reportedDate,row.lastSeenAt'));
  assert.ok(frontend.includes('Date.parse(b.remediationUpdatedAt || b.updatedAt || b.identifiedAt || "")'));
  assert.ok(frontend.includes('const latestUpdated ='));
});

test('manual status transitions retain actor, timestamp, previous status and append remediation audit history', () => {
  const server = readServerSource();
  assert.ok(server.includes('r.remediationUpdatedById='));
  assert.ok(server.includes('r.remediationUpdatedAt=new Date().toISOString()'));
  assert.ok(server.includes('appendRemediationAudit(r,remediationEventName'));
  assert.ok(server.includes('previousStatus:remediationPriorStatus,status:r.status'));
  assert.ok(server.includes("if(r.status==='Acknowledged')r.acknowledgedAt=r.remediationUpdatedAt"));
  assert.ok(server.includes("u.pathname==='/api/remediation/history'"));
});
