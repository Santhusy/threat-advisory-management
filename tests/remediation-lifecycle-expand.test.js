'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('React Latest Impact Findings expands into a status-bearing remediation audit history', () => {
  const app = fs.readFileSync('frontend/src/App.jsx', 'utf8');
  const modules = readFrontendSource();
  const server = readServerSource();
  const scanner = fs.readFileSync('src/services/impact-scanner.js', 'utf8');

  assert.ok(app.includes('toggleFindingHistory(row)'));
  assert.ok(app.includes('api("/api/remediation/history?resultId="'));
  assert.ok(app.includes('Remediation audit history ·'));
  assert.ok(app.includes('Component status'));
  assert.ok(app.includes('componentStatus.summaryText'));
  assert.ok(app.includes('<StatusPill value={latestUpdate.status || "Open"} />'));
  assert.ok(app.includes('Not recorded for this event'));
  assert.ok(modules.includes('Remediation history ·'));
  assert.ok(server.includes('const impactScanner = createImpactScanner'));
  assert.ok(server.includes("appendRemediationAudit(r,'Finding closed'"));
  assert.ok(scanner.includes("appendRemediationAudit(result,'Finding closed'"));
  assert.ok(server.includes('appendRemediationAudit'));
});
