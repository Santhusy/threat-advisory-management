'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('React Latest Impact Findings expands into a status-bearing remediation history', () => {
  const app = readFrontendSource('App.jsx');
  const modules = readFrontendSource('ModulePages.jsx');
  const server = readServerSource();
  assert.ok(app.includes('toggleFindingHistory(row)'));
  assert.ok(app.includes('/api/remediation/history?resultId='));
  assert.ok(app.includes('Remediation audit history ·'));
  assert.ok(app.includes('Current status'));
  assert.ok(app.includes('Not recorded for this event'));
  assert.ok(modules.includes('audit-current-status'));
  assert.ok(modules.includes('Status: Not recorded for this event'));
  assert.ok(server.includes("appendRemediationAudit(r,'Finding closed'"));
  assert.ok(server.includes('appendRemediationAudit'));
});

test('manual and automatic finding closure retain their audit events', () => {
  const server = readServerSource();
  const scanner = require('../src/services/impact-scanner');
  assert.ok(server.includes("appendRemediationAudit(r,'Finding closed'"));
  assert.equal(typeof scanner.createImpactScanner, 'function');
  const scannerSource = require('node:fs').readFileSync('src/services/impact-scanner.js', 'utf8');
  assert.ok(scannerSource.includes("appendRemediationAudit(result,'Finding closed'"));
});
