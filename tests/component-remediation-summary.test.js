'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { summarizeComponentRemediation } = require('../src/services/component-remediation-summary');

test('a newly open CVE keeps a component action-required when older CVEs are verified patched', () => {
  const findings = Array.from({ length: 99 }, (_, index) => ({
    cve: 'CVE-2026-' + String(index + 1).padStart(5, '0'),
    verdict: 'NOT AFFECTED',
    status: 'Verified Patched'
  }));
  findings.push({ cve: 'CVE-2026-99999', verdict: 'IMPACTED', status: 'Open' });

  const summary = summarizeComponentRemediation(findings);
  assert.equal(summary.cveCount, 100);
  assert.equal(summary.status, 'Action Required');
  assert.equal(summary.actionRequiredCount, 1);
  assert.equal(summary.statusCounts['Verified Patched'], 99);
  assert.equal(summary.statusCounts.Open, 1);
  assert.equal(summary.summaryText, '1 Open · 99 Verified Patched');
  assert.equal(summary.verdict, 'IMPACTED');
});

test('a component is Verified Patched only when every CVE finding is verified patched', () => {
  const summary = summarizeComponentRemediation([
    { verdict: 'NOT AFFECTED', status: 'Verified Patched' },
    { verdict: 'NOT AFFECTED', status: 'Verified Patched' }
  ]);
  assert.equal(summary.status, 'Verified Patched');
  assert.equal(summary.actionRequiredCount, 0);
});

test('Patch Applied and Validation Pending remain action-required until CVE verification completes', () => {
  const summary = summarizeComponentRemediation([
    { verdict: 'NOT AFFECTED', status: 'Verified Patched' },
    { verdict: 'IMPACTED', status: 'Patch Applied' },
    { verdict: 'VERIFY MATCH', status: 'Validation Pending' }
  ]);
  assert.equal(summary.status, 'Action Required');
  assert.equal(summary.actionRequiredCount, 2);
  assert.equal(summary.statusCounts['Patch Applied'], 1);
  assert.equal(summary.statusCounts['Validation Pending'], 1);
});

test('mixed terminal CVE outcomes are not presented as fully patched', () => {
  const summary = summarizeComponentRemediation([
    { verdict: 'NOT AFFECTED', status: 'Verified Patched' },
    { verdict: 'NOT AFFECTED', status: 'Accepted risk' }
  ]);
  assert.equal(summary.status, 'Mixed');
});
