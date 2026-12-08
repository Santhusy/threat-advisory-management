'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { correlateThreatArticle, extractThreatArticleCves } = require('../src/services/threat-intelligence');

test('threat articles correlate CVEs with tracked advisories and impact findings', () => {
  const article = { cves: ['CVE-2026-1234', 'cve-2026-1234', 'not-a-cve'] };
  const db = {
    advisories: [{ cve: 'CVE-2026-1234', source: 'CISA KEV', severity: 'Critical', cvss: 9.8, epss: 0.94, knownExploited: true }],
    results: [{ cve: 'CVE-2026-1234', severity: 'High', cvss: 8.1, epss: 0.91 }]
  };
  const result = correlateThreatArticle(article, db);
  assert.deepEqual(result.cves, ['CVE-2026-1234']);
  assert.equal(result.correlatedCveCount, 1);
  assert.equal(result.matchedAdvisoryCount, 1);
  assert.equal(result.matchedFindingCount, 1);
  assert.equal(result.knownExploited, true);
  assert.equal(result.maxCvss, 9.8);
  assert.equal(result.maxEpss, 0.94);
  assert.equal(result.correlations[0].severity, 'Critical');
});

test('articles without tracked CVEs remain uncorrelated without false positives', () => {
  const result = correlateThreatArticle({ cves: ['CVE-2026-5555'] }, {
    advisories: [{ cve: 'CVE-2026-5556', severity: 'Critical' }],
    results: []
  });
  assert.equal(result.correlatedCveCount, 0);
  assert.equal(result.matchedAdvisoryCount, 0);
  assert.equal(result.knownExploited, false);
  assert.equal(result.maxCvss, null);
});

test('article CVE extraction normalizes and de-duplicates CVE references', () => {
  const result = extractThreatArticleCves({
    title: 'Vendor fixes CVE-2026-1234',
    text: 'The same CVE-2026-1234 is discussed alongside CVE-2026-12345.'
  }, text => (text.match(/CVE-\\d{4}-\\d{4,7}/gi) || []));
  assert.deepEqual(result, ['CVE-2026-1234', 'CVE-2026-12345']);
});
