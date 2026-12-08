'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { extractThreatArticleIndicators } = require('../src/services/threat-intelligence');
const { handleFeedRoutes } = require('../src/routes/feeds');

test('threat article indicators extract CVEs and MITRE ATT&CK technique IDs', () => {
  const indicators = extractThreatArticleIndicators({
    title: 'Ransomware activity uses T1059.001',
    summary: 'Researchers observed CVE-2026-1234 and technique t1059 in the intrusion chain.'
  });
  assert.deepEqual(indicators.cves, ['CVE-2026-1234']);
  assert.deepEqual(indicators.attackTechniques, ['T1059.001', 'T1059']);
});

test('indicator extraction ignores malformed technique identifiers and de-duplicates valid IDs', () => {
  const indicators = extractThreatArticleIndicators({
    text: 'T1059 T1059 t1059.001 T1059.0001 T123 T10599'
  });
  assert.deepEqual(indicators.attackTechniques, ['T1059', 'T1059.001']);
});

function context(url, db) {
  let response;
  const u = new URL(url, 'http://localhost');
  return {
    req: { method: 'GET' }, res: {}, u,
    a: { user: { id: 'analyst-1', role: 'analyst' } }, db,
    requireRole: () => true,
    send: (_res, status, payload) => { response = { status, payload }; },
    get response() { return response; }
  };
}

test('threat news API filters by ATT&CK technique and reports technique coverage', async () => {
  const db = {
    advisories: [], results: [],
    threatIntelligenceArticles: [
      { id: 'one', title: 'PowerShell activity T1059.001', summary: 'CVE-2026-1234', cves: [], publishedAt: new Date().toISOString(), readBy: [] },
      { id: 'two', title: 'Credential access T1003', summary: 'Research update', cves: [], publishedAt: new Date().toISOString(), readBy: [] }
    ]
  };
  const ctx = context('/api/threat-intelligence/news?technique=T1059.001', db);
  await handleFeedRoutes(ctx);
  assert.equal(ctx.response.status, 200);
  assert.equal(ctx.response.payload.total, 1);
  assert.deepEqual(ctx.response.payload.items[0].attackTechniques, ['T1059.001']);
  assert.equal(ctx.response.payload.intelligence.articlesWithAttackTechniques, 2);
  assert.equal(ctx.response.payload.intelligence.distinctAttackTechniques, 2);
});
