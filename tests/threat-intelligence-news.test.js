'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { handleFeedRoutes } = require('../src/routes/feeds');

function context(method, url, db, values = {}) {
  let response;
  let saved = false;
  const req = { method };
  const res = {};
  const u = new URL(url, 'http://localhost');
  const a = { user: { id: 'user-1', role: 'analyst' } };
  return {
    req, res, u, a, db,
    body: async () => values,
    send: (_res, status, payload) => { response = { status, payload }; },
    saveDb: () => { saved = true; },
    requireRole: () => true,
    get response() { return response; },
    get saved() { return saved; }
  };
}

test('news API returns newest articles and filters by source, search and date window', async () => {
  const db = { threatIntelligenceArticles: [
    { id: 'new', source: 'Unit 42', title: 'New CVE research', summary: 'Critical issue', cves: ['CVE-2026-1234'], publishedAt: '2026-12-08T10:00:00.000Z', readBy: [] },
    { id: 'old', source: 'Krebs', title: 'Old story', summary: 'Archive', cves: [], publishedAt: '2025-01-01T00:00:00.000Z', readBy: [] }
  ] };
  const ctx = context('GET', '/api/threat-intelligence/news?q=CVE-2026-1234&source=Unit%2042&days=30', db);
  await handleFeedRoutes(ctx);
  assert.equal(ctx.response.status, 200);
  assert.equal(ctx.response.payload.total, 1);
  assert.equal(ctx.response.payload.items[0].id, 'new');
  assert.equal(ctx.response.payload.items[0].isRead, false);
  assert.equal(ctx.response.payload.items[0].readBy, undefined);
});

test('news read state is recorded per authenticated user and persisted', async () => {
  const db = { threatIntelligenceArticles: [{ id: 'article-1', title: 'Story', readBy: [] }] };
  const ctx = context('POST', '/api/threat-intelligence/news/read', db, { id: 'article-1' });
  await handleFeedRoutes(ctx);
  assert.equal(ctx.response.payload.updated, 1);
  assert.deepEqual(db.threatIntelligenceArticles[0].readBy, ['user-1']);
  assert.equal(ctx.saved, true);
});


test('news API exposes live advisory and finding correlations and supports risk filters', async () => {
  const db = {
    advisories: [{ cve: 'CVE-2026-1234', source: 'CISA KEV', severity: 'Critical', cvss: 9.8, epss: 0.95, knownExploited: true }],
    results: [{ cve: 'CVE-2026-1234', severity: 'Critical', cvss: 9.8 }],
    threatIntelligenceArticles: [
      { id: 'linked', source: 'Unit 42', title: 'Research CVE-2026-1234', summary: 'Critical exploit', cves: ['CVE-2026-1234'], publishedAt: new Date().toISOString(), readBy: [] },
      { id: 'unlinked', source: 'Krebs', title: 'Other research', cves: [], publishedAt: new Date().toISOString(), readBy: [] }
    ]
  };
  const ctx = context('GET', '/api/threat-intelligence/news?correlated=true&exploited=true&severity=critical', db);
  await handleFeedRoutes(ctx);
  assert.equal(ctx.response.status, 200);
  assert.equal(ctx.response.payload.total, 1);
  assert.equal(ctx.response.payload.items[0].id, 'linked');
  assert.equal(ctx.response.payload.items[0].correlatedCveCount, 1);
  assert.equal(ctx.response.payload.items[0].matchedAdvisoryCount, 1);
  assert.equal(ctx.response.payload.items[0].matchedFindingCount, 1);
  assert.equal(ctx.response.payload.items[0].knownExploited, true);
  assert.equal(ctx.response.payload.intelligence.correlatedArticles, 1);
});
