'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createAnalystAssistantService } = require('../src/services/analyst-assistant');
const { handleAnalystAssistantRoutes } = require('../src/routes/analyst-assistant');

function serviceFixture(options = {}) {
  const db = {
    advisories: [{ cve: 'CVE-2026-1234', title: 'Example vulnerability', severity: 'Critical', cvss: 9.8, source: 'NIST NVD', attackTechniques: ['T1059.001'] }],
    threatIntelligenceArticles: [{ id: 'news-1', title: 'PowerShell activity linked to CVE-2026-1234', summary: 'Observed technique T1059.001 in recent intrusion activity.', source: 'Unit 42', url: 'https://example.test/research', publishedAt: '2026-12-08T00:00:00.000Z', cves: ['CVE-2026-1234'], attackTechniques: ['T1059.001'] }],
    results: [
      { id: 'r1', cve: 'CVE-2026-1234', product: 'Payments API', component: 'express', version: '4.18.2', severity: 'Critical', verdict: 'IMPACTED', status: 'Open', teamId: 'team-1' },
      { id: 'r2', cve: 'CVE-2026-1234', product: 'Other API', component: 'express', version: '4.18.2', severity: 'Critical', verdict: 'IMPACTED', status: 'Open', teamId: 'team-2' }
    ],
    inventory: [
      { id: 'i1', product: 'Payments API', component: 'express', version: '4.18.2', teamId: 'team-1', purl: 'pkg:npm/express@4.18.2' },
      { id: 'i2', product: 'Other API', component: 'express', version: '4.18.2', teamId: 'team-2' }
    ]
  };
  const assistant = createAnalystAssistantService({
    getDb: () => db,
    teamScopedResults: () => db.results.filter(row => row.teamId === 'team-1'),
    getVisibleInventory: () => db.inventory.filter(row => row.teamId === 'team-1'),
    env: options.env || {},
    fetchImpl: options.fetchImpl || global.fetch
  });
  return { assistant, db };
}

test('local analyst assistant answers from team-visible advisory, finding and inventory evidence', async () => {
  const { assistant } = serviceFixture();
  const result = await assistant.query('What is the status of CVE-2026-1234?', { id: 'user-1' });
  assert.equal(result.provider, 'Local');
  assert.equal(result.externalProcessing, false);
  assert.match(result.answer, /CVE-2026-1234/);
  assert.equal(result.evidence.advisories.length, 1);
  assert.equal(result.evidence.findings.length, 1);
  assert.equal(result.evidence.inventory.length, 1);
  assert.equal(result.evidence.findings[0].product, 'Payments API');
  assert.ok(!JSON.stringify(result).includes('Other API'));
});

test('assistant correlates MITRE ATT&CK techniques with threat-news context and tracked CVEs', async () => {
  const { assistant } = serviceFixture();
  const result = await assistant.query('Explain T1059.001 for CVE-2026-1234', { id: 'user-1' });
  assert.equal(result.provider, 'Local');
  assert.match(result.answer, /MITRE ATT&CK technique scope: T1059.001/);
  assert.match(result.answer, /1 related threat-intelligence article/);
  assert.equal(result.evidence.threatArticles.length, 1);
  assert.equal(result.evidence.threatArticles[0].source, 'Unit 42');
  assert.deepEqual(result.evidence.threatArticles[0].attackTechniques, ['T1059.001']);
});

test('assistant does not claim a missing match means not affected', async () => {
  const { assistant } = serviceFixture();
  const result = await assistant.query('CVE-2026-9999', { id: 'user-1' });
  assert.match(result.answer, /does not prove that the product or vulnerability is unaffected/);
});

test('external AI processing is disabled unless explicit data-sharing opt-in is configured', async () => {
  let calls = 0;
  const { assistant } = serviceFixture({
    env: { THREAVISE_AI_API_URL: 'https://ai.example.test/v1/chat/completions', THREAVISE_AI_API_KEY: 'test-key', THREAVISE_AI_MODEL: 'test-model' },
    fetchImpl: async () => { calls++; return { ok: true, json: async () => ({ choices: [{ message: { content: 'AI answer' } }] }) }; }
  });
  assert.equal(assistant.status().enabled, false);
  const result = await assistant.query('CVE-2026-1234', { id: 'user-1' });
  assert.equal(result.provider, 'Local');
  assert.equal(calls, 0);
});

test('external AI runs only after explicit data-sharing opt-in', async () => {
  let calls = 0, request;
  const { assistant } = serviceFixture({
    env: {
      THREAVISE_AI_DATA_SHARING: 'true',
      THREAVISE_AI_API_URL: 'https://ai.example.test/v1/chat/completions',
      THREAVISE_AI_API_KEY: 'test-key', THREAVISE_AI_MODEL: 'test-model'
    },
    fetchImpl: async (_url, options) => {
      calls++; request = options;
      return { ok: true, json: async () => ({ choices: [{ message: { content: 'Evidence-backed AI analysis.' } }] }) };
    }
  });
  const result = await assistant.query('CVE-2026-1234', { id: 'user-1' });
  assert.equal(calls, 1);
  assert.equal(result.provider, 'Configured provider');
  assert.equal(result.externalProcessing, true);
  assert.match(result.answer, /Evidence-backed AI analysis/);
  assert.match(request.headers.authorization, /^Bearer /);
  assert.ok(!request.body.includes('Other API'));
  assert.ok(request.body.includes('threatArticles'));
  assert.ok(request.body.includes('PowerShell activity linked to CVE-2026-1234'));
});

test('assistant API exposes mode and validates authenticated questions', async () => {
  const { assistant } = serviceFixture();
  let response;
  const statusHandled = await handleAnalystAssistantRoutes({
    req: { method: 'GET' }, res: {}, u: new URL('http://localhost/api/analyst-assistant/status'),
    a: { user: { id: 'user-1' } }, send: (_res, status, payload) => { response = { status, payload }; }, assistant
  });
  assert.equal(statusHandled, true);
  assert.equal(response.status, 200);
  assert.equal(response.payload.externalProcessing, false);

  const queryHandled = await handleAnalystAssistantRoutes({
    req: { method: 'POST' }, res: {}, u: new URL('http://localhost/api/analyst-assistant/query'),
    a: { user: { id: 'user-1' } }, body: async () => ({ question: ' ' }),
    send: (_res, status, payload) => { response = { status, payload }; }, assistant
  });
  assert.equal(queryHandled, true);
  assert.equal(response.status, 400);
  assert.match(response.payload.error, /at least 3 characters/);
});


test('React navigation exposes the team-scoped Analyst Assistant module', () => {
  const app = require('./helpers/application-source').readFrontendSource();
  const modulePages = require('./helpers/application-source').readFrontendSource('ModulePages.jsx');
  assert.match(app, /id: "assistant", label: "Analyst Assistant"/);
  assert.match(modulePages, /case "assistant": return <AnalystAssistantPage user=\{user\} \/>/);
  assert.match(modulePages, /api\("\/api\/analyst-assistant\/query"/);
  assert.match(modulePages, /Related threat intelligence/);
  assert.match(modulePages, /answer\.evidence\?\.threatArticles/);
});
