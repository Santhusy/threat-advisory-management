'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { norm, verCmp, assess } = require('../src/domain/versioning');
const { csvEscape, csvBuffer, parseCsv } = require('../src/http/csv');
const { hash, verify, safeSecretEqual } = require('../src/auth/passwords');
const {
  cvesIn,
  severity,
  rangesV5,
  parseCve5,
  parseEuvdIds,
  normalizeRecord
} = require('../src/integrations/advisory-parsers');

test('versioning helpers normalize values and compare versions consistently', () => {
  assert.equal(norm('  OpenSSL  '), 'openssl');
  assert.equal(verCmp('v3.0.10', '3.0.9'), 1);
  assert.equal(verCmp('1.2.0', '1.2'), 0);
  assert.equal(verCmp('2.0', '2.1'), -1);
});

test('affected-version assessment distinguishes impacted and fixed versions', () => {
  const advisory = { affected: '>=1.0 <2.0', fixed: '2.0' };
  assert.equal(assess(advisory, { version: '1.5.0' }, 'Exact').verdict, 'IMPACTED');
  assert.equal(assess(advisory, { version: '2.0.0' }, 'Exact').verdict, 'NOT AFFECTED');
  assert.equal(assess({ affected: 'all', fixed: '' }, { version: '1.0.0' }, 'Partial').verdict, 'LIKELY IMPACTED');
});

test('CSV helpers escape, serialize and parse quoted rows', () => {
  assert.equal(csvEscape('value,with comma'), '"value,with comma"');
  const csv = csvBuffer([{ Component: 'Web, API', Version: '1.2.3' }, { Component: 'DB', Version: '4.5.6' }]).toString('utf8');
  assert.deepEqual(parseCsv(csv), [
    { Component: 'Web, API', Version: '1.2.3' },
    { Component: 'DB', Version: '4.5.6' }
  ]);
});

test('password helpers verify the matching password and compare secrets safely', () => {
  const passwordRecord = hash('Test-Password-123!');
  const userRecord = { salt: passwordRecord.salt, passwordHash: passwordRecord.hash };
  assert.equal(verify('Test-Password-123!', userRecord), true);
  assert.equal(verify('incorrect', userRecord), false);
  assert.equal(safeSecretEqual('token-a', 'token-a'), true);
  assert.equal(safeSecretEqual('token-a', 'token-b'), false);
  assert.equal(safeSecretEqual('', ''), false);
});

test('advisory parsers normalize CVE identifiers and severity', () => {
  assert.deepEqual(cvesIn('CVE-2026-12345 and cve-2026-12345; CVE-2025-9876'), ['CVE-2026-12345', 'CVE-2025-9876']);
  assert.deepEqual(parseEuvdIds([{ id: 'EUVD-1', aliases: ['CVE-2026-12345'] }, { cve: 'CVE-2025-9876' }]), ['CVE-2026-12345', 'CVE-2025-9876']);
  assert.equal(severity(9.8), 'Critical');
  assert.equal(severity(7.5), 'High');
  assert.equal(severity(5.2), 'Medium');
  assert.equal(severity(2.0), 'Low');
});

test('CVE 5 affected ranges and records are parsed without URL or network dependencies', () => {
  assert.deepEqual(rangesV5([{ status: 'affected', version: '1.0', lessThan: '2.0' }]), { affected: '>=1.0 <2.0', fixed: '2.0' });
  const parsed = parseCve5({
    cveMetadata: { state: 'PUBLISHED', cveId: 'CVE-2026-12345', datePublished: '2026-12-01' },
    containers: { cna: {
      descriptions: [{ lang: 'en', value: 'Example issue' }],
      metrics: [{ cvssV3_1: { baseScore: 9.1 } }],
      affected: [{ vendor: 'Example', product: 'Server', versions: [{ status: 'affected', version: '1.0', lessThan: '2.0' }] }],
      references: [{ url: 'https://example.test/advisory' }]
    } }
  });
  assert.equal(parsed.cve, 'CVE-2026-12345');
  assert.equal(parsed.severity, 'Critical');
  assert.equal(parsed.components[0].affected, '>=1.0 <2.0');
  assert.equal(normalizeRecord({ cvss: '7.5' }).severity, 'High');
});

const { handleAuthenticationRoute } = require('../src/routes/authentication');
const { buildReportsPayload, handleReportsRoute } = require('../src/routes/reports');
const { buildCertInLatestResponse } = require('../src/routes/advisory');
const { handleInventoryTemplateRoute, redactImpactScanStatus, buildInventoryImpactRefreshPayload } = require('../src/routes/inventory');
const { redactFeedRefreshStatus } = require('../src/routes/feeds');
const { createRemediationAudit, handleRemediationNotificationRoutes } = require('../src/routes/remediation');

test('authentication route module handles setup status using injected dependencies', async () => {
  let response;
  const handled = await handleAuthenticationRoute(
    { method: 'GET' },
    { marker: 'res' },
    { pathname: '/api/setup-status' },
    {
      getUsers: () => [],
      send: (_res, status, payload) => { response = { status, payload }; }
    }
  );
  assert.equal(handled, true);
  assert.deepEqual(response, { status: 200, payload: { needsSetup: true, setupTokenRequired: true } });
});

test('reports route module preserves terminal statuses and filters irrelevant findings', () => {
  const payload = buildReportsPayload({
    reportSnapshots: [{ date: '2026-12-01' }],
    results: [
      { id: 'a', verdict: 'IMPACTED', status: 'Open' },
      { id: 'b', verdict: 'NOT AFFECTED', status: 'Verified Patched' },
      { id: 'c', verdict: 'IMPACTED', status: 'Accepted risk' },
      { id: 'd', verdict: 'IMPACTED', status: 'In Progress' }
    ],
    advisories: [], inventory: [], onPremInventory: [], products: [], teams: [], auditLog: []
  }, '', { role: 'admin' });
  assert.deepEqual(payload.results.map(row => row.id), ['a', 'b', 'd']);
  assert.equal(payload.snapshots.length, 1);
  assert.ok(payload.generatedAt);
});


test('report payload resolves missing finding team from its linked inventory component', () => {
  const payload = buildReportsPayload({
    results: [
      { id: 'finding-linked', inventoryItemId: 'inventory-a', component: 'Google Chrome', product: 'IT-INFRA', status: 'Open', verdict: 'IMPACTED' },
      { id: 'finding-other', component: 'Unmatched Component', status: 'Open', verdict: 'IMPACTED' }
    ],
    inventory: [{ id: 'inventory-a', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-a' }],
    onPremInventory: [],
    products: [],
    teams: [{ id: 'team-a', name: 'IT Team' }],
    advisories: [],
    auditLog: [],
    reportSnapshots: []
  }, '', { role: 'analyst', teamIds: ['team-a'] });
  assert.deepEqual(payload.results.map(row => row.id), ['finding-linked']);
  assert.equal(payload.results[0].teamId, 'team-a');
  assert.equal(payload.results[0].teamName, 'IT Team');
  assert.equal(payload.results[0].inventoryItemId, 'inventory-a');
});

test('reports resolve legacy findings through matched inventory component and product ownership', () => {
  const payload = buildReportsPayload({
    results: [
      { id: 'legacy-finding', cve: 'CVE-2026-12345', component: 'Chromium advisory label', matched: 'Google Chrome', product: 'IT-INFRA', status: 'Open', verdict: 'IMPACTED' }
    ],
    inventory: [{ id: 'inventory-legacy', product: 'IT-INFRA', component: 'Google Chrome', teamId: '' }],
    onPremInventory: [],
    products: [{ id: 'product-it-infra', name: 'IT-INFRA', teamId: 'team-infra' }],
    teams: [{ id: 'team-infra', name: 'IT-INFRA Team' }],
    advisories: [],
    auditLog: [],
    reportSnapshots: []
  }, '', { role: 'admin' });
  assert.equal(payload.results.length, 1);
  assert.equal(payload.results[0].inventoryItemId, 'inventory-legacy');
  assert.equal(payload.results[0].component, 'Google Chrome');
  assert.equal(payload.results[0].teamId, 'team-infra');
  assert.equal(payload.results[0].teamName, 'IT-INFRA Team');
});

test('reports retain explicit inventory team ownership ahead of product team fallback', () => {
  const payload = buildReportsPayload({
    results: [
      { id: 'finding', inventoryItemId: 'inventory-a', product: 'IT-INFRA', status: 'Open', verdict: 'IMPACTED' }
    ],
    inventory: [{ id: 'inventory-a', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-inventory' }],
    onPremInventory: [],
    products: [{ id: 'product-a', name: 'IT-INFRA', teamId: 'team-product' }],
    teams: [{ id: 'team-inventory', name: 'Inventory Team' }, { id: 'team-product', name: 'Product Team' }],
    advisories: [], auditLog: [], reportSnapshots: []
  }, '', { role: 'admin' });
  assert.equal(payload.results[0].teamId, 'team-inventory');
  assert.equal(payload.results[0].teamName, 'Inventory Team');
});

test('report snapshot is recorded only by the explicit generate action', async () => {
  let snapshots = 0;
  let response;
  const deps = {
    req: { method: 'GET' }, res: {}, u: { pathname: '/api/reports/generate' },
    a: { user: { role: 'admin' } }, requireRole: () => true,
    recordReportSnapshot: () => { snapshots += 1; },
    db: { results: [], inventory: [], onPremInventory: [], products: [], teams: [], advisories: [], auditLog: [], reportSnapshots: [] },
    send: (_res, status, payload) => { response = { status, payload }; }
  };
  assert.equal(await handleReportsRoute(deps), false);
  assert.equal(snapshots, 0);
  deps.req = { method: 'POST' };
  assert.equal(await handleReportsRoute(deps), true);
  assert.equal(snapshots, 1);
  assert.equal(response.status, 200);
});

test('advisory route module builds the CERT-In latest response from saved advisories', () => {
  const result = buildCertInLatestResponse({
    advisories: [
      { id: '1', source: 'CERT-In', description: 'Older advisory', publishedDate: '2026-11-01' },
      { id: '2', source: 'CERT-IN CIVN', description: 'Newer advisory', publishedDate: '2026-12-01' },
      { id: '3', source: 'NVD', description: 'Other source', publishedDate: '2026-12-02' }
    ]
  }, { sourceMeta: { certin: { lastStatus: 'Successful' } } });
  assert.equal(result.items.length, 2);
  assert.equal(result.items[0].id, '2');
  assert.equal(result.status, 'Successful');
});

test('inventory route module serves the CSV template through injected response helpers', () => {
  let downloaded;
  const handled = handleInventoryTemplateRoute({
    req: { method: 'GET' },
    res: {},
    u: { pathname: '/api/inventory-template' },
    csvBuffer: rows => Buffer.from(JSON.stringify(rows)),
    download: (_res, name, buffer, contentType) => { downloaded = { name, buffer: buffer.toString(), contentType }; }
  });
  assert.equal(handled, true);
  assert.equal(downloaded.name, 'product-inventory-template.csv');
  assert.match(downloaded.buffer, /nginx/);
  assert.match(downloaded.contentType, /text\/csv/);
});

test('inventory impact refresh returns only the completed component delta and respects team scope', () => {
  const db = {
    updatedAt: '2026-12-07T13:39:40.293Z',
    inventory: [
      { id: 'i-chrome', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-1' },
      { id: 'i-nginx', product: 'IT-INFRA', component: 'Nginx', teamId: 'team-1' },
      { id: 'i-other-team', product: 'IT-INFRA', component: 'Google Chrome', teamId: 'team-2' }
    ],
    impactEmailOutbox: [{ id: 'private-mail' }],
    advisories: Array.from({ length: 100 }, (_, index) => ({ id: 'advisory-' + index }))
  };
  const resultRows = [
    { id: 'r-chrome', product: 'IT-INFRA', component: 'Google Chrome', matched: 'Google Chrome', teamId: 'team-1', status: 'Open' },
    { id: 'r-nginx', product: 'IT-INFRA', component: 'Nginx', matched: 'Nginx', teamId: 'team-1', status: 'Open' },
    { id: 'r-other-team', product: 'IT-INFRA', component: 'Google Chrome', matched: 'Google Chrome', teamId: 'team-2', status: 'Open' }
  ];
  const user = { id: 'analyst-1', role: 'analyst', teamIds: ['team-1'] };
  const payload = buildInventoryImpactRefreshPayload({
    snapshot: { jobId: 'job-1', status: 'Completed', product: 'IT-INFRA', components: ['google chrome'] },
    db,
    user,
    teamScopedResults: () => resultRows.filter(row => row.teamId === 'team-1'),
    isCrossTeamUser: currentUser => ['admin', 'superadmin'].includes(currentUser.role),
    userTeamSet: currentUser => new Set(currentUser.teamIds),
    norm: value => String(value || '').trim().toLowerCase()
  });

  assert.equal(payload.ok, true);
  assert.equal(payload.jobId, 'job-1');
  assert.equal(payload.status, 'Completed');
  assert.deepEqual(payload.inventory.map(row => row.id), ['i-chrome']);
  assert.deepEqual(payload.results.map(row => row.id), ['r-chrome']);
  assert.equal(payload.updatedAt, db.updatedAt);
  assert.equal(payload.remediationSummary.total, 2);
  assert.equal(Object.hasOwn(payload, 'advisories'), false);
  assert.equal(Object.hasOwn(payload, 'impactEmailOutbox'), false);
});

test('non-admin impact status hides other teams component names and detailed scan errors', () => {
  const snapshot = {
    jobId: 'job-1',
    status: 'Running',
    running: true,
    queued: false,
    progress: 45,
    scanned: 45,
    total: 100,
    matches: 3,
    components: ['Internal Product Component'],
    pendingComponents: ['Another Component'],
    product: 'Confidential Product',
    pendingProduct: 'Another Product',
    source: 'inventory-single-change',
    imported: 1,
    pendingImported: 2,
    lastError: 'Scan failed for Confidential Product',
    lastCompletedAt: null
  };
  const scoped = redactImpactScanStatus(snapshot, { role: 'analyst' });
  assert.equal(scoped.jobId, 'job-1');
  assert.equal(scoped.progress, 45);
  assert.equal(Object.hasOwn(scoped, 'components'), false);
  assert.equal(Object.hasOwn(scoped, 'product'), false);
  assert.equal(Object.hasOwn(scoped, 'source'), false);
  assert.equal(scoped.lastError, 'Impact analysis reported an error. Contact an administrator for details.');
  assert.equal(redactImpactScanStatus(snapshot, { role: 'admin' }), snapshot);
});

test('non-admin feed status hides internal logs and actor details while preserving progress', () => {
  const snapshot = {
    running: true,
    phase: 'Fetching configured feeds',
    startedAt: '2026-12-07T00:00:00Z',
    startedBy: 'Security Administrator',
    lastError: 'Private source URL failed',
    lastResult: { log: ['Private source URL https://internal.example'] }
  };
  const scoped = redactFeedRefreshStatus(snapshot, { role: 'viewer' });
  assert.equal(scoped.running, true);
  assert.equal(scoped.phase, snapshot.phase);
  assert.equal(Object.hasOwn(scoped, 'startedBy'), false);
  assert.equal(Object.hasOwn(scoped, 'lastResult'), false);
  assert.equal(scoped.lastError, 'One or more feed sources could not be refreshed. Contact an administrator for details.');
  assert.equal(redactFeedRefreshStatus(snapshot, { role: 'superadmin' }), snapshot);
});

test('remediation audit module appends bounded, attributed events to shared state', () => {
  const db = { auditLog: [] };
  const append = createRemediationAudit({
    getDb: () => db,
    getTeams: () => [{ id: 'team-1', name: 'Infrastructure' }],
    getUsers: () => [{ id: 'user-1', displayName: 'SPOC' }],
    crypto: { randomUUID: () => 'event-1' }
  });
  append({ id: 'result-1', cve: 'CVE-2026-12345', teamId: 'team-1', assignedTo: 'user-1' }, 'Acknowledged', { changedBy: 'SPOC' });
  assert.equal(db.auditLog.length, 1);
  assert.equal(db.auditLog[0].teamName, 'Infrastructure');
  assert.equal(db.auditLog[0].assignedTo, 'SPOC');
  assert.equal(db.auditLog[0].changedBy, 'SPOC');
});


test('remediation notification route returns assigned notifications for the signed-in user', async () => {
  let response;
  const handled = await handleRemediationNotificationRoutes({
    req: { method: 'GET' },
    res: {},
    u: { pathname: '/api/notifications' },
    a: { user: { id: 'user-1' } },
    assignedNotifications: user => [{ id: 'notice-1', owner: user.id }],
    send: (_res, status, payload) => { response = { status, payload }; }
  });
  assert.equal(handled, true);
  assert.deepEqual(response, {
    status: 200,
    payload: { notifications: [{ id: 'notice-1', owner: 'user-1' }] }
  });
});

test('remediation notification route queues reminders only for active team recipients with email', async () => {
  const queued = [];
  let response;
  const handled = await handleRemediationNotificationRoutes({
    req: { method: 'POST' },
    res: {},
    u: { pathname: '/api/admin/impact-reminder' },
    a: { user: { role: 'admin' } },
    requireRole: () => true,
    body: async () => ({ teamId: 'team-1', message: 'Please review the affected component', subject: 'Action required' }),
    getImpactNotificationSettings: () => ({ enabled: true }),
    getUsers: () => [
      { id: 'user-1', email: 'one@example.test', active: true, teamIds: ['team-1'] },
      { id: 'user-2', email: '', active: true, teamIds: ['team-1'] },
      { id: 'user-3', email: 'disabled@example.test', active: false, teamIds: ['team-1'] }
    ],
    getTeams: () => [{ id: 'team-1', name: 'Infrastructure' }],
    crypto: { randomUUID: () => 'event-1' },
    queueImpactEmailForUser: (user, type, subject, message, key) => {
      queued.push({ user, type, subject, message, key });
      return true;
    },
    saveDb: () => {},
    processImpactEmailOutbox: () => Promise.resolve(),
    send: (_res, status, payload) => { response = { status, payload }; }
  });
  assert.equal(handled, true);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].user.id, 'user-1');
  assert.equal(queued[0].type, 'reminder');
  assert.equal(queued[0].subject, 'Action required');
  assert.deepEqual(response, { status: 200, payload: { ok: true, queued: 1, recipients: 1 } });
});

test('disabling notification emails blocks pending outbox entries and reopens affected event keys', async () => {
  const db = {
    impactNotificationSettings: { enabled: true },
    results: [{ id: 'result-1', impactEmailEventKey: 'affected:result-1:CVE-2026-12345' }],
    impactEmailOutbox: [{
      id: 'mail-1',
      type: 'affected',
      resultId: 'result-1',
      eventKey: 'affected:result-1:CVE-2026-12345',
      status: 'Pending'
    }]
  };
  let response;
  let saved = 0;
  const handled = await handleRemediationNotificationRoutes({
    req: { method: 'POST' },
    res: {},
    u: { pathname: '/api/admin/impact-email-settings' },
    a: { user: { role: 'admin' } },
    requireRole: () => true,
    body: async () => ({ enabled: false }),
    getImpactNotificationSettings: () => db.impactNotificationSettings,
    smtpIsConfigured: () => true,
    getDb: () => db,
    saveDb: () => { saved += 1; },
    processImpactEmailOutbox: () => Promise.resolve(),
    send: (_res, status, payload) => { response = { status, payload }; }
  });
  assert.equal(handled, true);
  assert.equal(db.impactEmailOutbox[0].status, 'Blocked');
  assert.equal(db.results[0].impactEmailEventKey, '');
  assert.equal(db.impactNotificationSettings.enabled, false);
  assert.equal(saved, 1);
  assert.equal(response.status, 200);
});
