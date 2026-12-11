'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const { createTeamAccessService } = require('../src/services/team-access');
const { handleRemediationNotificationRoutes } = require('../src/routes/remediation');
const test = require('node:test');
const assert = require('node:assert/strict');

test('automatic emails are limited to affected inventory findings and use automatic ownership', () => {
  const server = readServerSource();
  assert.ok(server.includes('queueAutomaticAffectedEmail'));
  assert.ok(server.includes('isActionableVerdict(v.verdict)'));
  assert.ok(server.includes('componentSpoc?.id||owner?.id||productSpoc?.id||teamSpoc?.id'));
  assert.ok(server.includes('processImpactEmailOutbox'));
  assert.ok(server.includes('smtpIsConfigured'));
  assert.ok(server.includes('automatic'));
});

test('one global default-off setting controls automatic emails and manual reminders', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  assert.ok(server.includes('getImpactNotificationSettings'));
  assert.ok(server.includes('Email notifications are disabled.'));
  assert.ok(server.includes("item.status = 'Blocked'"));
  assert.ok(server.includes('queueImpactEmailForUser'));
  assert.ok(server.includes('/api/admin/impact-email-settings'));
  assert.ok(server.includes('/api/admin/impact-reminder'));
  assert.ok(frontend.includes('api("/api/admin/impact-email-settings"'));
  assert.ok(frontend.includes('api("/api/admin/impact-reminder"'));
  assert.ok(frontend.includes('Impact email notifications'));
  assert.ok(frontend.includes('smtpConfigured'));
  assert.ok(frontend.includes('Reminder from Threavise'));
  assert.ok(frontend.includes('Notifications & Reminders'));
});


test('assigned notification dismissals are isolated to the signed-in user and reset when the finding changes', () => {
  const db = {
    results: [
      { id: 'finding-1', assignedTo: 'user-a', verdict: 'IMPACTED', status: 'Open', assignedAt: '2026-12-08T10:00:00Z' },
      { id: 'finding-2', assignedTo: 'user-b', verdict: 'IMPACTED', status: 'Open', assignedAt: '2026-12-08T10:00:00Z' }
    ],
    notificationDismissals: [
      { userId: 'user-a', resultId: 'finding-1', fingerprint: '2026-12-08T10:00:00Z|Open|IMPACTED' }
    ]
  };
  const access = createTeamAccessService({
    getDb: () => db, getTeams: () => [], getSettings: () => ({}),
    norm: value => String(value || '').toLowerCase(), cleanUser: value => value
  });
  assert.deepEqual(access.assignedNotifications({ id: 'user-a', role: 'analyst', teamIds: [] }), []);
  assert.deepEqual(access.assignedNotifications({ id: 'user-b', role: 'analyst', teamIds: [] }).map(item => item.id), ['finding-2']);
  db.results[0].status = 'In Progress';
  assert.deepEqual(access.assignedNotifications({ id: 'user-a', role: 'analyst', teamIds: [] }).map(item => item.id), ['finding-1']);
});

test('clear notifications endpoint stores dismissals only for the current user', async () => {
  const db = { notificationDismissals: [] };
  let saved = false;
  let response;
  await handleRemediationNotificationRoutes({
    req: { method: 'POST' }, res: {}, u: { pathname: '/api/notifications/clear' },
    a: { user: { id: 'user-a', role: 'analyst' } },
    send: (_res, status, payload) => { response = { status, ...payload }; },
    assignedNotifications: () => [{ id: 'finding-1', assignedAt: '2026-12-08T10:00:00Z', status: 'Open', verdict: 'IMPACTED' }],
    getDb: () => db, saveDb: () => { saved = true; }
  });
  assert.equal(response.status, 200);
  assert.equal(response.cleared, 1);
  assert.equal(saved, true);
  assert.equal(db.notificationDismissals[0].userId, 'user-a');
  assert.equal(db.notificationDismissals[0].resultId, 'finding-1');
});
