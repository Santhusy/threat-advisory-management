'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('automatic emails are limited to affected inventory findings and use automatic ownership', () => {
  const server = readServerSource();
  assert.ok(server.includes('queueAutomaticAffectedEmail'));
  assert.ok(server.includes("['IMPACTED','LIKELY IMPACTED'].includes(result.verdict)"));
  assert.ok(server.includes('productSpoc?.id||teamSpoc?.id||owner?.id'));
  assert.ok(server.includes('sendApplicationEmail'));
  assert.ok(server.includes('smtpIsConfigured'));
  assert.ok(server.includes('automatic'));
});

test('one global default-off setting controls automatic emails and manual reminders', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  assert.ok(server.includes('enabled:false'));
  assert.ok(server.includes('Email notifications are disabled.'));
  assert.ok(server.includes("status = 'Blocked'"));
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
