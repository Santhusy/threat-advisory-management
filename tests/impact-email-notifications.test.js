'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

test('automatic emails are limited to affected inventory findings and use automatic ownership', () => {
  const server = readServerSource();
  assert.ok(server.includes('queueAutomaticAffectedEmail(result,old)'));
  assert.ok(server.includes("['IMPACTED','LIKELY IMPACTED'].includes(result.verdict)"));
  assert.ok(server.includes('productSpoc?.id||teamSpoc?.id||owner?.id'));
  assert.ok(server.includes('sendApplicationEmail'));
  assert.ok(server.includes('smtpIsConfigured'));
  assert.ok(!server.includes('out.push(result);if(actionable)queueDraft(result,result.scope)'));
});

test('one global default-off setting controls affected-component emails and reminders', () => {
  const server = readServerSource();
  const modules = readFrontendSource('ModulePages.jsx');
  assert.ok(server.includes('enabled:false'));
  assert.ok(server.includes('if (!cfg.enabled)'));
  assert.ok(server.includes('Email notifications are disabled. Enable them under Notifications & Reminders'));
  assert.ok(server.includes("item.status = 'Blocked'"));
  assert.ok(server.includes('Blocked because the Admin disabled email notifications.'));
  assert.ok(server.includes("queueImpactEmailForUser(target, 'reminder'"));
  assert.ok(server.includes('/api/admin/impact-email-settings'));
  assert.ok(server.includes('/api/admin/impact-reminder'));
  assert.ok(modules.includes('/api/admin/impact-email-settings'));
  assert.ok(modules.includes('/api/admin/impact-reminder'));
  assert.ok(modules.includes('Impact email notifications'));
  assert.ok(modules.includes('Automatic affected-component emails'));
  assert.ok(modules.includes('async function sendReminder(event)'));
});
