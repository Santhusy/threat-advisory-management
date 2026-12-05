'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');

test('automatic emails are limited to affected inventory findings and use automatic ownership',()=>{
 const server=readServerSource();
 assert.ok(server.includes('queueAutomaticAffectedEmail(result,old)'));
 assert.ok(server.includes("['IMPACTED','LIKELY IMPACTED'].includes(result.verdict)"));
 assert.ok(server.includes('productSpoc?.id||teamSpoc?.id||owner?.id'));
 assert.ok(server.includes('sendApplicationEmail'));
 assert.ok(server.includes('smtpIsConfigured'));
 assert.ok(!server.includes('out.push(result);if(actionable)queueDraft(result,result.scope)'));
});

test('one global default-off setting controls automatic emails and manual reminders',()=>{
 const server=readServerSource();
 const html=readFrontendSource();
 assert.ok(server.includes('enabled:false'));
 assert.ok(server.includes("if (!cfg.enabled) {"));
 assert.ok(server.includes('Email notifications are disabled. Enable them under Notifications & Reminders')));
 assert.ok(server.includes("item.status = 'Blocked'"));
 assert.ok(server.includes('Blocked because the Admin disabled email notifications.'));
 assert.ok(server.includes("queueImpactEmailForUser(target, 'reminder'"));
 assert.ok(server.includes('/api/admin/impact-email-settings'));
 assert.ok(server.includes('/api/admin/impact-reminder'));
 assert.ok(html.includes('id="impactEmailsEnabled"'));
 assert.ok(html.includes('id="impactEmailBehaviorHint"'));
 assert.ok(html.includes('function updateImpactNotificationHint()'));
 assert.ok(!html.includes('id="affectedEmailEnabled"'));
 assert.ok(!html.includes('id="manualReminderEnabled"'));
 assert.ok(html.includes('function sendImpactReminder()'));
 assert.ok(html.includes('Notifications &amp; Reminders'));
 assert.ok(html.includes('Disabled:</b> Impact scans continue'));
 assert.ok(html.includes('Enabled:</b> When an impact scan identifies'));
 assert.ok(!html.includes('id="notifyadmin"'));
});
