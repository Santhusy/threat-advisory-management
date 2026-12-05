'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');

test('automatic emails are limited to affected inventory findings and use automatic ownership',()=>{
 const server=fs.readFileSync('server.js','utf8');
 assert.ok(server.includes('queueAutomaticAffectedEmail(result,old)'));
 assert.ok(server.includes("['IMPACTED','LIKELY IMPACTED'].includes(result.verdict)"));
 assert.ok(server.includes('productSpoc?.id||teamSpoc?.id||owner?.id'));
 assert.ok(server.includes('sendApplicationEmail'));
 assert.ok(server.includes('smtpIsConfigured'));
 assert.ok(!server.includes('out.push(result);if(actionable)queueDraft(result,result.scope)'));
});

test('automatic affected emails and manual reminders have separate default-off controls',()=>{
 const server=fs.readFileSync('server.js','utf8');
 const html=fs.readFileSync('public/index.html','utf8');
 assert.ok(server.includes('affectedEmailEnabled:false'));
 assert.ok(server.includes('manualReminderEnabled:false'));
 assert.ok(server.includes('/api/admin/impact-email-settings'));
 assert.ok(server.includes('/api/admin/impact-reminder'));
 assert.ok(html.includes('id="affectedEmailEnabled"'));
 assert.ok(html.includes('id="manualReminderEnabled"'));
 assert.ok(html.includes('function sendImpactReminder()'));
 assert.ok(html.includes('Notifications &amp; Reminders'));
 assert.ok(!html.includes('id="notifyadmin"'));
 assert.ok(!html.includes('id="reports"'));
});
