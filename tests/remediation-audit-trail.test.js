'use strict';

const { readFrontendSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
test('remediation audit timeline covers ownership and remediation lifecycle',()=>{
 const server=fs.readFileSync('src/server.js','utf8'),html=readFrontendSource();
 for(const marker of ['remediation-audit-trail-v1','appendRemediationAudit','Finding identified','Assignment tracking started','Reassigned','Acknowledged','Status updated','Patch details submitted','Patch verified','Finding reopened','remediationUpdatedBy'])assert.ok(server.includes(marker),'missing audit event: '+marker);
 assert.ok(html.includes('remediation-audit-trail-ui-v1'));
 assert.ok(html.includes('Remediation audit trail'));
 assert.ok(html.includes('previousAssignee'));
 assert.ok(html.includes('Patched version'));
});