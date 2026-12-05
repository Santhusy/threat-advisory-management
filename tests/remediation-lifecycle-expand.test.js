'use strict';

const { readFrontendSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
test('Latest Impact Findings expands into a complete remediation lifecycle',()=>{
 const html=readFrontendSource();
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(html.includes('remediation-lifecycle-expand-ui-v1'),'the lifecycle UI script must be included');
 for(const marker of ['impact-lifecycle-toggle','impact-lifecycle-detail-row','Remediation lifecycle','Assignment tracking started','Patch submitted by team','Comment:','Finding closed','Finding reopened','MutationObserver'])assert.ok(html.includes(marker),'missing lifecycle UI feature: '+marker);
 assert.ok(server.includes('remediation-lifecycle-close-events-v1'),'server must record finding closure events');
 assert.ok(server.includes("appendRemediationAudit(r,'Finding closed'"),'manual terminal status changes must be audited as closure');
 assert.ok(server.includes("appendRemediationAudit(result,'Finding closed'"),'automatic terminal status changes must be audited as closure');
});
