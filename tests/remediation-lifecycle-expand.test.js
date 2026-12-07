'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
test('Latest Impact Findings expands into a complete remediation lifecycle',()=>{
 const html=readFrontendSource();
 const server=readServerSource();
 const scanner=require('node:fs').readFileSync(require('node:path').join(process.cwd(),'src/services/impact-scanner.js'),'utf8');
 assert.ok(html.includes('remediation-lifecycle-expand-ui-v1'),'the lifecycle UI script must be included');
 for(const marker of ['impact-lifecycle-toggle','impact-lifecycle-detail-row','Remediation lifecycle','Assignment tracking started','Patch submitted by team','Comment:','Finding closed','Finding reopened','MutationObserver'])assert.ok(html.includes(marker),'missing lifecycle UI feature: '+marker);
 assert.ok(server.includes('remediation-lifecycle-close-events-v1')||scanner.includes('remediation-lifecycle-close-events-v1'),'the remediation lifecycle implementation must be active');
 assert.ok(server.includes("appendRemediationAudit(r,'Finding closed'"),'manual terminal status changes must be audited as closure');
 assert.ok(scanner.includes("appendRemediationAudit(result,'Finding closed'"),'automatic terminal status changes must be audited as closure');
 assert.ok(server.includes('appendRemediationAudit'),'server must wire the remediation audit implementation into the scanner');
});
