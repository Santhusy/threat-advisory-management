'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const { readFrontendSource } = require('./helpers/application-source');
const html=readFrontendSource();
function getSection(id,role='superAdminOnly'){const marker='id="'+id+'"',at=html.indexOf(marker);if(at<0)return '';const start=html.lastIndexOf('<section',at),end=html.indexOf('</section>',at);if(start<0||end<0)return '';return html.slice(start,end+10)}
function getNav(){const start=html.indexOf('<nav class="nav">'),end=html.indexOf('</nav>',start);return start<0||end<0?'':html.slice(start,end+6)}
test('Configurations contains SMTP email and Google Workspace authentication settings',()=>{
 const section=getSection('configurations');
 assert.ok(section,'Configurations page exists');
 for(const value of ['Authentication & Email Configuration','smtpHostInput','smtpPortInput','smtpFromInput','smtpPassInput','smtpSecureInput','saveEmailConfiguration','sendAuthTestEmail','Google Workspace SSO (OpenID Connect)','googleClientIdInput','googleClientSecretInput','saveGoogleSsoConfiguration'])assert.ok(section.includes(value),'Missing '+value);
});
test('Configurations is the final navigation module and has no separate Authentication item',()=>{
 const nav=getNav();
 assert.ok(nav.includes('data-page="configurations"'));
 assert.ok(!nav.includes('data-page="authentication"'));
 assert.ok(nav.indexOf('data-page="teams"')<nav.indexOf('data-page="configurations"'));
 assert.ok(nav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'));
});
test('User Management is inside Team Management, not a separate page',()=>{
 const team=getSection('teams');
 assert.ok(team.includes('data-module-tab="users"'));
 assert.ok(team.includes('id="userTable"'));
 assert.ok(!getSection('users'),'User Management is no longer a standalone page');
 assert.ok(!team.includes('smtpHostInput')&&!team.includes('googleClientIdInput'));
});
test('Configurations remains Super Admin-only',()=>{
 assert.ok(html.includes("document.querySelectorAll('.superAdminOnly').forEach"));
 assert.ok(html.includes('<section class="page superAdminOnly" id="configurations">'));
});
