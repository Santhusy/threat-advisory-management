'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const html=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');

test('SMTP email settings are available in a separate Configurations module',()=>{
 const section=html.match(/<section class="page superAdminOnly" id="configurations">([\\s\\S]*?)<\\/section>/);
 assert.ok(section,'Configurations page exists');
 assert.match(html,/data-page="configurations"/,'Configurations navigation item exists');
 assert.match(section[1],/Authentication & Email Configuration/);
 assert.match(section[1],/smtpHostInput/);
 assert.match(section[1],/saveEmailConfiguration/);
 assert.doesNotMatch(section[1],/googleClientIdInput|googleClientSecretInput/);
});

test('Google Workspace SSO is available in a separate Authentication module',()=>{
 const section=html.match(/<section class="page superAdminOnly" id="authentication">([\\s\\S]*?)<\\/section>/);
 assert.ok(section,'Authentication page exists');
 assert.match(html,/data-page="authentication"/,'Authentication navigation item exists');
 assert.match(section[1],/Google Workspace SSO \\(OpenID Connect\\)/);
 assert.match(section[1],/googleClientIdInput/);
 assert.match(section[1],/saveGoogleSsoConfiguration/);
 assert.doesNotMatch(section[1],/smtpHostInput|smtpPassInput/);
});

test('User Management no longer contains authentication or email settings',()=>{
 const section=html.match(/<section class="page adminOnly" id="users">([\\s\\S]*?)<\\/section>/);
 assert.ok(section,'User Management page exists');
 assert.doesNotMatch(section[1],/authEmailPanel|smtpHostInput|googleClientIdInput|Authentication & Email Configuration|Google Workspace SSO/);
});

test('Both settings modules remain Super Admin-only',()=>{
 assert.match(html,/document\.querySelectorAll\('\.superAdminOnly'\)\.forEach/);
 assert.match(html,/<section class="page superAdminOnly" id="configurations">/);
 assert.match(html,/<section class="page superAdminOnly" id="authentication">/);
});
