'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const html=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');

function getSection(id,role='superAdminOnly'){
 const opening='<section class="page '+role+'" id="'+id+'">';
 const start=html.indexOf(opening);
 if(start<0)return null;
 const bodyStart=start+opening.length;
 const end=html.indexOf('</section>',bodyStart);
 return end<0?null:html.slice(bodyStart,end);
}

test('SMTP email settings are available in a separate Configurations module',()=>{
 const section=getSection('configurations');
 assert.ok(section,'Configurations page exists');
 assert.ok(html.includes('data-page="configurations"'),'Configurations navigation item exists');
 assert.ok(section.includes('Authentication & Email Configuration'));
 assert.ok(section.includes('smtpHostInput'));
 assert.ok(section.includes('saveEmailConfiguration'));
 assert.ok(!section.includes('googleClientIdInput')&&!section.includes('googleClientSecretInput'),'Google SSO fields are not in Configurations');
});

test('Google Workspace SSO is available in a separate Authentication module',()=>{
 const section=getSection('authentication');
 assert.ok(section,'Authentication page exists');
 assert.ok(html.includes('data-page="authentication"'),'Authentication navigation item exists');
 assert.ok(section.includes('Google Workspace SSO (OpenID Connect)'));
 assert.ok(section.includes('googleClientIdInput'));
 assert.ok(section.includes('saveGoogleSsoConfiguration'));
 assert.ok(!section.includes('smtpHostInput')&&!section.includes('smtpPassInput'),'SMTP fields are not in Authentication');
});

test('User Management no longer contains authentication or email settings',()=>{
 const section=getSection('users','adminOnly');
 assert.ok(section,'User Management page exists');
 for(const value of ['authEmailPanel','smtpHostInput','googleClientIdInput','Authentication & Email Configuration','Google Workspace SSO'])assert.ok(!section.includes(value),'User Management should not contain '+value);
});

test('Both settings modules remain Super Admin-only',()=>{
 assert.ok(html.includes("document.querySelectorAll('.superAdminOnly').forEach"));
 assert.ok(html.includes('<section class="page superAdminOnly" id="configurations">'));
 assert.ok(html.includes('<section class="page superAdminOnly" id="authentication">'));
});
