'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const html=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');
function getSection(id,role='superAdminOnly'){const opening='<section class="page '+role+'" id="'+id+'">',start=html.indexOf(opening);if(start<0)return '';const end=html.indexOf('</section>',start);return end<0?'':html.slice(start,end+10)}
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
test('User Management contains no authentication or email settings',()=>{
 const section=getSection('users','adminOnly');
 assert.ok(section,'User Management page exists');
 for(const value of ['authEmailPanel','smtpHostInput','googleClientIdInput','Authentication & Email Configuration','Google Workspace SSO'])assert.ok(!section.includes(value));
});
test('Configurations remains Super Admin-only',()=>{
 assert.ok(html.includes("document.querySelectorAll('.superAdminOnly').forEach"));
 assert.ok(html.includes('<section class="page superAdminOnly" id="configurations">'));
});
