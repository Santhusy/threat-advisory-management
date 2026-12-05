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
 const end=html.indexOf('</section>',start+opening.length);
 return end<0?null:html.slice(start+opening.length,end);
}
function getNav(){
 const start=html.indexOf('<nav class="nav">'),end=html.indexOf('</nav>',start);
 return start<0||end<0?'':html.slice(start,end+6);
}
test('Configurations contains only Google Workspace authentication settings',()=>{
 const section=getSection('configurations');
 assert.ok(section,'Configurations page exists');
 assert.ok(section.includes('Google Workspace SSO (OpenID Connect)'));
 assert.ok(section.includes('googleClientIdInput'));
 assert.ok(section.includes('saveGoogleSsoConfiguration'));
 assert.ok(!/smtpHostInput|smtpPassInput|Authentication & Email Configuration|emailConfigurationPanel/.test(section));
});
test('Configurations is the final navigation module after Team Management',()=>{
 const nav=getNav();
 assert.ok(nav.includes('data-page="configurations"'),'Configurations navigation item exists');
 assert.ok(!nav.includes('data-page="authentication"'),'Separate Authentication navigation item is removed');
 assert.ok(nav.indexOf('data-page="teams"')<nav.indexOf('data-page="configurations"'),'Configurations follows Team Management');
 assert.ok(nav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'),'Configurations is the last navigation item');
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
