'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const html=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');
function navigation(){const start=html.indexOf('<nav class="nav">'),end=html.indexOf('</nav>',start);return start<0||end<0?'':html.slice(start,end+6)}
function group(name){const nav=navigation(),start=nav.indexOf('data-nav-group="'+name+'"'),end=nav.indexOf('</div>',start);return start<0||end<0?'':nav.slice(start,end+6)}
function section(id,role='superAdminOnly'){const opening='<section class="page '+role+'" id="'+id+'">',start=html.indexOf(opening);if(start<0)return '';const end=html.indexOf('</section>',start);return end<0?'':html.slice(start,end+10)}
test('Product Inventory is nested below Product Management',()=>{
 const value=group('products');
 assert.ok(value,'Product Management navigation group exists');
 assert.ok(value.indexOf('data-page="products"')<value.indexOf('data-page="inventory"'));
 assert.match(value,/nav-subitem/);
});
test('User Management is nested below Team Management',()=>{
 const value=group('teams');
 assert.ok(value,'Team Management navigation group exists');
 assert.ok(value.indexOf('data-page="teams"')<value.indexOf('data-page="users"'));
 assert.match(value,/data-page="users" class="adminOnly nav-subitem"/);
});
test('Configurations is the only authentication settings module and the final navigation item',()=>{
 const nav=navigation(),config=section('configurations');
 assert.ok(config.includes('Google Workspace SSO (OpenID Connect)'));
 assert.ok(config.includes('googleClientIdInput'));
 assert.ok(!/smtpHostInput|smtpPassInput|Authentication & Email Configuration/.test(config));
 assert.ok(!nav.includes('data-page="authentication"'));
 assert.ok(nav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'));
});
test('User Management page has no authentication or email settings',()=>{
 const users=section('users','adminOnly');
 assert.ok(users);
 for(const value of ['authEmailPanel','smtpHostInput','googleClientIdInput','Authentication & Email Configuration','Google Workspace SSO'])assert.ok(!users.includes(value));
});
test('Configurations is Super Admin-only',()=>{
 assert.ok(html.includes('<section class="page superAdminOnly" id="configurations">'));
 assert.ok(html.includes("document.querySelectorAll('.superAdminOnly').forEach"));
});
