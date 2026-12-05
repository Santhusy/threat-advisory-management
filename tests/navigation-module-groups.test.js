'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const html=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');
function navigation(){const start=html.indexOf('<nav class="nav">'),end=html.indexOf('</nav>',start);return start<0||end<0?'':html.slice(start,end+6)}
function group(name){const nav=navigation(),start=nav.indexOf('data-nav-group="'+name+'"'),end=nav.indexOf('</div></div>',start);return start<0||end<0?'':nav.slice(start,end+12)}
function section(id,role='superAdminOnly'){const opening='<section class="page '+role+'" id="'+id+'">',start=html.indexOf(opening);if(start<0)return '';const end=html.indexOf('</section>',start);return end<0?'':html.slice(start,end+10)}
test('Product Inventory is physically nested inside Product Management',()=>{
 const value=group('products');
 assert.ok(value);
 assert.ok(value.indexOf('data-page="products"')<value.indexOf('class="nav-submenu"'));
 assert.ok(value.indexOf('class="nav-submenu"')<value.indexOf('data-page="inventory"'));
});
test('User Management is physically nested inside Team Management',()=>{
 const value=group('teams');
 assert.ok(value);
 assert.ok(value.indexOf('data-page="teams"')<value.indexOf('class="nav-submenu"'));
 assert.ok(value.indexOf('class="nav-submenu"')<value.indexOf('data-page="users"'));
 assert.match(value,/data-page="users" class="adminOnly nav-subitem"/);
});
test('Configurations contains SMTP and Google SSO, and remains last',()=>{
 const nav=navigation(),config=section('configurations');
 assert.ok(config.includes('smtpHostInput')&&config.includes('sendAuthTestEmail'));
 assert.ok(config.includes('googleClientIdInput')&&config.includes('saveGoogleSsoConfiguration'));
 assert.ok(nav.indexOf('data-nav-group="teams"')<nav.indexOf('data-page="configurations"'));
 assert.ok(nav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'));
});
