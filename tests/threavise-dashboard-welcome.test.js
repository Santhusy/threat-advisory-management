'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=fs.readFileSync('public/index.html','utf8');
function dashboard(){const start=html.indexOf('<section class="page active" id="dashboard">');if(start<0)return '';const end=html.indexOf('</section>',start);return end<0?'':html.slice(start,end);}

test('dashboard stays focused on operational content without a transient welcome banner',()=>{
 const page=dashboard();
 assert.ok(page,'Dashboard page exists');
 assert.ok(!page.includes('class="threavise-welcome"'),'Dashboard does not show a decorative welcome banner');
 assert.ok(!html.includes('threavise-dashboard-welcome-styles'),'Unused welcome-banner styles are removed');
 assert.ok(!html.includes('id="threavise-personalized-welcome"'),'Unused welcome updater is removed');
 assert.ok(html.includes('threavise-sidebar-brand'),'Threavise identity remains in the sidebar');
 assert.ok(html.includes('threavise-login-brand'),'Threavise identity remains on the sign-in screen');
 assert.ok(html.includes('Beyond Detection'),'The product tagline remains in the login brand lockup');
 assert.ok(html.includes('<title>Threavise | Security Intelligence</title>'),'Product title remains branded');
});
