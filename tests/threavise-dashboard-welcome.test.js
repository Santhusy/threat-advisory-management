'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=fs.readFileSync('public/index.html','utf8');
function dashboard(){const start=html.indexOf('<section class="page active" id="dashboard">');if(start<0)return '';const end=html.indexOf('</section>',start);return end<0?'':html.slice(start,end);}
test('Logged-in dashboard welcomes users with the Threavise identity and tagline',()=>{
 const page=dashboard();
 assert.ok(page,'Dashboard page exists');
 assert.ok(page.includes('class="threavise-welcome"'),'Welcome banner is visible in the dashboard markup');
 assert.ok(page.includes('Welcome to <span>Threavise</span>'));
 assert.ok(page.includes('Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk'));
 assert.ok(page.includes('data:image/svg+xml,'),'Welcome banner uses the embedded Threavise logo');
 assert.ok(html.includes('threavise-dashboard-welcome-styles'),'Welcome banner has responsive styling');
});
