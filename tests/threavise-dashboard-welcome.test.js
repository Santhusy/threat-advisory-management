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
 assert.ok(page.includes('Welcome to <span id="threaviseWelcomeName">Threavise</span>'),'Dashboard uses a personalized-name placeholder');
 assert.ok(page.includes('Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk'));
 assert.ok(page.includes('data:image/svg+xml,'),'Welcome banner uses the embedded Threavise logo');
 assert.ok(html.includes('threavise-dashboard-welcome-styles'),'Welcome banner has responsive styling');
 assert.ok(page.includes('id="threaviseWelcomeTitle"')&&page.includes('id="threaviseWelcomeName"'),'Welcome heading contains a personalized user-name slot');
 assert.ok(html.includes('id="threavise-personalized-welcome"'),'Greeting updater is included');
 assert.ok(html.includes('profile.displayName')&&html.includes('new MutationObserver(updateWelcome)'),'Greeting uses the authenticated profile and updates after sign-in');
});
