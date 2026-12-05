'use strict';

const { readFrontendSource } = require('./helpers/application-source');const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=readFrontendSource();
function dashboard(){const start=html.indexOf('<section class="page active" id="dashboard">');if(start<0)return '';const end=html.indexOf('</section>',start);return end<0?'':html.slice(start,end);}
test('Logged-in dashboard welcomes users with the Threavise identity and tagline',()=>{
 const page=dashboard();
 assert.ok(page,'Dashboard page exists');
 assert.ok(page.includes('class="threavise-welcome"'),'Welcome banner is visible in the dashboard markup');
 assert.ok(page.includes('Welcome to Threavise Platform, <span id="threaviseWelcomeName">there</span>'),'Dashboard welcomes the authenticated username as part of the Threavise Platform greeting');
 assert.ok(page.includes('Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk'));
 assert.ok(page.includes('data:image/webp;base64,'),'Welcome banner uses the approved uploaded Threavise logo');
 assert.ok(page.includes('hidden aria-hidden="true"'),'Welcome is hidden until authentication is confirmed');
 assert.ok(html.includes('threavise-dashboard-welcome-styles'),'Welcome banner has responsive styling');
 assert.ok(page.includes('id="threaviseWelcomeTitle"')&&page.includes('id="threaviseWelcomeName"'),'Welcome heading contains a personalized user-name slot');
 assert.ok(html.includes('id="threavise-personalized-welcome"'),'Greeting updater is included');
 assert.ok(html.includes("fetch('/api/me'")&&html.includes("sessionStorage.getItem('threaviseWelcomePending')"),'Greeting obtains the signed-in profile only after an explicit login marker');
 assert.ok(html.includes("window.addEventListener('threavise:login',showWelcome)"),'Successful login triggers the welcome banner');
 assert.ok(html.includes("window.sessionStorage.removeItem('threaviseWelcomePending')"),'One-time login marker is consumed to prevent display on refresh');
 assert.ok(!html.includes('window.setInterval(function(){if(shown)'),'Welcome is not polled or retriggered on ordinary page reloads');
 assert.ok(html.includes('user.username||user.displayName||user.name'),'Greeting prioritizes the account username');
 assert.ok(html.includes('},2000)'),'Greeting remains visible for two seconds');
 assert.ok(html.includes('welcome.hidden=true'),'Greeting is removed after the two-second display');
});
