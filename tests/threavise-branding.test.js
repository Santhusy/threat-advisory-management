'use strict';

const { readFrontendSource } = require('./helpers/application-source');const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=readFrontendSource();
test('Threavise product branding is applied consistently',()=>{
 assert.match(html,/<title>Threavise \| Security Intelligence<\/title>/);
 assert.ok(html.includes('threavise-sidebar-brand'));
 assert.ok(html.includes('threavise-login-brand'));
 assert.ok(html.includes('Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk'),'selected Threavise tagline must appear in the sign-in branding');
 assert.ok(html.includes('src="data:image/webp;base64,'),'sidebar and login logos must embed the approved WebP image directly');
 assert.ok(html.includes('href="data:image/webp;base64,'),'favicon must embed the approved image directly');
 assert.ok(!html.includes('Threat Advisory Management'));
});
test('Approved Threavise product logo is embedded consistently',()=>{
 const logo=fs.readFileSync('public/threavise-logo.webp');
 assert.equal(logo.toString('ascii',0,4),'RIFF');
 assert.equal(logo.toString('ascii',8,12),'WEBP');
 assert.ok(html.includes('src="data:image/webp;base64,'),'sidebar and login use the approved uploaded logo');
 assert.ok(html.includes('href="data:image/webp;base64,'),'favicon uses the approved uploaded logo');
});
test('Premium responsive design system and mobile drawer are present',()=>{
 for(const marker of ['threavise-premium-design-system','mobileMenuToggle','mobileNavBackdrop','threavise-mobile-navigation','@media(max-width:950px)','prefers-reduced-motion'])assert.ok(html.includes(marker),'Missing UI behavior: '+marker);
 assert.ok(html.includes('aria-controls="appSidebar"'));
 assert.ok(html.includes('aria-expanded="false"'));
});
