'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=fs.readFileSync('public/index.html','utf8');
test('Threavise product branding is applied consistently',()=>{
 assert.match(html,/<title>Threavise \| Security Intelligence<\/title>/);
 assert.ok(html.includes('threavise-sidebar-brand'));
 assert.ok(html.includes('threavise-login-brand'));
 assert.ok(html.includes('Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk'),'selected Threavise tagline must appear in the sign-in branding');
 assert.ok(html.includes('src="data:image/svg+xml,'),'sidebar and login logos must embed SVG directly');
 assert.ok(html.includes('href="data:image/svg+xml,'),'favicon must embed SVG directly');
 assert.ok(!html.includes('Threat Advisory Management'));
});
test('Threavise logo asset is a local vector asset',()=>{
 const svg=fs.readFileSync('public/threavise-mark.svg','utf8');
 assert.match(svg,/<svg\b/);
 assert.match(svg,/linearGradient/);
 assert.match(svg,/Threavise shield/);
});
test('Premium responsive design system and mobile drawer are present',()=>{
 for(const marker of ['threavise-premium-design-system','mobileMenuToggle','mobileNavBackdrop','threavise-mobile-navigation','@media(max-width:950px)','prefers-reduced-motion'])assert.ok(html.includes(marker),'Missing UI behavior: '+marker);
 assert.ok(html.includes('aria-controls="appSidebar"'));
 assert.ok(html.includes('aria-expanded="false"'));
});
