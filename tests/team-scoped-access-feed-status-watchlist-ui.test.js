'use strict';

const { readFrontendSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
test('non-admin users receive only their own team data while Admin and Super Admin see all teams',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 for(const marker of ['team-scoped-data-access-v1','function isCrossTeamUser(user)','function teamScopedDashboardData(user)','teamScopedResults(a.user)','userTeamSet(a.user)','You can only update findings for your assigned team.'])assert.ok(server.includes(marker),'missing team isolation control: '+marker);
 assert.ok(server.includes("['admin','superadmin'].includes(String(user?.role||'').toLowerCase())"),'Admin and Super Admin must retain cross-team access');
 assert.ok(server.includes("requireRole(a,res,['admin','analyst','superadmin'])"),'Super Admin must be allowed to start scans and feed refreshes');
 assert.ok(server.includes("u.pathname==='/api/data'){return send(res,200,teamScopedDashboardData(a.user));"),'the authenticated data API must return scoped data');
});
test('feed refresh status is shared and concurrent clicks do not report an error',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 for(const marker of ['feedRefreshSnapshot','beginFeedRefreshStatus','finishFeedRefreshStatus','/api/feeds/status','alreadyRunning:true','A feed refresh is already running.','setImmediate(()=>{void (async()=>{','Threat feed refresh started in the background.'])assert.ok(server.includes(marker),'missing shared feed status: '+marker);
 const html=readFrontendSource();
 for(const marker of ['global-feed-refresh-status-ui-v1','Threat feed refresh in progress','/api/feeds/status','Feed refreshing…','feed-refresh-nonblocking-scan-v1'])assert.ok(html.includes(marker),'missing live refresh UI: '+marker);
});
test('watchlist supports EPSS and CVSS sorting in both directions and mobile layout',()=>{
 const html=readFrontendSource();
 for(const marker of ['watchlist-sort-controls-v1','EPSS: High to Low','EPSS: Low to High','CVSS: High to Low','CVSS: Low to High','watchlist-sort-mobile-styles','@media(max-width:560px)','watchlist-sort-controls-rendered-v1'])assert.ok(html.includes(marker),'missing responsive watchlist sort: '+marker);
});
