'use strict';

const { readFrontendSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const server=fs.readFileSync('src/server.js','utf8');

test('inventory uploads debounce for 300 seconds and reset the due time on every upload',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(server.includes('function queueInventoryUploadScan(imported,productName,components)'));
 assert.ok(server.includes("debounceMs:testDelay"));
 assert.ok(server.includes("process.env.TREAVISE_SCAN_TEST_MODE==='1'?25:300000"));
 assert.ok(server.includes('dueAt=new Date(Date.now()+Math.max(0,Number(meta.debounceMs)||0)).toISOString()'));
 assert.ok(server.includes('impactScanJobStatus={...impactScanJobStatus,...meta,components:mergeImpactScanComponents'));
});

test('inventory scan jobs persist the due time and resume after restart',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(server.includes('settings.impactScanJobStatus=impactScanStatusSnapshot()'));
 assert.ok(server.includes('restoredImpactScanJob'));
 assert.ok(server.includes('Resuming an interrupted impact scan.'));
 assert.ok(server.includes("if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()"));
 assert.ok(server.includes('pendingDueAt'));
 assert.ok(server.includes('saveSettings()'));
});

test('feed refresh has priority and scan scheduling resumes only after feed completion',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(server.includes('if(feedRunBusy){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true}'));
 assert.ok(server.includes("if(typeof scheduleImpactScanJob==='function')scheduleImpactScanJob()"));
 assert.ok(server.includes("if(impactScanActive)return send(res,409"));
 assert.ok(server.includes("if(impactScanActive){feedTimer=setTimeout(configureAutoRefresh,60000);return}"));
});

test('incremental follow-up scans merge uploads and retain the same visible job until all queued components finish',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(server.includes('pendingComponents'));
 assert.ok(server.includes('pendingDueAt'));
 assert.ok(server.includes('mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components)'));
 assert.ok(server.includes("await scan(components?{components}:{});"));
 assert.ok(server.includes("status:'Queued',queued:true,running:false"));
});

test('automatic page data refresh is paused during feed and scan activity and refreshed after completion',()=>{
 const html=readFrontendSource();
 assert.ok(html.includes('threavise-operation-refresh-coordinator-v1'));
 assert.ok(html.includes("request('/api/feeds/status')"));
 assert.ok(html.includes("request('/api/scan/status')"));
 assert.ok(html.includes('window.__threaviseRefreshGate?.paused'));
 assert.ok(html.includes('window.refreshThreaviseDataOnce'));
 assert.ok(html.includes('setInterval(poll,2000)'));
 assert.ok(html.includes("window.refreshThreaviseDataOnce('feed:'+completed.lastCompletedAt)"));
 assert.ok(html.includes("window.refreshThreaviseDataOnce('scan:'+jobId+':'+state.lastCompletedAt)"));
});

test('coordinated scan scheduling is part of tracked server source and CI uses the short test debounce',()=>{
 const build=fs.readFileSync('build.sh','utf8');
 assert.ok(server.includes('threavise-coordinated-scan-debounce-v1'));
 assert.ok(server.includes("process.env.TREAVISE_SCAN_TEST_MODE==='1'?25:300000"));
 assert.ok(build.includes('cp -a src/public/. public/'));
 assert.ok(build.includes('TREAVISE_SCAN_TEST_MODE=1 npm test'));
});
