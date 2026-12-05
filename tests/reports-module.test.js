'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=fs.readFileSync('public/index.html','utf8');
const server=fs.readFileSync('server.js','utf8');

test('Reports is a separate Admin and Super Admin-only sidebar module',()=>{
 assert.ok(html.includes('data-page="reports" class="adminOnly"'));
 assert.ok(html.includes('<section class="page adminOnly" id="reports">'));
 assert.ok(html.includes("reports:'Reports'"));
 assert.ok(html.includes("document.querySelector(\"[data-page=\\\"reports\\\"]\")?.addEventListener(\"click\",loadThreaviseReports)"));
 assert.ok(server.includes("u.pathname==='/api/reports/data'"));
 assert.ok(server.includes("if(!requireRole(a,res,['admin']))return;"));
});

test('Reports includes Security Posture and Inventory Health metrics',()=>{
 for(const marker of ['Security Posture','Inventory Health','Total Findings','Critical','High','Verified Patched','CISA KEV','High EPSS','Data Completeness','Potential Duplicates','Missing inventory information'])assert.ok(html.includes(marker),'Missing report content: '+marker);
 assert.ok(server.includes('reportsMetricSnapshot'));
 assert.ok(server.includes('missingInventoryFields'));
 assert.ok(server.includes('staleInventory'));
 assert.ok(server.includes('inventoryWithoutUpdateDate'));
 assert.ok(html.includes('Not Updated >90 Days'));
 assert.ok(html.includes('Month-wise security posture'));
 assert.ok(html.includes('Month-wise inventory health'));
});

test('Vulnerability trends support monthly, quarterly, yearly and custom date ranges',()=>{
 for(const marker of ['Monthly','Quarterly','Yearly','Custom date range','Last 12 months','reportsBuckets','Finding identified','Patch verified','Period-wise trend details','Month-wise security posture','Month-wise inventory health','reportsSnapshotRows'])assert.ok(html.includes(marker),'Missing trend feature: '+marker);
});

test('Historical backlog is based on daily snapshots and does not fabricate older months',()=>{
 assert.ok(server.includes('db.reportSnapshots'));
 assert.ok(server.includes('configureDailyReportSnapshots'));
 assert.ok(server.includes('60*60*1000'));
 assert.ok(html.includes('Month-end backlog snapshots start when this Reports feature is deployed'));
 assert.ok(html.includes('Not available'));
});

test('Reports export data as CSV and Excel and support print-to-PDF',()=>{
 for(const marker of ['Download CSV','Export Excel','Print / Save PDF','application/vnd.ms-excel','text/csv;charset=utf-8','window.print()'])assert.ok(html.includes(marker),'Missing export option: '+marker);
});

test('Reports are read-only and inventory completeness does not claim vulnerability scan coverage',()=>{
 assert.ok(html.includes('READ ONLY'));
 assert.ok(html.includes('does not imply that every component has been assessed against every advisory'));
 assert.ok(!html.includes('saveReport')&&!html.includes('updateInventoryFromReport'));
});

test('Reports API authenticates the request before using the caller role',()=>{
 const auth=server.indexOf("const a=requireAuth(req,res);if(!a)return;");
 const endpoint=server.indexOf("u.pathname==='/api/reports/data'");
 assert.ok(auth>=0&&endpoint>auth,'the Reports route must be placed after authentication initializes the request context');
});
