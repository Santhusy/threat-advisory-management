'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');

test('impact scan yields to the Node.js event loop in bounded batches',()=>{
 const server=fs.readFileSync('server.js','utf8');
 const start=server.indexOf('async function scan(){');
 const end=server.indexOf('\nconst IMPACT_NOTIFICATION_DEFAULTS',start);
 assert.ok(start>=0&&end>start,'the existing scan function must be async');
 const scan=server.slice(start,end);
 assert.ok(scan.includes('await new Promise(resolve=>setImmediate(resolve))'),'scan must yield to the event loop');
 assert.ok(scan.includes('__impactScanned%5===0'),'scan must yield after bounded advisory batches');
 assert.ok(scan.includes('__impactMatches%200===0'),'scan must yield during large inventory-match batches');
 assert.ok(scan.includes('updateImpactScanProgress('),'scan must publish progress');
});

test('manual scans and bulk inventory uploads share one status-aware scan queue',()=>{
 const server=fs.readFileSync('server.js','utf8');
 assert.ok(server.includes('impact-scan-cooperative-yield-v1'));
 assert.ok(server.includes('function queueImpactScanJob('));
 assert.ok(server.includes('function queueInventoryUploadScan('));
 assert.ok(server.includes('function waitForImpactScanJob('));
 assert.ok(server.includes("u.pathname==='/api/scan/status'"));
 assert.ok(server.includes("u.pathname==='/api/inventory-upload/status'"));
 const manual=server.slice(server.indexOf("if(req.method==='POST'&&u.pathname==='/api/scan'){"));
 assert.ok(manual.includes('queueImpactScanJob({source:\\'manual\\'})'));
 assert.ok(manual.includes('await waitForImpactScanJob(job.jobId)'));
 const upload=server.slice(server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){"));
 assert.ok(upload.includes('const scanJob=queueInventoryUploadScan(added.length,productMaster.name)'));
 assert.ok(upload.includes('jobId:scanJob.jobId'));
});

test('feed refresh does not mutate advisories during an active impact scan',()=>{
 const server=fs.readFileSync('server.js','utf8');
 assert.ok(server.includes('if(feedRunBusy||impactScanJobStatus.running)return;'));
 assert.ok(server.includes('if(impactScanJobStatus.running)return send(res,409'));
});

test('build uses the cooperative scan implementation and not the abandoned worker prototype',()=>{
 const build=fs.readFileSync('build.sh','utf8');
 assert.ok(build.includes('node impact-scan-async-hardening.js'));
 assert.equal(build.includes('impact-scan-worker-hardening.js'),false);
});
