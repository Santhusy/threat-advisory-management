'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const server=fs.readFileSync('src/server.js','utf8');

test('impact scan yields to the Node.js event loop in bounded batches',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 const start=server.indexOf('async function scan(options={}){');
 const end=server.indexOf('\nconst IMPACT_NOTIFICATION_DEFAULTS',start);
 assert.ok(start>=0&&end>start,'the existing scan function must be async');
 const scan=server.slice(start,end);
 assert.ok(scan.includes('await new Promise(resolve=>setImmediate(resolve))'),'scan must yield to the event loop');
 assert.ok(scan.includes('__impactScanned%5===0'),'scan must yield after bounded advisory batches');
 assert.ok(scan.includes('__impactMatches%200===0'),'scan must yield during large inventory-match batches');
 assert.ok(scan.includes('updateImpactScanProgress('),'scan must publish progress');
 assert.ok(scan.includes('scanComponents'),'scan should accept a targeted component set');
 assert.ok(scan.includes('scanAdvisories'),'scan should evaluate only matching advisories during an inventory upload');
 assert.ok(scan.includes('previousScanResults.filter'),'targeted scans must retain unrelated historical findings');
 assert.ok(scan.includes("filter(x=>!scanComponents||scanComponents.has(norm(x.component)))"),'targeted scans should limit inventory indexing to uploaded components');
});

test('manual scans and bulk inventory uploads share one status-aware scan queue',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(server.includes('threavise-coordinated-scan-debounce-v1'));
 assert.ok(server.includes('function queueImpactScanJob('));
 assert.ok(server.includes('function queueInventoryUploadScan('));
 assert.ok(server.includes('settings.impactScanJobStatus=impactScanStatusSnapshot()'),'scan job status must be persisted');
 assert.ok(server.includes('Resuming an interrupted impact scan.'),'queued/running scans must be recoverable after restart');
 assert.ok(server.includes('function recoveredComponents(job)'),'a restart must recover components queued during an active scan');
 assert.ok(server.includes('if(impactScanJobStatus.status===\'Queued\')scheduleImpactScanJob()'),'interrupted queued scans must resume on server startup');
 assert.ok(server.includes('function waitForImpactScanJob('));
 assert.ok(server.includes("u.pathname==='/api/scan/status'"));
 assert.ok(server.includes("u.pathname==='/api/inventory-upload/status'"));
 const manual=server.slice(server.indexOf("if(req.method==='POST'&&u.pathname==='/api/scan'){"));
 assert.ok(manual.includes("queueImpactScanJob({source:'manual'})"));
 assert.ok(manual.includes('await waitForImpactScanJob(job.jobId)'));
 const upload=server.slice(server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){"));
 assert.ok(upload.includes('const scanJob=queueInventoryUploadScan(added.length,productMaster.name,added.map(x=>x.component))'));
 assert.ok(upload.includes('jobId:scanJob.jobId'));
});

test('feed refresh does not mutate advisories during an active impact scan',()=>{
 const server=fs.readFileSync('src/server.js','utf8');
 assert.ok(server.includes('if(impactScanActive){feedTimer=setTimeout(configureAutoRefresh,60000);return}'));
 assert.ok(server.includes('if(impactScanActive)return send(res,409'));
});

test('tracked server source contains the cooperative scan implementation without the abandoned worker prototype',()=>{
 const build=fs.readFileSync('build.sh','utf8');
 assert.ok(server.includes('bulk-inventory-async-scan-v1'));
 assert.ok(server.includes('threavise-coordinated-scan-debounce-v1'));
 assert.ok(build.includes('cp -a src/public/. public/'));
 assert.equal(server.includes('impact-scan-worker-hardening.js'),false);
});
