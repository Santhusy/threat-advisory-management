'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');

test('FIRST EPSS refresh queries only tracked CVEs in bounded batches',()=>{
 const server=readServerSource();
 const feedIngestion=readServiceSource('feed-ingestion.js');
 const start=feedIngestion.indexOf('async function syncEpssScores(force=true){');
 const end=feedIngestion.indexOf('\nfunction markSource(',start);
 assert.ok(start>=0&&end>start,'EPSS synchronization function must exist');
 const sync=feedIngestion.slice(start,end);
 assert.ok(server.includes('epss-local-batch-lookup-v1'));
 assert.ok(sync.includes("URLS.epss+'?cve='"));
 assert.ok(sync.includes("batch.join(',')"));
 assert.ok(sync.includes('offset+=70'));
 assert.ok(sync.includes('/^CVE-\\d{4}-\\d{4,7}$/'));
 assert.ok(sync.includes('AbortSignal.timeout(30000)'));
 assert.equal(sync.includes('gunzipSync'),false,'EPSS must not synchronously expand the full archive');
 assert.equal(sync.includes('arrayBuffer()'),false,'EPSS must not buffer the full archive');
});

test('feed provider requests have timeouts and expose their current processing phase',()=>{
 const server=readServerSource();
 assert.ok(server.includes("signal:AbortSignal.timeout(30000)"));
 assert.ok(server.includes('Fetching CISA KEV'));
 assert.ok(server.includes('Fetching CVE Program updates'));
 assert.ok(server.includes('Fetching NVD published vulnerabilities'));
 assert.ok(server.includes('Fetching configured RSS feeds'));
 assert.ok(server.includes('Fetching configured custom sources'));
 assert.ok(server.includes('NVD: '+String.fromCharCode(39)));
});

test('Feeds page refresh is non-blocking and polls status through the safe transport',()=>{
 const html=readFrontendSource();
 assert.ok(html.includes('feed-refresh-nonblocking-ui-v1'));
 assert.ok(html.includes('window.waitForFeedRefresh=async function'));
 assert.ok(html.includes("feedSafeApiRequest('/api/feeds/refresh',{})"));
 assert.ok(html.includes("feedSafeApiRequest('/api/feeds/status')"));
 const start=html.indexOf('async function refreshAllFeeds(){');
 const end=html.indexOf('\nasync function loadEpssStatus()',start);
 assert.ok(start>=0&&end>start);
 const refresh=html.slice(start,end);
 assert.equal(refresh.includes("api('/api/feeds/refresh',{})"),false);
 assert.ok(refresh.includes('window.waitForFeedRefresh'));
});

test('Impact Scanner waits for feed completion before scanning',()=>{
 const html=readFrontendSource();
 const marker='/* feed-refresh-nonblocking-scan-v1 */';
 const end=html.indexOf(marker);
 const start=end>=0?html.lastIndexOf('async function scan(){',end):-1;
 assert.ok(start>=0&&end>start);
 const scan=html.slice(start,end);
 assert.ok(scan.includes('window.waitForFeedRefresh'));
 assert.ok(scan.includes("feedSafeApiRequest('/api/scan',{})"));
 assert.equal(scan.includes("api('/api/feeds/status')"),false);
});
