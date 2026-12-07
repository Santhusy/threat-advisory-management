'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');const test=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const vm=require('node:vm');
test('Feed status and passive data refresh use a transport that never clears the login token on transient errors',async()=>{
 const html=readFrontendSource();
 const start=html.indexOf('async function feedSafeApiRequest(path,body){'),marker='return payload}',end=html.indexOf(marker,start)+marker.length;assert.ok(start>=0&&end>marker.length,'auth-safe feed transport must be present');const helper=html.slice(start,end);
 assert.ok(html.includes("feedSafeApiRequest('/api/feeds/status')"),'feed status polling must use the auth-safe transport');
 assert.ok(html.includes("feedSafeApiRequest('/api/dashboard-data')"),'passive dashboard refresh must use the auth-safe transport');
 assert.ok(html.includes("feedSafeApiRequest('/api/feeds/refresh',{})"),'manual feed refresh must use the auth-safe transport');
 let seen=null,tokenCleared=false;const context={token:'session-token',fetch:async(url,options)=>{seen={url,options};return {ok:false,status:503,json:async()=>({error:'Temporary upstream failure'})}},localStorage:{removeItem(){tokenCleared=true}}};
 vm.createContext(context);vm.runInContext(helper,context);
 const error=await vm.runInContext("(async()=>{try{await feedSafeApiRequest('/api/feeds/status')}catch(e){return e.message}})()",context);
 assert.equal(error,'Temporary upstream failure');assert.equal(seen.options.headers.authorization,'Bearer session-token');assert.equal(seen.options.method,'GET');assert.equal(tokenCleared,false,'transient feed status errors must not clear the login token');
});
test('EPSS refresh queries only locally tracked CVEs and never expands the full CSV archive',()=>{
 const server=readServerSource(),html=readFrontendSource(),feedIngestion=readServiceSource('feed-ingestion.js');
 const start=feedIngestion.indexOf('async function syncEpssScores(force=true){'),end=feedIngestion.indexOf('\nfunction markSource(',start);assert.ok(start>=0&&end>start,'EPSS synchronization function must exist');const sync=feedIngestion.slice(start,end);
 assert.ok(sync.includes('epss-local-batch-lookup-v1')||server.includes('epss-local-batch-lookup-v1'),'bounded EPSS implementation marker must exist');
 assert.ok(sync.includes("URLS.epss+'?cve='")&&sync.includes('batch.join(\',\')'),'EPSS must query local CVEs in batches');
 assert.ok(sync.includes('AbortSignal.timeout(30000)'),'EPSS lookup must have a bounded request timeout');
 assert.equal(sync.includes('gunzipSync'),false,'EPSS must not synchronously expand the full CSV archive');assert.equal(sync.includes('arrayBuffer()'),false,'EPSS must not buffer the full CSV archive');
 assert.ok(html.includes("feedSafeApiRequest('/api/feeds/status')"),'scanner status polling must use the safe request helper');assert.equal(html.includes("api('/api/feeds/status')"),false,'scanner must not use the shared auth-clearing API wrapper for status polling');
 for(const marker of ['signal:AbortSignal.timeout(30000)','Fetching NVD published vulnerabilities','FIRST EPSS:'])assert.ok(server.includes(marker),'missing bounded refresh behavior: '+marker);
});