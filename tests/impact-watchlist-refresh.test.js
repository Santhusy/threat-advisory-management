'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
test('high-risk CVE / EPSS watchlist shows totals and scanner refreshes feeds before scanning',()=>{
 const html=fs.readFileSync('public/index.html','utf8');
 for(const marker of ['dashboard-watchlist-counts-v1','watchlist-counts','Tracked CVEs / advisories','High-risk CVEs','CISA KEV','EPSS scored','watchHighCves.size','watchCriticalCves.size'])assert.ok(html.includes(marker),'missing watchlist count: '+marker);
 assert.ok(html.includes('impact-scan-fetch-feeds-first-v1'),'manual scanner must use the fetch-first workflow');
 const fetchIndex=html.indexOf("api('/api/feeds/refresh',{})");
 const scanIndex=html.indexOf("api('/api/scan',{})",fetchIndex);
 assert.ok(fetchIndex>=0&&scanIndex>fetchIndex,'latest configured feeds must refresh before the impact scan');
 assert.ok(html.includes('Fetching feeds and scanning'),'scanner must show progress while refreshing');
});
