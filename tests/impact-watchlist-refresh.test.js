'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const { readFrontendSource } = require('./helpers/application-source');
test('high-risk CVE / EPSS watchlist shows totals and scanner refreshes feeds before scanning',()=>{
 const html=readFrontendSource();
 for(const marker of ['dashboard-watchlist-counts-v1','watchlist-counts','Total watchlist CVEs','Critical + High','CISA KEV','High EPSS','watchHighCves.size','watchCriticalCves.size'])assert.ok(html.includes(marker),'missing watchlist count: '+marker);
 assert.ok(html.includes('feed-refresh-nonblocking-scan-v1'),'manual scanner must refresh feeds and wait for completion');
 const fetchIndex=html.indexOf("feedSafeApiRequest('/api/feeds/refresh',{})");
 const scanIndex=html.indexOf("feedSafeApiRequest('/api/scan',{})",fetchIndex);
 assert.ok(fetchIndex>=0&&scanIndex>fetchIndex,'latest configured feeds must refresh before the impact scan');
 assert.ok(html.includes('Refreshing feeds…')&&html.includes('Running impact scan…'),'scanner must show progress while refreshing and scanning');
});
