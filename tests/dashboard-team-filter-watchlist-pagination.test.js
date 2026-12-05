'use strict';

const { readFrontendSource } = require('./helpers/application-source');const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
test('watchlist is restricted to Critical/High/high-EPSS and supports pagination',()=>{
 const html=readFrontendSource();
 for(const marker of ['watchlist-critical-high-epss-only-v1','watchHighEpssCves','High EPSS','watchlist-pagination','data-watch-prev','data-watch-next','Previous','Next','watchPage*criticalLimit'])assert.ok(html.includes(marker),'missing watchlist behavior: '+marker);
 assert.ok(html.includes('EPSS is a probability signal, not proof of exploitation'),'EPSS must be distinguished from confirmed exploitation');
});
test('Latest Impact Findings can be filtered by team',()=>{
 const html=readFrontendSource();
 for(const marker of ['latest-impact-team-filter-v1','latest-impact-team-filterbar','Filter by team','All teams','latest-impact-team-count'])assert.ok(html.includes(marker),'missing Latest Impact Findings team filter: '+marker);
 assert.ok(html.includes("key(headings[h].innerText||headings[h].textContent)==='latest impact findings'"),'team filter must target the Latest Impact Findings table only');
});
