'use strict';
const fs=require('node:fs');
function excerpt(source,term,after=3000){
 const i=source.indexOf(term);
 console.log('\n=== '+term+' @ '+i+' ===\n'+(i<0?'NOT FOUND':source.slice(Math.max(0,i-500),Math.min(source.length,i+after))));
}
function namedBlock(source,name){
 const i=source.indexOf(name);if(i<0){console.log('\n=== BLOCK '+name+' NOT FOUND ===');return}
 const open=source.indexOf('{',i);if(open<0)return;
 let depth=0,quote='',escape=false,lineComment=false,blockComment=false,end=open;
 for(;end<source.length;end++){
  const c=source[end],n=source[end+1];
  if(lineComment){if(c==='\n')lineComment=false;continue}
  if(blockComment){if(c==='*'&&n==='/'){blockComment=false;end++}continue}
  if(quote){if(escape){escape=false;continue}if(c==='\\'){escape=true;continue}if(c===quote)quote='';continue}
  if(c==='"'||c==="'"||c===String.fromCharCode(96)){quote=c;continue}
  if(c==='/'&&n==='/'){lineComment=true;end++;continue}
  if(c==='/'&&n==='*'){blockComment=true;end++;continue}
  if(c==='{')depth++;
  if(c==='}') {depth--;if(depth===0)break}
 }
 console.log('\n=== BLOCK '+name+' ===\n'+source.slice(i,Math.min(source.length,end+1)));
}
const html=fs.readFileSync('public/index.html','utf8');
const server=fs.readFileSync('server.js','utf8');
excerpt(html,'Refresh Impact Scanner');
excerpt(html,'async function scan()');
excerpt(html,"api('/api/scan'");
excerpt(html,'/api/scan');
namedBlock(html,'async function scan()');
namedBlock(server,'function configureAutoRefresh()');
for(const line of server.split('\n').filter(x=>/u\.pathname.*(refresh|scan|feed|source)|refresh.*Feed|Feed.*refresh|refreshSource|refreshAll|syncFeeds|feedRunBusy|promoteAndScan/.test(x)).slice(0,100))console.log('\nSERVER LINE '+line.slice(0,1800));

excerpt(server,"async function runAllFeeds",5000);
excerpt(server,"function runAllFeeds",5000);
excerpt(server,"Integrated feed refresh",3000);
for(const line of server.split('\n').filter(x=>x.includes("u.pathname==='")||x.includes('u.pathname===')))console.log('\nROUTE '+line.slice(0,2600));
