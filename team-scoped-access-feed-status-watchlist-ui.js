'use strict';
const fs=require('node:fs');
const vm=require('node:vm');

function routeLine(source,marker,label){
 const start=source.indexOf(marker);
 if(start<0)throw new Error('Team scope/feed status patch: missing '+label);
 const end=source.indexOf('\n',start);
 return {start,end:end<0?source.length:end,line:source.slice(start,end<0?source.length:end)};
}
function replaceRoute(source,marker,replacement,label){
 const found=routeLine(source,marker,label);
 return source.slice(0,found.start)+replacement+source.slice(found.end);
}
function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Team scope/feed status patch: '+label);
 return source.replace(before,after);
}

// Server-side team isolation: ordinary users receive only records belonging to their own teams.
{
 const file='server.js';
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('team-scoped-data-access-v1')){
  const stateAnchor='let feedTimer=null,feedRunBusy=false;';
  const helpers=String.raw