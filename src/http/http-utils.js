'use strict';

const { Buffer } = require('node:buffer');

function send(res,status,obj,headers={}){res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});res.end(JSON.stringify(obj));}
function body(req){return new Promise((ok,no)=>{let s='';req.on('data',c=>{s+=c;if(s.length>1e7)no(Error('Request too large'))});req.on('end',()=>{try{ok(JSON.parse(s||'{}'))}catch(e){no(e)}});req.on('error',no)})}
function download(res,name,buf,type='text/csv; charset=utf-8'){res.writeHead(200,{'content-type':type,'content-disposition':`attachment; filename="${name}"`,'content-length':buf.length,'cache-control':'no-store'});res.end(buf);}

module.exports = { send, body, download };
