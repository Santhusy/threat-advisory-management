'use strict';

const { Buffer } = require('node:buffer');

function csvEscape(v){const x=String(v??'');return /[\",\r\n]/.test(x)?'\"'+x.replace(/\"/g,'\"\"')+'\"':x}
function csvBuffer(rows){const keys=[...new Set(rows.flatMap(r=>Object.keys(r)))];return Buffer.from([keys.map(csvEscape).join(','),...rows.map(r=>keys.map(k=>csvEscape(Array.isArray(r[k])?r[k].join('; '):typeof r[k]==='object'&&r[k]!==null?JSON.stringify(r[k]):r[k])).join(','))].join('\r\n'),'utf8')}
function parseCsv(text){const rows=[];let row=[],cell='',q=false;for(let i=0;i<text.length;i++){const c=text[i];if(q){if(c==='\"'&&text[i+1]==='\"'){cell+='\"';i++}else if(c==='\"')q=false;else cell+=c}else if(c==='\"')q=true;else if(c===','){row.push(cell);cell=''}else if(c==='\n'){row.push(cell.replace(/\r$/,''));rows.push(row);row=[];cell=''}else cell+=c}if(cell.length||row.length){row.push(cell.replace(/\r$/,''));rows.push(row)}if(!rows.length)return [];const headers=rows.shift().map(x=>x.trim());return rows.filter(r=>r.some(x=>x.trim())).map(r=>Object.fromEntries(headers.map((h,i)=>[h,r[i]??''])))}

module.exports = { csvEscape, csvBuffer, parseCsv };
