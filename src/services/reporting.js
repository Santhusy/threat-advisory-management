'use strict';

const { DEFAULT_SLA_POLICY, getRemediationSla } = require('./remediation-sla');

function createReportingService({ getDb, saveDb }) {
  if (typeof getDb !== 'function' || typeof saveDb !== 'function') {
    throw new TypeError('Reporting service requires database access and persistence.');
  }

function reportsMetricSnapshot(){
 const db = getDb();
 const includeFinding=row=>{const status=String(row.status||'').trim().toLowerCase(),verdict=String(row.verdict||'').trim().toLowerCase();if(status==='verified patched')return true;if(['not affected','accepted risk','false positive','n/a','closed'].includes(status))return false;return verdict==='impacted'||['open','acknowledged','in progress','patch applied','validation pending'].includes(status)};
 const advisories=Array.isArray(db.advisories)?db.advisories:[],results=(Array.isArray(db.results)?db.results:[]).filter(includeFinding),inventory=(Array.isArray(db.inventory)?db.inventory:[]).concat(Array.isArray(db.onPremInventory)?db.onPremInventory:[]);
 const text=value=>String(value===undefined||value===null?'':value).trim(),key=value=>text(value).toLowerCase(),truth=value=>value===true||['true','yes','1','known exploited'].includes(key(value));
 const advisoryFor=row=>advisories.find(a=>key(a.cve||a.advisoryId)===key(row.cve||row.advisoryId))||{};
 const severityFor=row=>{const advisory=advisoryFor(row),severity=key(row.severity||advisory.severity),raw=row.cvss??advisory.cvss,cvss=raw===''||raw===null||raw===undefined?NaN:Number(raw);if(severity.includes('critical')||cvss>=9)return 'Critical';if(severity.includes('high')||(cvss>=7&&cvss<9))return 'High';if(severity.includes('medium')||(cvss>=4&&cvss<7))return 'Medium';if(severity.includes('low')||(Number.isFinite(cvss)&&cvss<4))return 'Low';return 'Unrated'};
 const statuses=results.map(x=>key(x.status)),active=new Set(['open','acknowledged','in progress','patch applied','validation pending']),patchedCount=statuses.filter(s=>s==='verified patched').length,identifiedCount=results.length-patchedCount,openCount=statuses.filter(s=>active.has(s)).length;
 const critical=results.filter(x=>severityFor(x)==='Critical').length,high=results.filter(x=>severityFor(x)==='High').length,kev=results.filter(x=>{const a=advisoryFor(x);return truth(x.kev)||truth(a.kev)||truth(x.cisaKev)||truth(a.cisaKev)}).length,highEpss=results.filter(x=>{const a=advisoryFor(x),raw=x.epss??a.epss;return raw!==undefined&&raw!==null&&raw!==''&&Number.isFinite(Number(raw))&&Number(raw)>=0.1}).length;
 const slaPolicy={...DEFAULT_SLA_POLICY,...(db.remediationSlaPolicy||{})};
 const slaStates=results.map(row=>({row,...getRemediationSla(row,{policy:slaPolicy})}));
 const slaOverdue=slaStates.filter(item=>item.state==='Overdue').length,slaDueSoon=slaStates.filter(item=>item.state==='Due Soon').length,slaPaused=slaStates.filter(item=>item.state==='Paused').length,slaUnconfigured=slaStates.filter(item=>item.state==='Unconfigured').length;
 const pendingExceptions=results.filter(row=>String(row.slaException?.status||'').toLowerCase()==='pending').length,approvedExceptions=results.filter(row=>String(row.slaException?.status||'').toLowerCase()==='approved'&&Date.parse(row.slaException?.expiresAt||'')>Date.now()).length;
 const ageDays=row=>{const stamp=Date.parse(row.identifiedAt||row.slaStartedAt||row.createdAt||row.firstSeenAt||'');return Number.isFinite(stamp)?Math.max(0,(Date.now()-stamp)/86400000):null};
 const ageBuckets={over30:results.filter(row=>{const age=ageDays(row);return age!==null&&age>30}).length,over60:results.filter(row=>{const age=ageDays(row);return age!==null&&age>60}).length,over90:results.filter(row=>{const age=ageDays(row);return age!==null&&age>90}).length,unknown:results.filter(row=>ageDays(row)===null).length};

 const required={product:x=>x.product||x.productId,component:x=>x.component,version:x=>x.version,environment:x=>x.environment,team:x=>x.teamId};
 const missing={product:0,component:0,version:0,environment:0,team:0};let complete=0;
 inventory.forEach(row=>{let valid=true;for(const [field,get] of Object.entries(required)){if(!text(get(row))){missing[field]++;valid=false}}if(valid)complete++});
 const duplicateCounts=new Map();inventory.forEach(row=>{const fields=[row.productId||row.product,row.component,row.version,row.environment,row.teamId];if(fields.some(value=>!text(value)))return;const identity=fields.map(key).join('|');duplicateCounts.set(identity,(duplicateCounts.get(identity)||0)+1)});
 const duplicateRecords=[...duplicateCounts.values()].reduce((sum,count)=>sum+Math.max(0,count-1),0),now=Date.now(),stale=inventory.filter(row=>{const stamp=Date.parse(row.versionUpdatedAt||row.updatedAt||row.createdAt||'');return Number.isFinite(stamp)&&now-stamp>90*86400000}).length,noUpdateDate=inventory.filter(row=>!Number.isFinite(Date.parse(row.versionUpdatedAt||row.updatedAt||row.createdAt||''))).length;
 const lifecycleDate=row=>{const raw=row.endOfLifeDate||row.eolDate||row.endOfSupportDate||row.supportEndDate||row.end_of_life||row.end_of_support;const stamp=Date.parse(raw||'');return Number.isFinite(stamp)?stamp:null};
 const lifecycle=inventory.map(row=>({row,date:lifecycleDate(row)})),today=Date.parse(new Date().toISOString().slice(0,10)+'T00:00:00Z'),ninetyDays=90*86400000;
 const eolExpired=lifecycle.filter(x=>x.date!==null&&x.date<today).length,eolUpcoming=lifecycle.filter(x=>x.date!==null&&x.date>=today&&x.date<=today+ninetyDays).length,eolScheduled=lifecycle.filter(x=>x.date!==null&&x.date>today+ninetyDays).length,eolUnknown=lifecycle.filter(x=>x.date===null).length;
 const missingCpe=inventory.filter(row=>!text(row.cpe||row.cpes||row.cpeCriteria)).length,missingPurl=inventory.filter(row=>!text(row.purl||row.packageUrl||row.packageURL)).length,missingIdentifiers=inventory.filter(row=>!text(row.cpe||row.cpes||row.cpeCriteria)&&!text(row.purl||row.packageUrl||row.packageURL)).length;
 const products=Array.isArray(db.products)?db.products:[],productsById=new Map(products.map(product=>[String(product.id||''),product])),productsByName=new Map(products.map(product=>[key(product.name),product]));
 const missingSpoc=inventory.filter(row=>{const product=productsById.get(String(row.productId||row.productMasterId||''))||productsByName.get(key(row.product));return !text(row.spocId||product?.spocId||row.owner||row.ownerId)}).length;
 return {findingScope:'affected-and-verified-patched',totalFindings:results.length,identifiedAffectedFindings:identifiedCount,criticalFindings:critical,highFindings:high,openFindings:openCount,verifiedPatched:patchedCount,kevFindings:kev,highEpssFindings:highEpss,slaOverdue,slaDueSoon,slaPaused,slaUnconfigured,pendingExceptions,approvedExceptions,agingOver30Days:ageBuckets.over30,agingOver60Days:ageBuckets.over60,agingOver90Days:ageBuckets.over90,agingUnknown:ageBuckets.unknown,totalInventory:inventory.length,cloudInventory:(db.inventory||[]).length,onPremInventory:(db.onPremInventory||[]).length,completeInventory:complete,incompleteInventory:inventory.length-complete,completenessPercent:inventory.length?Math.round(complete/inventory.length*100):0,duplicateRecords,staleInventory:stale,inventoryWithoutUpdateDate:noUpdateDate,missingInventoryFields:missing,missingCpe,missingPurl,missingIdentifiers,missingSpoc,eolExpired,eolUpcoming,eolScheduled,eolUnknown};
}
function recordReportSnapshot(){
 const db = getDb();
 db.reportSnapshots=Array.isArray(db.reportSnapshots)?db.reportSnapshots:[];
 const now=new Date(),date=now.toISOString().slice(0,10),metrics=reportsMetricSnapshot(),existing=db.reportSnapshots.find(x=>x.date===date),snapshot={date,capturedAt:now.toISOString(),metrics};
 if(existing){if(JSON.stringify(existing.metrics)!==JSON.stringify(metrics)){existing.capturedAt=snapshot.capturedAt;existing.metrics=metrics;saveDb()}return existing}
 db.reportSnapshots.push(snapshot);db.reportSnapshots.sort((a,b)=>String(a.date).localeCompare(String(b.date)));db.reportSnapshots=db.reportSnapshots.slice(-730);saveDb();return snapshot;
}
function configureDailyReportSnapshots(){
 try{recordReportSnapshot()}catch(error){console.error('Initial report snapshot failed:',error.message)}
 const timer=setInterval(()=>{try{recordReportSnapshot()}catch(error){console.error('Daily report snapshot failed:',error.message)}},60*60*1000);if(timer.unref)timer.unref();
}

  return { reportsMetricSnapshot, recordReportSnapshot, configureDailyReportSnapshots };
}

module.exports = { createReportingService };
