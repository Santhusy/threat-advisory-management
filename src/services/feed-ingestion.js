'use strict';

const { extractThreatArticleIndicators } = require('./threat-intelligence');

const CORE_ADVISORY_SOURCES = ['nist nvd', 'cve program', 'cisa kev', 'enisa euvd'];

function reconcileAdvisoryRetention({
  db,
  enabledSources = [],
  successfulSources = [],
  kevIds = [],
  euvdIds = [],
  retentionDays = 30,
  now = Date.now()
} = {}) {
  if (!db || !Array.isArray(db.advisories)) {
    throw new TypeError('Advisory retention requires a workspace with an advisories array.');
  }
  const enabled = [...new Set(enabledSources.map(String).filter(Boolean))];
  const successful = new Set(successfulSources.map(String));
  if (!enabled.length || !enabled.every(source => successful.has(source))) {
    return { skipped: true, reason: 'One or more enabled core feeds did not complete successfully.', removedAdvisories: 0, removedResults: 0 };
  }

  const cutoff = Number(now) - Math.max(1, Math.min(3650, Number(retentionDays) || 30)) * 86400000;
  // The feed collector builds its active KEV / EUVD catalog IDs as Sets.
  // Accept both arrays and Sets here; calling .map() directly on a Set throws
  // after a successful feed run and prevents the refresh from completing.
  const idValues = value => Array.isArray(value) ? value : (value instanceof Set ? Array.from(value) : []);
  const activeKev = new Set(idValues(kevIds).map(value => String(value || '').trim().toUpperCase()).filter(Boolean));
  const activeEuvd = new Set(idValues(euvdIds).map(value => String(value || '').trim().toUpperCase()).filter(Boolean));
  const isCoreFeedRecord = advisory => {
    const sources = [advisory.source, ...(Array.isArray(advisory.discoverySources) ? advisory.discoverySources : [])]
      .flatMap(value => String(value || '').split(','))
      .map(value => value.trim().toLowerCase())
      .filter(Boolean);
    return sources.some(source => CORE_ADVISORY_SOURCES.some(core => source.includes(core)));
  };
  const activityTime = advisory => {
    const timestamps = [
      advisory.lastSeenAt,
      advisory.lastUpdatedAt,
      advisory.lastEnrichedAt,
      advisory.lastModifiedDate,
      advisory.publishedDate,
      advisory.publishedAt
    ].map(value => Date.parse(value || '')).filter(Number.isFinite);
    return timestamps.length ? Math.max(...timestamps) : null;
  };

  const removed = db.advisories.filter(advisory => {
    const cve = String(advisory.cve || advisory.advisoryId || '').trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cve) || !isCoreFeedRecord(advisory)) return false;
    if (activeKev.has(cve) || activeEuvd.has(cve)) return false;
    const lastSeen = activityTime(advisory);
    return lastSeen !== null && lastSeen < cutoff;
  });
  if (!removed.length) return { skipped: false, removedAdvisories: 0, removedResults: 0 };

  const removedIds = new Set(removed.map(item => String(item.id || item.advisoryId || '')).filter(Boolean));
  const removedCves = new Set(removed.map(item => String(item.cve || item.advisoryId || '').trim().toUpperCase()).filter(Boolean));
  db.advisories = db.advisories.filter(item => !removed.includes(item));
  const remainingCves = new Set(db.advisories.map(item => String(item.cve || item.advisoryId || '').trim().toUpperCase()).filter(Boolean));
  const removedResults = [];
  db.results = (Array.isArray(db.results) ? db.results : []).filter(result => {
    const advisoryId = String(result.advisoryId || '').trim();
    const cve = String(result.cve || '').trim().toUpperCase();
    const remove = (advisoryId && removedIds.has(advisoryId)) || (removedCves.has(cve) && !remainingCves.has(cve));
    if (remove) removedResults.push(result);
    return !remove;
  });
  const removedResultIds = new Set(removedResults.map(result => String(result.id || '')).filter(Boolean));
  if (Array.isArray(db.notificationQueue)) {
    db.notificationQueue = db.notificationQueue.filter(item =>
      !removedResultIds.has(String(item.resultId || '')) &&
      !(removedCves.has(String(item.cve || '').trim().toUpperCase()) && !remainingCves.has(String(item.cve || '').trim().toUpperCase()))
    );
  }
  return { skipped: false, removedAdvisories: removed.length, removedResults: removedResults.length };
}

function createFeedIngestionService(dependencies = {}) {
  const {
    db, settings, DATA, read, write, path, crypto, norm,
    cleanXml, feedItems, cvesIn, parseCve5, parseNvdItem, parseEuvdIds,
    normalizeRecord, priorityFor, exploitationSignal, queueImpactScan, saveDb,
    saveSettings, setFeedRefreshPhase, flushPersistence = async () => {},
    fetchImpl = globalThis.fetch
  } = dependencies;
  const fetch = fetchImpl;
  if (!db || !settings || typeof saveDb !== 'function' || typeof saveSettings !== 'function' || typeof queueImpactScan !== 'function') {
    throw new TypeError('Feed ingestion requires shared database, settings, persistence and impact-scan scheduling dependencies.');
  }
  const DEFAULT_THREAT_NEWS_SOURCES = [
    ['news-bleepingcomputer', 'BleepingComputer', 'https://www.bleepingcomputer.com/feed/'],
    ['news-hacker-news', 'The Hacker News', 'https://feeds.feedburner.com/TheHackersNews'],
    ['news-krebs', 'Krebs on Security', 'https://krebsonsecurity.com/feed/'],
    ['news-unit42', 'Unit 42', 'https://unit42.paloaltonetworks.com/feed/'],
    ['news-project-zero', 'Project Zero', 'https://googleprojectzero.blogspot.com/feeds/posts/default'],
    ['news-zdi', 'Zero Day Initiative', 'https://www.zerodayinitiative.com/rss/published/'],
    ['news-cisa-advisories', 'CISA Advisories', 'https://www.cisa.gov/cybersecurity-advisories/all.xml']
  ];
  settings.customSources = Array.isArray(settings.customSources) ? settings.customSources : [];
  let seededNewsSources = false;
  for (const [id, name, url] of DEFAULT_THREAT_NEWS_SOURCES) {
    if (settings.customSources.some(item => item.id === id || item.url === url)) continue;
    settings.customSources.push({ id, name, url, type: 'RSS / Atom', parser: 'generic-rss', intervalMinutes: 15, enabled: true });
    seededNewsSources = true;
  }
  if (seededNewsSources) saveSettings();

async function fetchJson(url){const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.0','accept':'application/json'},signal:AbortSignal.timeout(30000)});if(!r.ok)throw Error('Upstream HTTP '+r.status);return r.json()}
const URLS={
 cveDelta:'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json',
 cveDeltaLog:'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json',
 cveRaw:'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/',
 cveApi:'https://cveawg.mitre.org/api/cve/',
 kev:'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
 epss:'https://api.first.org/data/v1/epss',
 nvd:'https://services.nvd.nist.gov/rest/json/cves/2.0',
 euvd:'https://euvdservices.enisa.europa.eu/api/'
};
async function fetchEpssBatch(batch, label='EPSS'){
 const url=URLS.epss+'?cve='+encodeURIComponent(batch.join(','));
 let lastError=null;
 for(let attempt=0;attempt<4;attempt++){
  try{
   const response=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryManagement/5.0','accept':'application/json'},signal:AbortSignal.timeout(60000)});
   if(!response.ok){
    const retryable=response.status===429||response.status>=500;
    const retryAfter=Number(response.headers?.get?.('retry-after'))||0;
    if(!retryable||attempt===3)throw Error('FIRST EPSS API returned HTTP '+response.status);
    const wait=Math.min(60000,Math.max(retryAfter*1000,[5000,10000,20000,40000][attempt]));
    if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase(label+': HTTP '+response.status+'; retrying in '+Math.ceil(wait/1000)+'s ('+(attempt+1)+'/3)');
    await new Promise(resolve=>setTimeout(resolve,wait));
    continue;
   }
   const payload=await response.json();
   if(payload.status&&String(payload.status).toLowerCase()!=='ok')throw Error('FIRST EPSS API returned status '+payload.status);
   return payload;
  }catch(error){
   lastError=error;
   const retryable=error?.name==='AbortError'||error?.name==='TimeoutError'||/timeout|aborted|fetch failed|ECONNRESET|ETIMEDOUT|socket|network/i.test(String(error?.message||error));
   if(!retryable||attempt===3)break;
   const wait=[3000,8000,15000][attempt];
   if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase(label+': request timed out or disconnected; retrying in '+Math.ceil(wait/1000)+'s ('+(attempt+1)+'/3)');
   await new Promise(resolve=>setTimeout(resolve,wait));
  }
 }
 throw Error('FIRST EPSS lookup failed after 4 attempts: '+String(lastError?.message||lastError||'unknown error'));
}
/* epss-local-batch-lookup-v1 */
async function syncEpssScores(force=true){
 if(settings.sourceEnabled?.epss===false)throw Error('FIRST EPSS is disabled in Source Catalog. Enable it before refreshing.');
 const last=Date.parse(settings.epssLastSync||'');
 if(!force&&last&&Date.now()-last<20*60*60*1000)return {skipped:true,reason:'A successful EPSS synchronization was completed within the last 20 hours.',updated:0,scoreDate:settings.epssScoreDate||null};
 const cves=Array.from(new Set([...(db.advisories||[]),...(db.results||[])].map(x=>String(x.cve||'').trim().toUpperCase()).filter(x=>/^CVE-\d{4}-\d{4,7}$/.test(x))));
 if(!cves.length)return {skipped:true,reason:'No tracked CVEs are available for EPSS lookup.',updated:0,scoreDate:settings.epssScoreDate||null};
 const scoreMap=new Map();let scoreDate='';
 for(let offset=0;offset<cves.length;offset+=25){
  const batch=cves.slice(offset,offset+25);
  const payload=await fetchEpssBatch(batch,'FIRST EPSS synchronization');
  const rows=Array.isArray(payload.data)?payload.data:(Array.isArray(payload.results)?payload.results:[]);
  for(const row of rows){
   const cve=String(row.cve||'').trim().toUpperCase(),epss=Number(row.epss),percentile=Number(row.percentile);
   if(!batch.includes(cve)||row.epss===undefined||row.epss===null||row.epss===''||row.percentile===undefined||row.percentile===null||row.percentile===''||!Number.isFinite(epss)||epss<0||epss>1||!Number.isFinite(percentile)||percentile<0||percentile>1)continue;
   scoreMap.set(cve,{epss,percentile});if(!scoreDate&&row.date)scoreDate=String(row.date).slice(0,10);
  }
  if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('FIRST EPSS: '+Math.min(offset+batch.length,cves.length)+' / '+cves.length+' tracked CVEs checked');
 }
 let updatedAdvisories=0,updatedResults=0;const localCves=new Set();
 for(const a of db.advisories||[]){const id=String(a.cve||'').toUpperCase(),score=scoreMap.get(id);if(!score)continue;localCves.add(id);Object.assign(a,{epss:score.epss,epssPercentile:score.percentile,epssDate:scoreDate||new Date().toISOString().slice(0,10),epssSource:'FIRST EPSS',epssUpdatedAt:new Date().toISOString()});updatedAdvisories++;}
 for(const r of db.results||[]){const id=String(r.cve||'').toUpperCase(),score=scoreMap.get(id);if(!score)continue;Object.assign(r,{epss:score.epss,epssPercentile:score.percentile,epssDate:scoreDate||new Date().toISOString().slice(0,10)});r.priority=priorityFor(r);updatedResults++;}
 const completedAt=new Date().toISOString();settings.epssLastSync=completedAt;settings.epssNextSync=new Date(Date.now()+24*60*60*1000).toISOString();settings.epssScoreDate=scoreDate||completedAt.slice(0,10);settings.epssLastStatus='Successful';settings.epssLastError='';settings.epssScoresDownloaded=scoreMap.size;settings.epssAdvisoriesUpdated=updatedAdvisories;settings.epssResultsUpdated=updatedResults;
 saveSettings();saveDb();await flushPersistence();
 return {ok:true,scoreDate:settings.epssScoreDate,totalScores:scoreMap.size,matchedCves:localCves.size,updatedAdvisories,updatedResults};
}
function markSource(id,status,error='',records=0){settings.sourceMeta=settings.sourceMeta||{};settings.sourceMeta[id]={lastChecked:new Date().toISOString(),lastStatus:status,lastError:error||'',lastRecords:Number(records)||0};}
function cveRawUrl(id){const m=String(id).match(/^CVE-(\d{4})-(\d+)$/i);return m?URLS.cveRaw+m[1]+'/'+Math.floor(Number(m[2])/1000)+'xxx/'+id.toUpperCase()+'.json':URLS.cveApi+id}
async function getCveRecord(id,log=[]){try{return parseCve5(await fetchJson(cveRawUrl(id)),id)}catch(primaryError){try{return parseCve5(await fetchJson(URLS.cveApi+id),id)}catch(fallbackError){log.push('CVE detail retrieval failed for '+id+': '+String(fallbackError.message||fallbackError)+' (primary: '+String(primaryError.message||primaryError)+')');return null}}}
async function enrichFromNvd(ids){
 const out=new Map(),headers=settings.nvdApiKey?{'apiKey':settings.nvdApiKey}:{};
 for(let i=0;i<ids.length;i++){
  const id=ids[i];
  try{const data=await fetchJsonWithHeaders(URLS.nvd+'?cveId='+encodeURIComponent(id),headers);const item=(data.vulnerabilities||[])[0];const r=item?parseNvdItem(item):null;if(r)out.set(r.cve,r)}catch{}
  if(!settings.nvdApiKey&&i+1<ids.length)await new Promise(resolve=>setTimeout(resolve,6000));
 }
 return out;
}
async function fetchNvdPublishedCandidates(since,log,options={}){
 const records=new Map(),now=Date.now(),maxDays=Math.max(1,Number(settings.lookbackDays)||30);
 // First run uses the configured publication lookback. Later runs query only
 // records modified since the previous successful NVD refresh, with a small
 // overlap so updates at the cursor boundary cannot be missed.
 const lastModifiedSince=Number(options.lastModifiedSince)||0;
 const start=lastModifiedSince>0?Math.max(0,lastModifiedSince-10*60*1000):Math.max(0,now-maxDays*86400000);
 const windowMs=119*86400000,headers=settings.nvdApiKey?{'apiKey':settings.nvdApiKey}:{};
 for(let chunkStart=start;chunkStart<now;chunkStart+=windowMs){
  const chunkEnd=Math.min(now,chunkStart+windowMs),from=new Date(chunkStart).toISOString(),to=new Date(chunkEnd).toISOString();
  let startIndex=0,total=0,page=0;
  do{
   const dateParams=lastModifiedSince>0
    ?'lastModStartDate='+encodeURIComponent(from)+'&lastModEndDate='+encodeURIComponent(to)
    :'pubStartDate='+encodeURIComponent(from)+'&pubEndDate='+encodeURIComponent(to);
   const url=URLS.nvd+'?'+dateParams+'&resultsPerPage=2000&startIndex='+startIndex;
   const data=await fetchJsonWithHeaders(url,headers),items=data.vulnerabilities||[];
   total=Number(data.totalResults)||items.length;
   for(const item of items){if(!item.cve?.id)continue;const parsed=parseNvdItem(item);if(parsed?.cve)records.set(parsed.cve.toUpperCase(),parsed)}
   startIndex+=items.length;page++;if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('NVD: '+Math.min(startIndex,total)+' / '+total+' records');
   if(!items.length||startIndex>=total)break;
   if(!settings.nvdApiKey)await new Promise(resolve=>setTimeout(resolve,6500));
  }while(page<1000);
  log.push(`NVD ${lastModifiedSince>0?'modified':'published'} ${from.slice(0,10)} to ${to.slice(0,10)}: ${Math.min(startIndex,total)} / ${total} records paged`);
 }
 return records;
}
async function fetchJsonWithHeaders(url,headers={}){
 const host=new URL(url).host;let lastError;
 for(let attempt=0;attempt<4;attempt++){
  try{
   const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/3.5','accept':'application/json',...headers},signal:AbortSignal.timeout(30000)});
   if(r.ok)return await r.json();
   if(r.status!==429&&r.status<500)throw Error('HTTP '+r.status+' from '+host);
   const retryAfter=Number(r.headers.get('retry-after'))||0;
   const wait=Math.min(60000,Math.max(retryAfter*1000,[7000,14000,28000,45000][attempt]));
   lastError=Error('HTTP '+r.status+' from '+host+(attempt<3?`; retry ${attempt+1}/3 in ${Math.ceil(wait/1000)}s`:''));
   if(attempt<3){setFeedRefreshPhase(`Retrying ${host} after HTTP ${r.status} (attempt ${attempt+2}/4)`);await new Promise(resolve=>setTimeout(resolve,wait));}
  }catch(e){lastError=e;if(attempt<3&&(e?.name==='AbortError'||e?.name==='TimeoutError'||/timeout|aborted|fetch failed|ECONNRESET|ETIMEDOUT|socket|network/i.test(String(e?.message||e))))await new Promise(resolve=>setTimeout(resolve,[2000,5000,10000][attempt]));else if(attempt===3)break;else if(!/retry \d/.test(e.message))throw e}
 }
 throw lastError||Error('Request failed: '+host);
}
function isMajorComponent(comps){const hay=' '+String(comps||'').toLowerCase().replace(/[^a-z0-9.+#]+/g,' ').replace(/\s+/g,' ').trim()+' ';return String(settings.majorList||'').split(/[,;\n]+/).some(x=>{const n=' '+x.toLowerCase().trim()+' ';return n.trim()&&hay.includes(n)})}
function trackRecord(r,kev,euvd){const score=Number(r.cvss),has=Number.isFinite(score),critical=has&&score>=Number(settings.minCvss??9);return {passes:true,watch:!critical,why:critical?'CVSS threshold':euvd?'ENISA EUVD critical list':kev?'CISA KEV':'Below configured CVSS threshold; retained for tracking'}}
function upsertAdvisory(r,epss,kev,news,feedSource,advisoriesByCve){
 const cve=r.cve,refs=[...(r.references||[]),{url:r.url||('https://www.cve.org/CVERecord?id='+cve),name:'Primary vulnerability record',tags:[]}].filter((x,i,a)=>x.url&&a.findIndex(y=>y.url===x.url)===i),comps=(r.components&&r.components.length)?r.components:(kev?.product?[{vendor:kev.vendorProject||'',product:kev.product,name:kev.product,affected:'',fixed:''}]:[]);
 if(!comps.length){const cveRows=advisoriesByCve.get(String(cve||'').toUpperCase())||[];let prior=cveRows.find(a=>!a.component);if(!prior){prior={id:'FEED-'+cve,component:'',aliases:'',cve,scanStatus:'Pending',needsComponent:true,feedComponents:[]};db.advisories.push(prior);cveRows.push(prior);advisoriesByCve.set(String(cve||'').toUpperCase(),cveRows)}Object.assign(prior,{severity:r.severity||prior.severity,cvss:r.cvss!==''&&r.cvss!==undefined?r.cvss:prior.cvss,epss:epss??prior.epss,kev:kev?'Yes':prior.kev||'No',affected:prior.affected||'',fixed:prior.fixed||'',url:r.url||prior.url,source:feedSource||r.source||prior.source,description:r.description||prior.description,publishedDate:r.published||r.publishedDate||prior.publishedDate||'',lastModifiedDate:r.lastModified||r.lastModifiedDate||prior.lastModifiedDate||'',references:refs.length?refs:prior.references,feedComponents:r.components||prior.feedComponents||[],discoverySources:r.discoverySources||prior.discoverySources||[],lastEnrichedAt:new Date().toISOString(),lastSeenAt:new Date().toISOString(),lastUpdatedAt:new Date().toISOString()});return}
 for(const cp of comps){
  const component=String(cp.name||cp.product||'').trim();if(!component)continue;
  const cveRows=advisoriesByCve.get(String(cve||'').toUpperCase())||[];let existing=cveRows.find(a=>norm(a.component)===norm(component));
  const aliases=[cp.vendor?cp.vendor+' '+String(cp.product||component).replace(/_/g,' '):'',String(cp.product||'').replace(/_/g,' ')].filter(Boolean).filter((x,i,a)=>a.indexOf(x)===i&&norm(x)!==norm(component)).join(', ');
  if(!existing){existing={id:'FEED-'+cve+'-'+crypto.randomUUID().slice(0,8),component,aliases,cve,severity:r.severity,cvss:r.cvss,epss:epss??'',kev:kev?'Yes':'No',affected:cp.affected||'',fixed:cp.fixed||'',url:r.url,source:feedSource||r.source,description:r.description,publishedDate:r.published||r.publishedDate||'',lastModifiedDate:r.lastModified||r.lastModifiedDate||'',references:refs,scanStatus:'Pending',needsComponent:false,discoverySources:r.discoverySources||[feedSource||r.source].filter(Boolean)};db.advisories.push(existing);cveRows.push(existing);advisoriesByCve.set(String(cve||'').toUpperCase(),cveRows)}
  else{if(r.cvss!==''&&r.cvss!==undefined)existing.cvss=r.cvss;if(r.severity)existing.severity=r.severity;if(epss!==undefined)existing.epss=epss;if(kev)existing.kev='Yes';if(cp.affected!==undefined&&cp.affected!=='')existing.affected=cp.affected;if(cp.fixed!==undefined&&cp.fixed!=='')existing.fixed=cp.fixed;if(aliases)existing.aliases=[...new Set([...(existing.aliases||'').split(',').map(x=>x.trim()).filter(Boolean),...aliases.split(',').filter(Boolean)])].join(', ');existing.description=r.description||existing.description;if(r.published||r.publishedDate)existing.publishedDate=r.published||r.publishedDate;if(r.lastModified||r.lastModifiedDate)existing.lastModifiedDate=r.lastModified||r.lastModifiedDate;existing.references=refs.length?refs:existing.references;existing.url=r.url||existing.url;existing.source=[...new Set([...(existing.source||'').split(', '),feedSource||r.source].filter(Boolean))].join(', ');existing.discoverySources=[...new Set([...(existing.discoverySources||[]),...(r.discoverySources||[]),feedSource||r.source].filter(Boolean))]}
  existing.newsSources=[...new Set([...(existing.newsSources||[]),...(news||[]).map(x=>x.source)])];existing.lastSeenAt=new Date().toISOString();existing.lastUpdatedAt=new Date().toISOString();
 }
}
function queueFeedImpactScan(){if(settings.autoPromote===false)return {scanned:0,scanQueued:false,scanJobId:null};const pending=db.advisories.filter(a=>String(a.id||'').startsWith('FEED-')&&a.scanStatus!=='Scanned'&&!a.needsComponent).length;if(settings.autoScan===false)return {scanned:pending,scanQueued:false,scanJobId:null};const job=queueImpactScan({source:'feed-refresh'});if(!job||!job.jobId)throw Error('The impact scan could not be queued after feed refresh.');return {scanned:0,scanQueued:true,scanJobId:job.jobId}}

function certInAdvisoryRows(html,base,kind='CIVN'){
 const out=[],seen=new Set(),re=/<a\b([^>]*?)href=["']([^"']+)["']([^>]*)>([\s\S]*?)<\/a>/gi;let m;
 while((m=re.exec(html))){
  const href=(m[2]||'').replace(/&amp;/g,'&'),anchorText=cleanXml(m[4]),near=html.slice(Math.max(0,m.index-900),Math.min(html.length,m.index+1800));
  const all=anchorText+' '+href+' '+near;
  const idMatch=all.match(/\b(CIVN|CIAD)-\d{4}-\d{4,6}\b/i);if(!idMatch)continue;
  const id=idMatch[0].toUpperCase();if(seen.has(id))continue;seen.add(id);
  let url;try{url=new URL(href,base).href}catch{continue}
  if(!/VLCODE=/i.test(url)){const code=id;url=new URL(`?VLCODE=${code}&pageid=${code.startsWith('CIVN')?'PUBVLNOTES01':'PUBVLNOTES02'}`,base).href}
  const nextAnchor=html.indexOf('<a',m.index+m[0].length),afterEnd=nextAnchor>m.index?nextAnchor:Math.min(html.length,m.index+m[0].length+900);
  const date=(cleanXml(html.slice(m.index,afterEnd)).match(/\b(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+\d{4}\b|\b\d{1,2}\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}\b|\b\d{1,2}[\/.-]\d{1,2}[\/.-]\d{4}\b/i)||[])[0]||'';
  const after=cleanXml(html.slice(m.index+m[0].length,afterEnd));
  let title=anchorText.replace(/CERT-In\s+(?:Vulnerability Note|Advisory)\s*/i,'').replace(id,'').trim();
  if(!title||title.length<8||/^(?:CIVN|CIAD)/i.test(title)){
   title=after.replace(/^\s*\(?\s*(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+\d{4}\s*\)?\s*/i,'').replace(/CERT-In\s+(?:Vulnerability Note|Advisory)\s*/ig,'').replace(/\b(?:CIVN|CIAD)-\d{4}-\d{4,6}\b/ig,'').trim().slice(0,240);
  }
  out.push({id,title:title||id,url,publishedAt:date,source:'CERT-In'});
 }
 return out;
}


function certInPlainText(html){
 return String(html||'').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi,' ')
 .replace(/<(br|\/p|\/div|\/li|\/tr|\/h[1-6]|\/td|\/th)\b[^>]*>/gi,'\n').replace(/<[^>]+>/g,' ')
 .replace(/&nbsp;|&#160;/gi,' ').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'")
 .replace(/[ \t]+/g,' ').replace(/\n\s*/g,'\n').trim();
}
function parseCertInDetail(html,row){
 const text=certInPlainText(html);
 const section=(start,end)=>{const re=new RegExp(start+'\\s*:?\\s*([\\s\\S]*?)'+(end?'(?='+end+'|$)':'$'),'i');return (text.match(re)||[])[1]?.trim()||''};
 const published=(text.match(/Original Issue Date\s*:\s*([^\n]+)/i)||[])[1]?.trim()||row.publishedAt||'';
 const severityText=(text.match(/Severity Rating\s*:\s*([^\n]+)/i)||[])[1]?.trim()||'';
 let software=section('Software Affected','Overview|Target Audience|Risk Assessment|Impact Assessment|Description|Solution|References');
 let lines=software.split(/\n|•/).map(x=>x.replace(/^[\s\-*]+/,'').trim()).filter(x=>x.length>4);
 if(!lines.length&&software)lines=[software];
 const components=lines.map(line=>{
  const m=line.match(/^(.+?)\s+(?:versions?\s+)?(?:prior to|before|up to and including|up to|through|from)\s+(.+)$/i);
  const name=(m?m[1]:line).replace(/\s+versions?$/i,'').replace(/[.;,]+$/,'').trim();
  let affected=line;
  const range=line.match(/\b(prior to|before|up to and including|up to|through|from)\s+v?([0-9][0-9A-Za-z.+_-]*)/i);
  if(range){const op=/prior to|before/i.test(range[1])?'<':/from/i.test(range[1])?'>=':'<=';affected=op+range[2]}
  const parts=name.split(/\s+/),vendor=parts.length>1?parts[0]:'',product=parts.length>1?parts.slice(1).join(' '):name;
  return {name,product,vendor,affected,fixed:'',affectedText:line};
 }).filter(x=>x.name&&x.name.length>2);
 const overview=section('Overview','Target Audience|Risk Assessment|Impact Assessment|Description|Solution|References');
 const description=section('Description','Solution|Workaround|References|Disclaimer|For Further Information');
 const solution=section('Solution','References|Disclaimer|For Further Information');
 const references=[...html.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)].map(m=>{try{return {url:new URL(m[1].replace(/&amp;/g,'&'),row.url).href,name:cleanXml(m[2]),tags:[]}}catch{return null}}).filter(x=>x&&/^https?:/i.test(x.url));
 return {published,severity:severityText,components,overview,description,solution,references,text};
}
async function runWebsiteParser(source,log){
 const headers={'user-agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36','accept':'text/html,application/xhtml+xml'};
 const currentYear=new Date().getFullYear(),years=[currentYear,currentYear-1];
 const endpoints=source.parser?.toLowerCase().includes('cert')
  ?[...years.map(y=>({kind:'CIVN',url:`https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02&year=${y}`})),...years.map(y=>({kind:'CIAD',url:`https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year=${y}`})),{kind:'CIVN',url:'https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST'},{kind:'CIAD',url:'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST'}]
  :[{kind:'CIVN',url:source.listingUrl||source.url}];
 const rows=[],errors=[];
 let nextEndpoint=0,completedEndpoints=0;
 const endpointWorker=async()=>{
  while(true){
   const index=nextEndpoint++;
   if(index>=endpoints.length)return;
   const ep=endpoints[index];
   setFeedRefreshPhase(`Fetching ${source.name} listing ${index+1}/${endpoints.length} (${ep.kind})`);
   try{
    const response=await fetch(ep.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)});
    if(!response.ok)throw Error(`HTTP ${response.status}`);
    const page=await response.text(),found=certInAdvisoryRows(page,ep.url,ep.kind);
    rows.push(...found);
    log.push(`${source.name} ${ep.kind}: ${found.length} listings (${ep.url})`);
   }catch(error){errors.push(`${ep.kind}: ${error.message}`)}
   completedEndpoints++;
   setFeedRefreshPhase(`Fetched ${source.name} listings: ${completedEndpoints}/${endpoints.length}`);
  }
 };
 await Promise.all(Array.from({length:Math.min(4,endpoints.length)},()=>endpointWorker()));
 const dedup=new Map();for(const row of rows)if(!dedup.has(row.id))dedup.set(row.id,row);
 const detailRows=[...dedup.values()],detailResults=new Array(detailRows.length);
 // Fetch detail pages with bounded concurrency; serial 30-second requests made
 // large CERT-In listings keep the full threat-feed refresh busy for too long.
 let nextDetail=0,completedDetails=0;
 const detailWorker=async()=>{
  while(true){
   const index=nextDetail++;
   if(index>=detailRows.length)return;
   const row=detailRows[index];
   try{const response=await fetch(row.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)});if(!response.ok)throw Error(`HTTP ${response.status}`);detailResults[index]=await response.text()}
   catch(error){detailResults[index]=null;log.push(`${row.id} detail page ERROR: ${error.message}`)}
   completedDetails++;
   setFeedRefreshPhase(`Fetching ${source.name} details: ${completedDetails}/${detailRows.length}`);
  }
 };
 await Promise.all(Array.from({length:Math.min(8,detailRows.length)},()=>detailWorker()));
 let count=0,updated=0,componentCount=0,failedDetails=detailResults.filter(value=>value===null).length;
 for(let rowIndex=0;rowIndex<detailRows.length;rowIndex++){
  const row=detailRows[rowIndex];
  let detail=detailResults[rowIndex]||'';
 if(!detail){let old=db.advisories.find(a=>(a.advisoryId||a.id)===row.id);if(!old){old={id:row.id,advisoryId:row.id,cve:'',component:'',severity:'',cvss:'',description:row.title,publishedDate:row.publishedAt||'',affected:'',fixed:'',url:row.url,references:[{url:row.url,name:'CERT-In detail page',tags:[]}],source:source.name,needsComponent:true,scanStatus:'Pending'};db.advisories.push(old);count++}else{old.source=source.name;old.url=row.url;old.publishedDate=row.publishedAt||old.publishedDate;updated++}continue}
  const parsed=parseCertInDetail(detail,row),cves=cvesIn(row.title+' '+parsed.text),pdfs=[...detail.matchAll(/href=["']([^"']+\.pdf(?:\?[^"']*)?)["']/gi)].map(m=>{try{return {url:new URL(m[1],row.url).href,name:'CERT-In PDF advisory',tags:['PDF']}}catch{return null}}).filter(Boolean);
  const refs=[{url:row.url,name:'CERT-In detail page',tags:[]},...pdfs,...parsed.references].filter((x,i,a)=>x.url&&a.findIndex(y=>y.url===x.url)===i);
  const comps=parsed.components.length?parsed.components:[{name:'',product:'',vendor:'',affected:''}];
  if(parsed.components.length)db.advisories=db.advisories.filter(a=>!((a.advisoryId||a.id)===row.id&&!a.component));
  for(const cp of comps){
   const component=cp.name||'',old=db.advisories.find(a=>(a.advisoryId||a.id)===row.id&&norm(a.component||'')===norm(component));
   const rec={id:old?.id||(component?`${row.id}::${norm(component).replace(/\s+/g,'-')}`:row.id),advisoryId:row.id,cve:cves[0]||old?.cve||'',component,aliases:cp.product&&norm(cp.product)!==norm(component)?cp.product:'',severity:parsed.severity||old?.severity||'',cvss:old?.cvss??'',description:[row.title,parsed.overview,parsed.description,parsed.solution].filter(Boolean).join('\n\n'),publishedDate:parsed.published||row.publishedAt||'',affected:cp.affected||'',fixed:cp.fixed||'',url:row.url,references:refs,source:source.name,needsComponent:!component,scanStatus:old?.scanStatus||'Pending',sourceDetails:{listingUrl:source.url,pdfUrl:pdfs[0]?.url||'',softwareAffected:parsed.components.map(x=>x.name),affectedText:cp.affectedText||''}};
   if(old){Object.assign(old,rec);updated++}else{db.advisories.push(rec);count++}if(component)componentCount++;
  }
 }
 if(!rows.length&&errors.length)throw Error(errors.join(' | '));
 log.push(`${source.name}: ${dedup.size} unique entries; ${count} new; ${updated} enriched/updated; ${componentCount} components; ${failedDetails} detail failures`);
 markSource(source.id||'certin','Successful','',dedup.size);
 return count;
}
function storeThreatNewsArticles(sourceName, items) {
 db.threatIntelligenceArticles = Array.isArray(db.threatIntelligenceArticles) ? db.threatIntelligenceArticles : [];
 const now = Date.now(), cutoff = now - 90 * 86400000;
 let added = 0, updated = 0;
 for (const item of items || []) {
  const title = String(item.title || '').trim().slice(0, 500);
  const url = String(item.link || '').trim();
  if (!title || !/^https?:\/\//i.test(url)) continue;
  const publishedMs = Number(item.date) || 0;
  if (publishedMs && publishedMs < cutoff) continue;
  const key = url.split('#')[0].slice(0, 2000);
  const existing = db.threatIntelligenceArticles.find(row => row.articleKey === key);
  const record = {
   id: existing?.id || crypto.randomUUID(), articleKey: key,
   source: String(sourceName || 'RSS source').slice(0, 100), title,
   summary: String(item.text || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 5000),
   url, publishedAt: publishedMs ? new Date(publishedMs).toISOString() : (existing?.publishedAt || ''),
   ...extractThreatArticleIndicators({title, text: item.text || ''}, cvesIn),
   updatedAt: new Date(now).toISOString(), readBy: existing?.readBy || []
  };
  if (existing) { Object.assign(existing, record); updated++; }
  else { db.threatIntelligenceArticles.unshift(record); added++; }
 }
 db.threatIntelligenceArticles = db.threatIntelligenceArticles
  .filter(row => !row.publishedAt || Date.parse(row.publishedAt) >= cutoff)
  .sort((a,b) => Date.parse(b.publishedAt || b.updatedAt || 0) - Date.parse(a.publishedAt || a.updatedAt || 0))
  .slice(0, 3000);
 return { added, updated };
}
async function runAllFeeds(forceSources=false){const runStartedAt=Date.now(),log=[],previousSuccessfulFeedRun=Date.parse(settings.lastFeedRun||''),lookbackSince=Date.now()-Math.max(1,Number(settings.lookbackDays)||30)*86400000,since=Number.isFinite(previousSuccessfulFeedRun)&&previousSuccessfulFeedRun>0?Math.max(0,previousSuccessfulFeedRun-10*60*1000):lookbackSince,sinceDate=new Date(since).toISOString().slice(0,10),candidates=new Set(),candidateSources=new Map(),kevMap=new Map(),kevCatalogIds=new Set(),knownKevCves=new Set((db.advisories||[]).filter(row=>String(row.kev||'').toLowerCase()==='yes').map(row=>String(row.cve||'').toUpperCase())),newsMap=new Map();let nvdRecords=new Map(),nextCveDeltaTimestamp=0;const addCandidate=(id,source)=>{if(!id)return;candidates.add(id);const a=candidateSources.get(id)||[];if(source&&!a.includes(source))a.push(source);candidateSources.set(id,a)};let added=0,updated=0;
 setFeedRefreshPhase('Fetching CISA KEV');if(settings.useKev!==false && settings.sourceEnabled?.cisaKev!==false){try{const j=await fetchJson(URLS.kev);for(const v of j.vulnerabilities||[]){const id=String(v.cveID||'').toUpperCase(),addedAt=String(v.dateAdded||'').slice(0,10);if(id){kevCatalogIds.add(id);if(!knownKevCves.has(id)&&(!addedAt||addedAt>=sinceDate)){kevMap.set(id,v);addCandidate(id,'CISA KEV')}}}log.push('CISA KEV: '+kevMap.size+' CVEs');markSource('cisaKev','Successful','',kevMap.size)}catch(e){log.push('CISA KEV ERROR: '+e.message);markSource('cisaKev','Failed',e.message,0)}}
 setFeedRefreshPhase('Fetching CVE Program updates');if(settings.sourceEnabled?.cveProgram!==false)try{let cveProgramCount=0;const d=await fetchJson(URLS.cveDelta);for(const x of d.new||[])if(x.cveId){addCandidate(x.cveId.toUpperCase(),'CVE Program');cveProgramCount++}let last=read(path.join(DATA,'feed-state.json'),{}).lastDelta||0;const dt=Date.parse(d.fetchTime||'');if(!last||!dt||dt-last>75*60000){const dl=await fetchJson(URLS.cveDeltaLog);for(const batch of dl||[]){const t=Date.parse(batch.fetchTime||'');if(t>=Math.max(since,last-60000))for(const x of batch.new||[])if(x.cveId){addCandidate(x.cveId.toUpperCase(),'CVE Program');cveProgramCount++}}}if(dt)nextCveDeltaTimestamp=dt;log.push('CVE Program delta: '+cveProgramCount+' new/updated CVE IDs');markSource('cveProgram','Successful','',cveProgramCount)}catch(e){log.push('CVE Program ERROR: '+e.message);markSource('cveProgram','Failed',e.message,0)}
 // NVD uses an initial publication lookback, then only records modified since its last successful refresh.
 setFeedRefreshPhase('Fetching NVD published vulnerabilities');if(settings.sourceEnabled?.nvd!==false){try{const previousNvdRefresh=Date.parse(settings.nvdLastSuccessfulRefreshAt||'');nvdRecords=await fetchNvdPublishedCandidates(since,log,{lastModifiedSince:Number.isFinite(previousNvdRefresh)?previousNvdRefresh:0});settings.nvdLastSuccessfulRefreshAt=new Date().toISOString();for(const id of nvdRecords.keys())addCandidate(id,'NIST NVD');log.push(`NVD discovery complete: ${nvdRecords.size} new or modified CVEs added to candidate set`);markSource('nvd','Successful','',nvdRecords.size)}catch(e){log.push('NVD discovery ERROR: '+e.message);markSource('nvd','Failed',e.message,0)}}
 setFeedRefreshPhase('Fetching ENISA EUVD vulnerabilities');let euvdSet=new Set();if(settings.useEuvd!==false && settings.sourceEnabled?.euvd!==false){try{const data=await fetchJson(URLS.euvd+'criticalvulnerabilities');for(const id of parseEuvdIds(data)){euvdSet.add(id);const known=(db.advisories||[]).some(row=>String(row.cve||'').toUpperCase()===id&&String(row.euvd||'').toLowerCase()==='yes');if(!known)addCandidate(id,'ENISA EUVD')}log.push('ENISA EUVD critical vulnerabilities: '+euvdSet.size+' CVE IDs');markSource('euvd','Successful','',euvdSet.size)}catch(e){log.push('ENISA EUVD ERROR: '+e.message);markSource('euvd','Failed',e.message,0)}}
 const enabledRssFeeds=(settings.rssFeeds||[]).filter(feed=>feed.enabled);let rssCursor=0,rssCompleted=0;const rssWorker=async()=>{while(true){const index=rssCursor++;if(index>=enabledRssFeeds.length)return;const feed=enabledRssFeeds[index];setFeedRefreshPhase(`Fetching RSS feed ${index+1}/${enabledRssFeeds.length}: ${feed.name||feed.url}`);try{const resp=await fetch(feed.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1','accept':'application/rss+xml, application/atom+xml, application/xml, text/xml'},signal:AbortSignal.timeout(30000)});if(!resp.ok)throw Error('HTTP '+resp.status);const xml=await resp.text(),items=feedItems(xml);const newsStored=storeThreatNewsArticles(feed.name||new URL(feed.url).hostname,items);let count=0;for(const it of items){if(it.date&&it.date<since)continue;const ids=cvesIn(it.title+' '+it.text);for(const id of ids){addCandidate(id,feed.name||new URL(feed.url).hostname);let a=newsMap.get(id)||[];a.push({source:feed.name||new URL(feed.url).hostname,title:it.title,url:it.link});newsMap.set(id,a);count++}}feed.lastChecked=new Date().toISOString();feed.lastStatus='Successful';feed.lastError='';feed.lastRecords=count;log.push((feed.name||feed.url)+': '+count+' CVE mentions; '+newsStored.added+' new news articles')}catch(e){feed.lastChecked=new Date().toISOString();feed.lastStatus='Failed';feed.lastError=e.message;log.push((feed.name||feed.url)+' ERROR: '+e.message)}rssCompleted++;setFeedRefreshPhase(`Fetched RSS feeds: ${rssCompleted}/${enabledRssFeeds.length}`)}};await Promise.all(Array.from({length:Math.min(4,enabledRssFeeds.length)},()=>rssWorker()));

 const enabledCustomSources=(settings.customSources||[]).filter(source=>source.enabled!==false&&(forceSources||!Date.parse(source.lastChecked||'')||Date.now()-Date.parse(source.lastChecked||'')>=(Number(source.intervalMinutes)||30)*60000));let customCursor=0,customCompleted=0;const customWorker=async()=>{while(true){const index=customCursor++;if(index>=enabledCustomSources.length)return;const source=enabledCustomSources[index];setFeedRefreshPhase(`Fetching custom source ${index+1}/${enabledCustomSources.length}: ${source.name||source.url} (${source.type||'unknown type'})`);try{
  if(source.type==='Website Monitoring'){const n=await runWebsiteParser(source,log);added+=n}
  else if(source.type==='API / JSON'){const data=await fetchJson(source.url);const arr=Array.isArray(data)?data:(data.advisories||data.items||data.vulnerabilities||[]);let n=0;for(const x of arr){const id=String(x.id||x.advisoryId||x.cve||'').toUpperCase();if(!id||db.advisories.some(a=>String(a.id||a.cve||'').toUpperCase()===id))continue;db.advisories.push({id,cve:cvesIn(id)[0]||'',component:x.component||'',severity:x.severity||'',cvss:x.cvss||x.cvssScore||'',description:x.title||x.description||'',affected:x.affected||x.affectedVersions||'',fixed:x.fixed||x.fixedVersion||'',url:x.url||x.link||source.url,references:x.references||[x.url||x.link||source.url],source:source.name,needsComponent:!x.component,scanStatus:'Pending'});n++}added+=n;log.push(`${source.name}: ${arr.length} records, ${n} new advisories`)}
  else if(source.type==='RSS / Atom'){const rr=await fetch(source.url,{headers:{'user-agent':'ThreatAdvisoryManagement/3.0'},signal:AbortSignal.timeout(30000)});if(!rr.ok)throw Error('HTTP '+rr.status);const its=feedItems(await rr.text());const newsStored=storeThreatNewsArticles(source.name,its);for(const it of its){if(it.date&&it.date<since)continue;const idsIn=cvesIn(it.title+' '+it.text);for(const cv of idsIn){addCandidate(cv,source.name);let ar=newsMap.get(cv)||[];ar.push({source:source.name,title:it.title,url:it.link});newsMap.set(cv,ar)}}log.push(`${source.name}: ${its.length} feed entries; ${newsStored.added} new news articles`)}
 source.lastChecked=new Date().toISOString();source.lastStatus='Successful';source.lastError='';
 }catch(e){source.lastChecked=new Date().toISOString();source.lastStatus='Failed';source.lastError=e.message;log.push(`${source.name} ERROR: ${e.message}`)}customCompleted++;setFeedRefreshPhase(`Fetched custom sources: ${customCompleted}/${enabledCustomSources.length}`)}};await Promise.all(Array.from({length:Math.min(4,enabledCustomSources.length)},()=>customWorker()));

 setFeedRefreshPhase('Preparing CVE enrichment');
 saveSettings();
 const ids=[...candidates].filter(id=>/^CVE-\d{4}-\d{4,7}$/.test(id));let cveRecords=new Map(),fetchCveIds=[];
 // Index existing advisory rows once. A full-array filter for each candidate
 // made enrichment O(candidate CVEs x stored advisories) on large workspaces.
 const advisoriesByCve=new Map();
 for(const advisory of db.advisories){
  const key=String(advisory.cve||'').toUpperCase();
  if(!key)continue;
  const rows=advisoriesByCve.get(key)||[];
  rows.push(advisory);
  advisoriesByCve.set(key,rows);
 }
 let inspectedCves=0;
 for(const id of ids){
  inspectedCves++;
  if(inspectedCves===1||inspectedCves%100===0||inspectedCves===ids.length)setFeedRefreshPhase(`Preparing CVE enrichment: ${inspectedCves}/${ids.length}`);
  const rows=advisoriesByCve.get(id)||[];
  const changedInCveProgram=(candidateSources.get(id)||[]).includes('CVE Program');
  if(!rows.length||changedInCveProgram){fetchCveIds.push(id);continue}
  const componentRows=rows.filter(a=>a.component).map(a=>({vendor:'',product:a.component,name:a.component,affected:a.affected||'',fixed:a.fixed||''}));
  const cachedComponents=componentRows.length?componentRows:(rows.find(a=>Array.isArray(a.feedComponents)&&a.feedComponents.length)?.feedComponents||[]);
  const placeholder=rows.find(a=>!a.component);
  const lastEnriched=Date.parse(placeholder?.lastEnrichedAt||'');
  if(!cachedComponents.length&&(!lastEnriched||Date.now()-lastEnriched>7*86400000)){fetchCveIds.push(id);continue}
  const first=rows[0];
  cveRecords.set(id,{cve:id,components:cachedComponents,cvss:first.cvss??'',severity:first.severity||'',url:first.url||`https://www.cve.org/CVERecord?id=${id}`,description:first.description||'',published:first.publishedDate||'',lastModified:first.lastModifiedDate||'',references:first.references||[],source:first.source||'CVE Program'});
 }
 log.push(`CVE Program detail retrieval: ${fetchCveIds.length} new or stale records; ${ids.length-fetchCveIds.length} reused from local cache`);
 if(settings.sourceEnabled?.cveProgram!==false){for(let i=0;i<fetchCveIds.length;i+=30){const chunk=fetchCveIds.slice(i,i+30);setFeedRefreshPhase(`Fetching CVE Program details: ${Math.min(i+chunk.length,fetchCveIds.length)}/${fetchCveIds.length}`);const records=await Promise.all(chunk.map(async id=>[id,await getCveRecord(id,log)]));for(const [id,r] of records)if(r)cveRecords.set(id,r);setFeedRefreshPhase(`Fetched CVE Program details: ${Math.min(i+chunk.length,fetchCveIds.length)}/${fetchCveIds.length}`)}}else log.push('CVE Program detail enrichment skipped: disabled in source configuration');
 // NVD enrichment supplements missing CVE Program metrics/configurations; batches capped at 100.
 const missing=ids.filter(id=>!cveRecords.get(id)&&!nvdRecords.has(id));if(settings.sourceEnabled?.nvd!==false)log.push(`NVD enrichment: ${nvdRecords.size} full records available from paginated discovery; ${missing.length} CVE Program records have no NVD record in the selected publication window`);else log.push('NVD discovery/enrichment skipped: disabled in workbook-aligned configuration');
 setFeedRefreshPhase('Preparing EPSS lookups');
 let epssMap=new Map();if(settings.sourceEnabled?.epss!==false){for(const a of db.advisories){if(a.cve&&a.epss!==''&&a.epss!==undefined)epssMap.set(String(a.cve).toUpperCase(),Number(a.epss))}if(!ids.length)markSource('epss','Successful','No newly discovered CVEs; existing scores retained',epssMap.size);else{const batches=[];for(let i=0;i<ids.length;i+=25)batches.push({index:Math.floor(i/25)+1,ids:ids.slice(i,i+25)});let completed=0;const epssFailures=[];const worker=async()=>{while(batches.length){const batch=batches.shift();try{const payload=await fetchEpssBatch(batch.ids,'EPSS lookup '+Math.min(completed+batch.ids.length,ids.length)+' / '+ids.length);for(const x of payload.data||payload.results||[]){const cve=String(x.cve||'').toUpperCase(),score=Number(x.epss);if(batch.ids.includes(cve)&&Number.isFinite(score)&&score>=0&&score<=1)epssMap.set(cve,score)}}catch(e){epssFailures.push(e.message);log.push('EPSS LOOKUP ERROR for batch '+batch.index+': '+e.message)}finally{completed+=batch.ids.length;setFeedRefreshPhase('EPSS lookup '+Math.min(completed,ids.length)+' / '+ids.length+' CVEs (4 workers)')}}};await Promise.all(Array.from({length:Math.min(4,batches.length)},()=>worker()));markSource('epss',epssFailures.length?'Failed':'Successful',epssFailures.length?epssFailures.join(' | '):'API lookup for newly discovered CVEs; use Refresh EPSS for full database synchronization',epssMap.size)}}else markSource('epss','Disabled','Disabled in source configuration',0);
 let processedCves=0;
 for(const id of ids){processedCves++;if(processedCves===1||processedCves%100===0||processedCves===ids.length)setFeedRefreshPhase(`Applying vulnerability intelligence: ${processedCves}/${ids.length}`);const kev=kevMap.get(id),news=newsMap.get(id)||[],euvd=euvdSet.has(id);let r=cveRecords.get(id)||nvdRecords.get(id);const nr=nvdRecords.get(id);if(r&&nr){if((r.cvss===''||r.cvss===undefined)&&nr.cvss!=='')r.cvss=nr.cvss;if(!r.components.length&&nr.components.length)r.components=nr.components;if(!r.description)r.description=nr.description}if(!r){const existing=(advisoriesByCve.get(id)||[])[0];if(existing)r={cve:id,components:existing.feedComponents||[],cvss:existing.cvss,severity:existing.severity,url:existing.url,description:existing.description,published:existing.publishedDate};else if(kev)r={cve:id,components:kev.product?[{vendor:kev.vendorProject||'',product:kev.product,name:kev.product,affected:'',fixed:''}]:[],cvss:'',severity:'',url:kev.notes||('https://www.cisa.gov/known-exploited-vulnerabilities-catalog'),description:kev.shortDescription||kev.notes||'Known exploited vulnerability',published:kev.dateAdded||'',references:[{url:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',name:'CISA KEV',tags:[]}]};else continue}
 const dec=trackRecord(r,!!kev,euvd);const rec=normalizeRecord(r);rec.priority=priorityFor({...rec,kev:kev?'Yes':'No',epss:epssMap.get(id)??''});rec.exploitationSignal=exploitationSignal({...rec,kev:kev?'Yes':'No',epss:epssMap.get(id)??''});rec.priorityReason=dec.why;rec.priorityWatch=dec.watch;rec.kev=kev?'Yes':'No';rec.euvd=euvd?'Yes':'No';rec.discoverySources=[...new Set([...(candidateSources.get(id)||[]),rec.source,...news.map(x=>x.source),...(kev?['CISA KEV']:[]),...(euvd?['ENISA EUVD']:[])].filter(Boolean))];const old=(advisoriesByCve.get(id)||[]).length>0;if(old)updated++;else added++;upsertAdvisory(rec,epssMap.get(id),kev,news,rec.source,advisoriesByCve)}
 const enabledCoreSources=[
  ['cisaKev',settings.useKev!==false&&settings.sourceEnabled?.cisaKev!==false],
  ['cveProgram',settings.sourceEnabled?.cveProgram!==false],
  ['nvd',settings.sourceEnabled?.nvd!==false],
  ['euvd',settings.useEuvd!==false&&settings.sourceEnabled?.euvd!==false]
 ].filter(([,enabled])=>enabled).map(([id])=>id);
 const successfulCoreSources=enabledCoreSources.filter(id=>{
  const meta=settings.sourceMeta?.[id]||{};
  return meta.lastStatus==='Successful'&&Date.parse(meta.lastChecked||'')>=runStartedAt;
 });
 if(successfulCoreSources.includes('cisaKev')){
  for(const advisory of db.advisories||[]){
   const cve=String(advisory.cve||'').trim().toUpperCase();
   if(cve)advisory.kev=kevCatalogIds.has(cve)?'Yes':'No';
  }
 }
 setFeedRefreshPhase('Reconciling advisory retention');
 const retention=reconcileAdvisoryRetention({
  db,
  enabledSources:enabledCoreSources,
  successfulSources:successfulCoreSources,
  kevIds:kevCatalogIds,
  euvdIds:euvdSet,
  retentionDays:settings.lookbackDays,
  now:Date.now()
 });
 if(retention.removedAdvisories){
  log.push('Retention cleanup: '+retention.removedAdvisories+' stale advisory record(s) and '+retention.removedResults+' related impact result(s) removed; inventory was preserved.');
 }
 if(retention.skipped&&enabledCoreSources.length){
  log.push('Retention cleanup skipped: at least one enabled core feed did not complete successfully. Existing advisory data was retained.');
 }
 setFeedRefreshPhase('Queueing inventory impact analysis');
 db.feedLog.unshift({source:'Integrated feed refresh',time:new Date().toISOString(),added,updated,removed:retention.removedAdvisories||0,candidates:ids.length,log});db.feedLog=db.feedLog.slice(0,100);saveSettings();saveDb();const impactScan=queueFeedImpactScan();setFeedRefreshPhase('Persisting feed results to PostgreSQL');await flushPersistence();setFeedRefreshPhase('Threat feed collection complete');const failedCoreSources=enabledCoreSources.filter(id=>!successfulCoreSources.includes(id));if(failedCoreSources.length){const detail=failedCoreSources.map(id=>id+': '+(settings.sourceMeta?.[id]?.lastError||'source did not complete successfully')).join('; ');throw Error('Threat-feed collection incomplete. Failed enabled core source(s): '+detail+'. Successfully collected data was saved; existing inventory was preserved.')}if(nextCveDeltaTimestamp)write(path.join(DATA,'feed-state.json'),{lastDelta:nextCveDeltaTimestamp});return {ok:true,candidates:ids.length,added,updated,removed:retention.removedAdvisories||0,removedResults:retention.removedResults||0,scanned:impactScan.scanned,scanQueued:impactScan.scanQueued,scanJobId:impactScan.scanJobId,log,completedAt:db.updatedAt}}

  return {
    URLS,
    syncEpssScores,
    markSource,
    cveRawUrl,
    getCveRecord,
    enrichFromNvd,
    fetchNvdPublishedCandidates,
    fetchJsonWithHeaders,
    isMajorComponent,
    trackRecord,
    upsertAdvisory,
    promoteAndScan: queueFeedImpactScan,
    queueFeedImpactScan,
    certInAdvisoryRows,
    certInPlainText,
    parseCertInDetail,
    runWebsiteParser,
    runAllFeeds
  };
}

module.exports = { createFeedIngestionService, reconcileAdvisoryRetention };
