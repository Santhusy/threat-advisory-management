'use strict';
const fs=require('node:fs');
const vm=require('node:vm');

function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Feed refresh hardening failed: '+label);
 return source.replace(before,after);
}
function replaceOrVerify(source,before,after,label){
 if(source.includes(after))return source;
 return replaceOnce(source,before,after,label);
}

// Replace the full FIRST EPSS archive import with small batched lookups for CVEs actually tracked here.
{
 const file='server.js';
 let server=fs.readFileSync(file,'utf8');
 if(!server.includes('epss-local-batch-lookup-v1')){
  const start=server.indexOf('async function syncEpssScores(force=true){');
  const end=server.indexOf('\nfunction saveSettings(){write(SETTINGS,settings)}',start);
  if(start<0||end<0)throw new Error('Could not locate FIRST EPSS synchronization function');
  const replacement=[
   '/* epss-local-batch-lookup-v1 */',
   'async function syncEpssScores(force=true){',
   " if(settings.sourceEnabled?.epss===false)throw Error('FIRST EPSS is disabled in Source Catalog. Enable it before refreshing.');",
   " const last=Date.parse(settings.epssLastSync||'');",
   " if(!force&&last&&Date.now()-last<20*60*60*1000)return {skipped:true,reason:'A successful EPSS synchronization was completed within the last 20 hours.',updated:0,scoreDate:settings.epssScoreDate||null};",
   " const cves=Array.from(new Set([...(db.advisories||[]),...(db.results||[])].map(x=>String(x.cve||'').trim().toUpperCase()).filter(x=>/^CVE-\\d{4}-\\d{4,7}$/.test(x))));",
   " if(!cves.length)return {skipped:true,reason:'No tracked CVEs are available for EPSS lookup.',updated:0,scoreDate:settings.epssScoreDate||null};",
   " const scoreMap=new Map();let scoreDate='';",
   " for(let offset=0;offset<cves.length;offset+=70){",
   "  const batch=cves.slice(offset,offset+70),url=URLS.epss+'?cve='+encodeURIComponent(batch.join(','));",
   "  const response=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryManagement/5.0','accept':'application/json'},signal:AbortSignal.timeout(30000)});",
   "  if(!response.ok)throw Error('FIRST EPSS API returned HTTP '+response.status);",
   "  const payload=await response.json();",
   "  if(payload.status&&String(payload.status).toLowerCase()!=='ok')throw Error('FIRST EPSS API returned status '+payload.status);",
   "  const rows=Array.isArray(payload.data)?payload.data:(Array.isArray(payload.results)?payload.results:[]);",
   "  for(const row of rows){",
   "   const cve=String(row.cve||'').trim().toUpperCase(),epss=Number(row.epss),percentile=Number(row.percentile);",
   "   if(!batch.includes(cve)||row.epss===undefined||row.epss===null||row.epss===''||row.percentile===undefined||row.percentile===null||row.percentile===''||!Number.isFinite(epss)||epss<0||epss>1||!Number.isFinite(percentile)||percentile<0||percentile>1)continue;",
   "   scoreMap.set(cve,{epss,percentile});if(!scoreDate&&row.date)scoreDate=String(row.date).slice(0,10);",
   "  }",
   "  if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('FIRST EPSS: '+Math.min(offset+batch.length,cves.length)+' / '+cves.length+' tracked CVEs checked');",
   " }",
   " let updatedAdvisories=0,updatedResults=0;const localCves=new Set();",
   " for(const a of db.advisories||[]){const id=String(a.cve||'').toUpperCase(),score=scoreMap.get(id);if(!score)continue;localCves.add(id);Object.assign(a,{epss:score.epss,epssPercentile:score.percentile,epssDate:scoreDate||new Date().toISOString().slice(0,10),epssSource:'FIRST EPSS',epssUpdatedAt:new Date().toISOString()});updatedAdvisories++;}",
   " for(const r of db.results||[]){const id=String(r.cve||'').toUpperCase(),score=scoreMap.get(id);if(!score)continue;Object.assign(r,{epss:score.epss,epssPercentile:score.percentile,epssDate:scoreDate||new Date().toISOString().slice(0,10)});r.priority=priorityFor(r);updatedResults++;}",
   " const completedAt=new Date().toISOString();settings.epssLastSync=completedAt;settings.epssNextSync=new Date(Date.now()+24*60*60*1000).toISOString();settings.epssScoreDate=scoreDate||completedAt.slice(0,10);settings.epssLastStatus='Successful';settings.epssLastError='';settings.epssScoresDownloaded=scoreMap.size;settings.epssAdvisoriesUpdated=updatedAdvisories;settings.epssResultsUpdated=updatedResults;",
   " saveSettings();saveDb();",
   " return {ok:true,scoreDate:settings.epssScoreDate,totalScores:scoreMap.size,matchedCves:localCves.size,updatedAdvisories,updatedResults};",
   "}"
  ].join('\n');
  server=server.slice(0,start)+replacement+server.slice(end);
 }

 // Add finite timeouts to built-in, NVD, RSS and CERT-In requests.
 const networkPatches=[
  ["async function fetchJson(url){const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.0','accept':'application/json'}});",
   "async function fetchJson(url){const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.0','accept':'application/json'},signal:AbortSignal.timeout(30000)});",
   'generic JSON source requests'],
  ["const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/3.5','accept':'application/json',...headers}});",
   "const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/3.5','accept':'application/json',...headers},signal:AbortSignal.timeout(30000)});",
   'NVD paged requests'],
  ["const resp=await fetch(feed.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1','accept':'application/rss+xml, application/atom+xml, application/xml, text/xml'}});",
   "const resp=await fetch(feed.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1','accept':'application/rss+xml, application/atom+xml, application/xml, text/xml'},signal:AbortSignal.timeout(30000)});",
   'configured RSS requests'],
  ["await fetch(ep.url,{headers,redirect:'follow'})",
   "await fetch(ep.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)})",
   'CERT-In listing requests'],
  ["await fetch(row.url,{headers,redirect:'follow'})",
   "await fetch(row.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)})",
   'CERT-In detail requests']
 ];
 for(const [before,after,label] of networkPatches)server=replaceOrVerify(server,before,after,label);

 // Keep the shared progress banner useful while providers and NVD pages are being processed.
 const phasePatches=[
  ["if(settings.useKev!==false","if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('Fetching CISA KEV');if(settings.useKev!==false","CISA KEV phase"],
  ["if(settings.sourceEnabled?.cveProgram!==false)","if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('Fetching CVE Program updates');if(settings.sourceEnabled?.cveProgram!==false)","CVE Program phase"],
  ["if(settings.sourceEnabled?.nvd!==false)","if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('Fetching NVD published vulnerabilities');if(settings.sourceEnabled?.nvd!==false)","NVD phase"],
  ["let euvdSet=new Set();if(settings.useEuvd!==false","if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('Fetching ENISA EUVD vulnerabilities');let euvdSet=new Set();if(settings.useEuvd!==false","EUVD phase"],
  ["for(const feed of settings.rssFeeds||[])","if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('Fetching configured RSS feeds');for(const feed of settings.rssFeeds||[])","RSS phase"],
  ["for(const source of settings.customSources||[])","if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('Fetching configured custom sources');for(const source of settings.customSources||[])","custom source phase"],
  ["startIndex+=items.length;page++;","startIndex+=items.length;page++;if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('NVD: '+Math.min(startIndex,total)+' / '+total+' records');","NVD page progress"]
 ];
 for(const [before,after,label] of phasePatches)server=replaceOrVerify(server,before,after,label);

 new vm.Script(server,{filename:'feed-refresh-hardened-server.js'});
 fs.writeFileSync(file,server);
}

// Make feed refresh visibly asynchronous. The browser remains usable while the server job runs.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('feed-refresh-nonblocking-ui-v1')){
  if(!html.includes('async function feedSafeApiRequest(path,body){'))throw new Error('Safe feed request helper is missing');
  const helper=[
   'window.waitForFeedRefresh=async function(onProgress){',
   " let state=await feedSafeApiRequest('/api/feeds/status'),attempts=0;",
   ' while(state.running&&attempts<900){',
   '  if(typeof onProgress===\\'function\\')onProgress(state);',
   '  await new Promise(resolve=>window.setTimeout(resolve,2000));',
   "  state=await feedSafeApiRequest('/api/feeds/status');attempts++;",
   ' }',
   " if(state.running)throw new Error('Feed refresh is still running after 30 minutes. It continues on the server; you can keep using other modules.');",
   " if(state.lastError)throw new Error('Feed refresh failed: '+state.lastError);",
   ' return state;',
   '};',
   '/* feed-refresh-wait-helper-v1 */'
  ].join('\n');
  if(!html.includes('</body>'))throw new Error('Could not locate the document body for feed wait helper');
  html=html.replace('</body>','<script id="feed-refresh-wait-helper-v1">'+helper+'</script></body>');
 }

 // Replace the Feeds page button flow. Polling uses the safe transport and yields between requests.
 const refreshStart=html.indexOf('async function refreshAllFeeds(){');
 const refreshEnd=html.indexOf('\nasync function loadEpssStatus()',refreshStart);
 if(refreshStart<0||refreshEnd<0)throw new Error('Could not locate Feeds page refresh handler');
 const refreshFunction=[
  'async function refreshAllFeeds(){',
  " const el=document.getElementById('feedMsg'),logHost=document.getElementById('feedLog');",
  " const button=Array.from(document.querySelectorAll('button')).find(x=>String(x.getAttribute('onclick')||'').includes('refreshAllFeeds()'));",
  " const originalText=button?button.textContent:'';",
  " if(button){button.disabled=true;button.textContent='Refreshing feeds…'}",
  " if(el)el.textContent='Starting enabled threat-feed refresh…';",
  ' try{',
  "  await feedSafeApiRequest('/api/feeds/refresh',{});",
  "  const completed=await window.waitForFeedRefresh(state=>{if(el)el.textContent='Refreshing: '+(state.phase||'Fetching enabled sources')+'. You can continue using other modules.'});",
  "  const result=completed.lastResult||{},candidateCount=Number(result.candidates)||0,added=Number(result.added)||0,updated=Number(result.updated)||0;",
  "  if(el)el.textContent='Refresh completed. Tracked candidates: '+candidateCount+'; new advisories: '+added+'; updated: '+updated+'.';",
  "  if(logHost)logHost.innerHTML=(result.log||[]).map(x=>'<div class=\"feedrow\">'+esc(x)+'</div>').join('');",
  "  try{await loadThreatSourceStatus();await reload()}catch(refreshError){console.warn('Feed refresh completed; page data reload skipped:',refreshError.message)}",
  "  if(window.showToast)window.showToast('Threat-feed refresh completed.','success');",
  " }catch(e){if(el)el.textContent='Feed refresh did not complete: '+e.message;if(window.showToast)window.showToast(e.message,'error')}",
  " finally{if(button){button.disabled=false;button.textContent=originalText}}",
  '}',
  '/* feed-refresh-nonblocking-ui-v1 */'
 ].join('\n');
 html=html.slice(0,refreshStart)+refreshFunction+html.slice(refreshEnd);

 // The Impact Scanner must wait for feed completion before scanning the refreshed advisory set.
 const scanMarker='/* impact-scan-fetch-feeds-first-v1 */';
 const markerAt=html.indexOf(scanMarker);
 const scanStart=markerAt>=0?html.lastIndexOf('async function scan(){',markerAt):-1;
 const scanEnd=markerAt>=0?markerAt+scanMarker.length:-1;
 if(scanStart<0||scanEnd<0)throw new Error('Could not locate Impact Scanner refresh function');
 const scanFunction=[
  'async function scan(){',
  ' if(!canEdit())return;',
  " const scanButton=Array.from(document.querySelectorAll('button')).find(x=>String(x.getAttribute('onclick')||'').includes('scan()'));",
  " const originalText=scanButton?scanButton.textContent:'';",
  " if(scanButton){scanButton.disabled=true;scanButton.textContent='Refreshing feeds…'}",
  ' try{',
  "  await feedSafeApiRequest('/api/feeds/refresh',{});",
  "  await window.waitForFeedRefresh(state=>{if(scanButton)scanButton.textContent=state.phase||'Refreshing feeds…'});",
  "  if(scanButton)scanButton.textContent='Running impact scan…';",
  "  await feedSafeApiRequest('/api/scan',{});await reload();page('results');",
  "  if(window.showToast)window.showToast('Latest threat feeds refreshed and the Impact Scanner completed.','success');",
  " }catch(e){alert('Feed refresh or impact scan failed: '+e.message)}",
  " finally{if(scanButton){scanButton.disabled=false;scanButton.textContent=originalText}}",
  '}',
  '/* feed-refresh-nonblocking-scan-v1 */'
 ].join('\n');
 html=html.slice(0,scanStart)+scanFunction+html.slice(scanEnd);

 // Ensure all remaining feed start/status requests use the session-safe transport.
 html=html.replaceAll("api('/api/feeds/refresh',{})","feedSafeApiRequest('/api/feeds/refresh',{})");
 html=html.replaceAll('api("/api/feeds/refresh",{})','feedSafeApiRequest("/api/feeds/refresh",{})');
 html=html.replaceAll("api('/api/feeds/status')","feedSafeApiRequest('/api/feeds/status')");
 html=html.replaceAll('api("/api/feeds/status")','feedSafeApiRequest("/api/feeds/status")');
 html=html.replaceAll('Full dataset synchronization · Every ','Tracked CVE score lookups · Every ');
 const scripts=html.split('<script').slice(1).map((part,index)=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
 scripts.forEach((code,index)=>new vm.Script(code,{filename:'feed-refresh-hardened-ui-'+index+'.js'}));
 fs.writeFileSync(file,html);
}

console.log('Applied tracked-CVE EPSS lookups, upstream timeouts, feed progress, non-blocking refresh UI and safe status polling.');
