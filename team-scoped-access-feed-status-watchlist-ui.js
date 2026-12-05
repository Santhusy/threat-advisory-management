'use strict';
const fs=require('node:fs');
const vm=require('node:vm');
function routeLine(source,marker,label){
 const start=source.indexOf(marker);
 if(start<0)throw new Error('Team/feed enhancement: missing '+label);
 const end=source.indexOf('\n',start);
 return {start,end:end<0?source.length:end,line:source.slice(start,end<0?source.length:end)};
}
function replaceRoute(source,marker,replacement,label){
 const found=routeLine(source,marker,label);
 return source.slice(0,found.start)+replacement+source.slice(found.end);
}
function replaceOnce(source,before,after,label){
 if(!source.includes(before))throw new Error('Team/feed enhancement: '+label);
 return source.replace(before,after);
}

// Enforce team-level visibility at the API layer.
{
 const file='server.js';
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('team-scoped-data-access-v1')){
  const stateAnchor='let feedTimer=null,feedRunBusy=false;';
  const helperLines=[
   '/* team-scoped-data-access-v1 */',
   "function isCrossTeamUser(user){return ['admin','superadmin'].includes(String(user?.role||'').toLowerCase())}",
   'function userTeamSet(user){return new Set((user?.teamIds||[]).map(x=>String(x)))}',
   'function teamScopedResults(user){if(isCrossTeamUser(user))return db.results||[];const allowed=userTeamSet(user);return (db.results||[]).filter(row=>allowed.has(String(row.teamId||\"\")))}',
   'function teamScopedDashboardData(user){',
   ' const elevated=isCrossTeamUser(user),allowed=userTeamSet(user),owns=row=>!!row&&allowed.has(String(row.teamId||\"\"));',
   ' const inventory=elevated?(db.inventory||[]):(db.inventory||[]).filter(owns);',
   ' const onPremInventory=elevated?(db.onPremInventory||[]):(db.onPremInventory||[]).filter(owns);',
   ' const results=teamScopedResults(user),resultIds=new Set(results.map(row=>String(row.id)));',
   ' const productIds=new Set(inventory.concat(onPremInventory).flatMap(row=>[row.productId,row.productMasterId].filter(Boolean).map(String)));',
   ' const productNames=new Set(inventory.concat(onPremInventory).map(row=>norm(row.product)).filter(Boolean));',
   ' const products=elevated?(db.products||[]):(db.products||[]).filter(row=>owns(row)||productIds.has(String(row.id||\"\"))||productNames.has(norm(row.name)));',
   ' const cves=new Set(results.map(row=>String(row.cve||row.advisoryId||\"\").trim().toUpperCase()).filter(Boolean));',
   ' const components=new Set(inventory.concat(onPremInventory).map(row=>norm(row.component)).filter(Boolean));',
   ' const advisories=elevated?(db.advisories||[]):(db.advisories||[]).filter(row=>{const cve=String(row.cve||row.advisoryId||row.id||\"\").trim().toUpperCase();return (cve&&cves.has(cve))||components.has(norm(row.component))});',
   ' const auditLog=elevated?(db.auditLog||[]):(db.auditLog||[]).filter(event=>owns(event)||resultIds.has(String(event.resultId||\"\")));',
   ' const notificationQueue=elevated?(db.notificationQueue||[]):(db.notificationQueue||[]).filter(item=>owns(item)||resultIds.has(String(item.resultId||\"\")));',
   ' const visibleTeams=elevated?teams:(teams||[]).filter(team=>allowed.has(String(team.id||\"\")));',
   ' const notifications=(assignedNotifications(user)||[]).filter(item=>elevated||owns(item)||resultIds.has(String(item.resultId||\"\")));',
   ' const remediationSummary={total:results.length,patched:results.filter(x=>x.status==="Verified Patched").length,patchApplied:results.filter(x=>x.status==="Patch Applied").length,validationPending:results.filter(x=>x.status==="Validation Pending").length,open:results.filter(x=>["Open","Acknowledged","In Progress"].includes(x.status||"Open")).length};',
   ' return {...db,inventory,onPremInventory,results,products,advisories,auditLog,notificationQueue,feedLog:elevated?(db.feedLog||[]):[],teams:visibleTeams,currentUser:cleanUser(user),notifications,notificationQueueCount:elevated?(db.notificationQueue||[]).filter(x=>x.status===\"Pending review\").length:notificationQueue.filter(x=>x.status===\"Pending review\").length,remediationSummary,priorityRules:settings.priorityRules};',
   '}',
   'function feedRefreshSnapshot(){return {...feedRefreshStatus,running:!!feedRunBusy,phase:feedRunBusy?(feedRefreshStatus.phase||\"Refreshing threat feeds\"):feedRefreshStatus.phase}}',
   'function beginFeedRefreshStatus(actor,phase){feedRefreshStatus={...feedRefreshStatus,running:true,startedAt:new Date().toISOString(),startedBy:actor?.displayName||actor?.username||String(actor||\"System\"),phase:phase||\"Refreshing threat feeds\",lastError:\"\"}}',
   'function setFeedRefreshPhase(phase){feedRefreshStatus={...feedRefreshStatus,phase:String(phase||\"Refreshing threat feeds\")}}',
   'function finishFeedRefreshStatus(error){feedRefreshStatus={...feedRefreshStatus,running:false,phase:error?\"Failed\":\"Completed\",lastCompletedAt:new Date().toISOString(),lastError:error?String(error.message||error):\"\"}}'
  ];
  const helpers=helperLines.join('\n');
  src=replaceOnce(src,stateAnchor,stateAnchor+"\nlet feedRefreshStatus={running:false,startedAt:null,startedBy:'',phase:'Idle',lastCompletedAt:null,lastError:''};\n"+helpers,'install team access and feed status helpers');

  src=replaceRoute(src,"if(req.method==='GET'&&u.pathname==='/api/data')",
   "if(req.method==='GET'&&u.pathname==='/api/data'){return send(res,200,teamScopedDashboardData(a.user));}",
   'GET /api/data');
  src=replaceRoute(src,"if(req.method==='GET'&&u.pathname==='/api/teams')",
   "if(req.method==='GET'&&u.pathname==='/api/teams'){return send(res,200,{teams:isCrossTeamUser(a.user)?teams:teams.filter(t=>userTeamSet(a.user).has(String(t.id||'')))});}",
   'GET /api/teams');
  src=replaceOnce(src,
   "if(req.method==='GET'&&u.pathname==='/api/me')return send(res,200,{user:cleanUser(a.user),teams});",
   "if(req.method==='GET'&&u.pathname==='/api/me')return send(res,200,{user:cleanUser(a.user),teams:isCrossTeamUser(a.user)?teams:teams.filter(t=>userTeamSet(a.user).has(String(t.id||'')))});",
   'GET /api/me');
  src=replaceOnce(src,
   "if(req.method==='GET'&&u.pathname==='/api/assignees')return send(res,200,{users:users.filter(x=>x.active!==false).map(cleanUser)});",
   "if(req.method==='GET'&&u.pathname==='/api/assignees')return send(res,200,{users:users.filter(x=>x.active!==false&&(isCrossTeamUser(a.user)||(x.teamIds||[]).some(id=>userTeamSet(a.user).has(String(id))))).map(cleanUser)});",
   'GET /api/assignees');
  src=replaceRoute(src,"if(req.method==='POST'&&u.pathname==='/api/scan')",
   "if(req.method==='POST'&&u.pathname==='/api/scan'){if(!requireRole(a,res,['admin','analyst','superadmin']))return;const r=scan();return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt})}",
   'POST /api/scan');

  const resultRoute=routeLine(src,"if(req.method==='POST'&&u.pathname==='/api/result')",'POST /api/result');
  let resultLine=replaceOnce(resultRoute.line,
   "if(!r)return send(res,404,{error:'Result not found'});",
   "if(!r||(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(r.teamId||''))))return send(res,404,{error:'Finding not found'});",
   'protect result lookup');
  resultLine=replaceOnce(resultLine,
   "if(b.teamId!==undefined&&!teamValid(b.teamId))return send(res,400,{error:'Selected team does not exist'});",
   "if(b.teamId!==undefined&&!teamValid(b.teamId))return send(res,400,{error:'Selected team does not exist'});if(b.teamId!==undefined&&!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(b.teamId)))return send(res,403,{error:'You can only update findings for your assigned team.'});",
   'protect team reassignment');
  src=src.slice(0,resultRoute.start)+resultLine+src.slice(resultRoute.end);

  src=src.replace("const rows=visibleResults(a.user).map(r=>({...r,teamName:",
                 "const rows=teamScopedResults(a.user).map(r=>({...r,teamName:");
  if(!src.includes("const rows=teamScopedResults(a.user).map(r=>({...r,teamName:"))throw new Error('Could not scope export-results');

  const dataRoute=routeLine(src,"if(req.method==='POST'&&u.pathname==='/api/data')",'POST /api/data');
  let dataLine=dataRoute.line;
  dataLine=replaceOnce(dataLine,"if(Array.isArray(b.advisories))db.advisories=b.advisories;",
   "if(Array.isArray(b.advisories)&&isCrossTeamUser(a.user))db.advisories=b.advisories;",
   'limit advisory catalog replacement');
  dataLine=replaceOnce(dataLine,"db.inventory=b.inventory",
   "if(!isCrossTeamUser(a.user)&&b.inventory.some(x=>!userTeamSet(a.user).has(String(x.teamId||''))))return send(res,403,{error:'You can only update inventory for your assigned team.'});db.inventory=isCrossTeamUser(a.user)?b.inventory:[...(db.inventory||[]).filter(x=>!userTeamSet(a.user).has(String(x.teamId||''))),...b.inventory]",
   'merge team-owned inventory');
  dataLine=replaceOnce(dataLine,"db.onPremInventory=b.onPremInventory",
   "if(!isCrossTeamUser(a.user)&&b.onPremInventory.some(x=>!userTeamSet(a.user).has(String(x.teamId||''))))return send(res,403,{error:'You can only update on-premises inventory for your assigned team.'});db.onPremInventory=isCrossTeamUser(a.user)?b.onPremInventory:[...(db.onPremInventory||[]).filter(x=>!userTeamSet(a.user).has(String(x.teamId||''))),...b.onPremInventory]",
   'merge team-owned on-premises inventory');
  src=src.slice(0,dataRoute.start)+dataLine+src.slice(dataRoute.end);

  const statusRoute="if(req.method==='GET'&&u.pathname==='/api/feeds/status'){return send(res,200,feedRefreshSnapshot());}";
  if(!src.includes(statusRoute)){
   const feedRoute=src.indexOf("if(req.method==='POST'&&u.pathname==='/api/feeds/refresh')");
   if(feedRoute<0)throw new Error('Could not locate POST feeds refresh');
   src=src.slice(0,feedRoute)+statusRoute+"\n  "+src.slice(feedRoute);
  }
  const manualFeed=routeLine(src,"if(req.method==='POST'&&u.pathname==='/api/feeds/refresh')",'POST /api/feeds/refresh route');
  const manualFeedLine=[
   "if(req.method==='POST'&&u.pathname==='/api/feeds/refresh'){",
   " if(!requireRole(a,res,['admin','analyst','superadmin']))return;",
   " if(feedRunBusy)return send(res,202,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.',feedStatus:feedRefreshSnapshot()});",
   " feedRunBusy=true;beginFeedRefreshStatus(a.user,'Starting threat feed refresh');",
   " setImmediate(()=>{void (async()=>{",
   "  let failure=null,result=null;",
   "  try{",
   "   setFeedRefreshPhase('Fetching CISA KEV, CVE Program, NVD, EUVD and configured feeds');",
   "   result=await runAllFeeds(true);",
   "   setFeedRefreshPhase('Updating EPSS scores');",
   "   try{result.epss=await syncEpssScores(false)}catch(e){settings.epssLastStatus='Failed';settings.epssLastError=e.message||'EPSS synchronization failed';if(!Array.isArray(result.log))result.log=[];result.log.push('EPSS synchronization warning: '+settings.epssLastError)}",
   "   settings.lastFeedRun=new Date().toISOString();",
   "   settings.nextFeedRun=settings.autoRefresh?new Date(Date.now()+Math.max(15,Number(settings.refreshMinutes)||60)*60000).toISOString():null;",
   "   feedRefreshStatus={...feedRefreshStatus,lastResult:{candidates:Number(result.candidates)||0,added:Number(result.added)||0,updated:Number(result.updated)||0,log:Array.isArray(result.log)?result.log.slice(-100):[]}};",
   "   console.log('Manual threat-feed refresh completed:',JSON.stringify(feedRefreshStatus.lastResult));",
   "  }catch(e){failure=e;console.error('Manual threat-feed refresh failed:',e.message||e)}",
   "  finally{feedRunBusy=false;finishFeedRefreshStatus(failure);try{saveSettings()}catch(saveError){console.error('Could not save feed-refresh completion state:',saveError.message)}}",
   " })()});",
   " return send(res,202,{ok:true,running:true,started:true,message:'Threat feed refresh started in the background.',feedStatus:feedRefreshSnapshot()});",
   "}"
  ].join('');
  src=src.slice(0,manualFeed.start)+manualFeedLine+src.slice(manualFeed.end);
  const epssRoute=routeLine(src,"if(req.method==='POST'&&u.pathname==='/api/epss/refresh')",'POST /api/epss/refresh');
  const epssLine=[
   "if(req.method==='POST'&&u.pathname==='/api/epss/refresh'){",
   " if(!requireRole(a,res,['admin','superadmin']))return;",
   " if(feedRunBusy){if(!feedRefreshStatus.running)beginFeedRefreshStatus('Another user','Refreshing EPSS dataset');return send(res,200,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.',feedStatus:feedRefreshSnapshot()})}",
   " feedRunBusy=true;beginFeedRefreshStatus(a.user,'Downloading FIRST EPSS dataset');settings.epssLastStatus='Running';settings.epssLastError='';saveSettings();",
   " try{const result=await syncEpssScores(true);settings.epssLastStatus='Successful';settings.epssLastError='';saveSettings();feedRunBusy=false;finishFeedRefreshStatus();return send(res,200,{...result,running:false,feedStatus:feedRefreshSnapshot()})}",
   " catch(e){settings.epssLastStatus='Failed';settings.epssLastError=e.message;saveSettings();feedRunBusy=false;finishFeedRefreshStatus(e);return send(res,502,{error:e.message,lastSync:settings.epssLastSync||null,feedStatus:feedRefreshSnapshot()})}",
   " finally{if(feedRunBusy){feedRunBusy=false;finishFeedRefreshStatus()}}",
   "}"
  ].join('');
  src=src.slice(0,epssRoute.start)+epssLine+src.slice(epssRoute.end);

  const scheduler=routeLine(src,'function configureAutoRefresh(){','automatic feed scheduler');
  let schedulerLine=replaceOnce(scheduler.line,'feedRunBusy=true;try{await runAllFeeds();try{await syncEpssScores(false)}',
   "feedRunBusy=true;beginFeedRefreshStatus('Automatic scheduler','Refreshing enabled threat sources');try{await runAllFeeds();setFeedRefreshPhase('Synchronizing EPSS scores');try{await syncEpssScores(false)}",
   'start automatic scheduler status');
  schedulerLine=replaceOnce(schedulerLine,'feedRunBusy=false}}',
   'feedRunBusy=false;finishFeedRefreshStatus()}}',
   'finish automatic scheduler status');
  src=src.slice(0,scheduler.start)+schedulerLine+src.slice(scheduler.end);

  src=src.replace("feedRunBusy=true;\n  settings.epssLastStatus='Running';",
   "feedRunBusy=true;\n  beginFeedRefreshStatus('Automatic scheduler','Refreshing FIRST EPSS dataset');\n  settings.epssLastStatus='Running';");
  src=src.replace("}finally{feedRunBusy=false}",
   "}finally{feedRunBusy=false;finishFeedRefreshStatus()}");
  // Replace the full FIRST EPSS archive import with bounded lookups for CVEs actually tracked by this application.
  if(!src.includes('epss-local-batch-lookup-v1')){
   const epssStart=src.indexOf('async function syncEpssScores(force=true){');
   const epssEnd=src.indexOf('\nfunction saveSettings(){write(SETTINGS,settings)}',epssStart);
   if(epssStart<0||epssEnd<0)throw new Error('Could not locate FIRST EPSS synchronization function');
   const epssFunction=[
    '/* epss-local-batch-lookup-v1 */',
    'async function syncEpssScores(force=true){',
    " if(settings.sourceEnabled?.epss===false)throw Error('FIRST EPSS is disabled in Source Catalog. Enable it before refreshing.');",
    " const last=Date.parse(settings.epssLastSync||'');",
    " if(!force&&last&&Date.now()-last<20*60*60*1000)return {skipped:true,reason:'A successful EPSS synchronization was completed within the last 20 hours.',updated:0,scoreDate:settings.epssScoreDate||null};",
    " const cves=Array.from(new Set([...(db.advisories||[]),...(db.results||[])].map(x=>String(x.cve||'').trim().toUpperCase()).filter(x=>/^CVE-\\\\d{4}-\\\\d{4,7}$/.test(x))));",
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
   ].join('\\n');
   src=src.slice(0,epssStart)+epssFunction+src.slice(epssEnd);
  }

  // Bound all upstream waits so a non-responsive provider cannot leave feed refresh running forever.
  const networkTimeoutPatches=[
   ["async function fetchJson(url){const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.0','accept':'application/json'}});","async function fetchJson(url){const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.0','accept':'application/json'},signal:AbortSignal.timeout(30000)});","generic JSON source requests"],
   ["const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/3.5','accept':'application/json',...headers}});","const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/3.5','accept':'application/json',...headers},signal:AbortSignal.timeout(30000)});","NVD paged requests"],
   ["const resp=await fetch(feed.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1','accept':'application/rss+xml, application/atom+xml, application/xml, text/xml'}});","const resp=await fetch(feed.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1','accept':'application/rss+xml, application/atom+xml, application/xml, text/xml'},signal:AbortSignal.timeout(30000)});","configured RSS requests"],
   ["await fetch(ep.url,{headers,redirect:'follow'})","await fetch(ep.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)})","CERT-In listing requests"],
   ["await fetch(row.url,{headers,redirect:'follow'})","await fetch(row.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)})","CERT-In detail requests"]
  ];
  for(const [before,after,label] of networkTimeoutPatches){
   if(!src.includes(before))throw new Error('Could not add feed request timeout: '+label);
   src=src.replace(before,after);
  }

  // Publish the active provider in the refresh banner and expose progress through long NVD paging.
  const feedPhasePatches=[
   ["if(settings.useKev!==false","setFeedRefreshPhase('Fetching CISA KEV');if(settings.useKev!==false","CISA KEV phase"],
   ["if(settings.sourceEnabled?.cveProgram!==false)","setFeedRefreshPhase('Fetching CVE Program updates');if(settings.sourceEnabled?.cveProgram!==false)","CVE Program phase"],
   ["if(settings.sourceEnabled?.nvd!==false)","setFeedRefreshPhase('Fetching NVD published vulnerabilities');if(settings.sourceEnabled?.nvd!==false)","NVD phase"],
   ["let euvdSet=new Set();if(settings.useEuvd!==false","setFeedRefreshPhase('Fetching ENISA EUVD vulnerabilities');let euvdSet=new Set();if(settings.useEuvd!==false","EUVD phase"],
   ["for(const feed of settings.rssFeeds||[])","setFeedRefreshPhase('Fetching configured RSS feeds');for(const feed of settings.rssFeeds||[])","RSS phase"],
   ["for(const source of settings.customSources||[])","setFeedRefreshPhase('Fetching configured custom sources');for(const source of settings.customSources||[])","custom source phase"],
   ["startIndex+=items.length;page++;","startIndex+=items.length;page++;setFeedRefreshPhase('NVD: '+Math.min(startIndex,total)+' / '+total+' records');","NVD page progress"]
  ];
  for(const [before,after,label] of feedPhasePatches){
   if(!src.includes(before))throw new Error('Could not add feed progress phase: '+label);
   src=src.replace(before,after);
  }

  src+='\n/* team-scoped-data-access-v1 */\n';
  new vm.Script(src,{filename:'team-scoped-server.js'});
  fs.writeFileSync(file,src);
 }
}

// Sort the high-risk watchlist by EPSS or CVSS in either direction.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('watchlist-sort-controls-v1')){
  const anchor="const watchHost=document.getElementById('dashCritical')";
  const sortCode=[
   "window.__tasWatchSort=window.__tasWatchSort||'epss-desc';",
   "const watchSortMetric=value=>value==='cvss-desc'||value==='cvss-asc'?'cvss':'epss',watchSortDescending=value=>value.endsWith('-desc');",
   "highRisk.sort((a,b)=>{const metric=watchSortMetric(window.__tasWatchSort),av=Number(a[metric]),bv=Number(b[metric]),aValid=a[metric]!==undefined&&a[metric]!==null&&a[metric]!==''&&Number.isFinite(av),bValid=b[metric]!==undefined&&b[metric]!==null&&b[metric]!==''&&Number.isFinite(bv);if(aValid!==bValid)return aValid?-1:1;if(aValid&&av!==bv)return watchSortDescending(window.__tasWatchSort)?bv-av:av-bv;const other=metric==='epss'?'cvss':'epss',ao=Number(a[other]),bo=Number(b[other]),aOther=a[other]!==undefined&&a[other]!==null&&a[other]!==''&&Number.isFinite(ao),bOther=b[other]!==undefined&&b[other]!==null&&b[other]!==''&&Number.isFinite(bo);return aOther===bOther?(aOther?bo-ao:0):(aOther?-1:1)});",
   "/* watchlist-sort-controls-v1 */"
  ].join('\n');
  if(!html.includes(anchor))throw new Error('Could not find watchlist renderer for sorting');
  html=html.replace(anchor,sortCode+'\n'+anchor);
  const teamAnchor='\nconst invTeamSelect';
  const toolbar=[
   "if(watchHost&&highRisk.length){",
   " const toolbar=document.createElement('div');toolbar.className='watchlist-sort-toolbar';",
   " toolbar.innerHTML='<label for=\"watchlistSortSelect\">Sort by</label><select id=\"watchlistSortSelect\"><option value=\"epss-desc\">EPSS: High to Low</option><option value=\"epss-asc\">EPSS: Low to High</option><option value=\"cvss-desc\">CVSS: High to Low</option><option value=\"cvss-asc\">CVSS: Low to High</option></select>';",
   " const select=toolbar.querySelector('select');select.value=window.__tasWatchSort;",
   " select.addEventListener('change',()=>{window.__tasWatchSort=select.value;window.__tasWatchPage=0;render()});",
   " const tableWrap=watchHost.querySelector('.tablewrap');watchHost.insertBefore(toolbar,tableWrap||watchHost.firstChild);",
   "}",
   "/* watchlist-sort-controls-rendered-v1 */"
  ].join('\n');
  if(!html.includes(teamAnchor))throw new Error('Could not find dashboard render boundary for watchlist sort toolbar');
  html=html.replace(teamAnchor,'\n'+toolbar+teamAnchor);
  const css='<style id="watchlist-sort-mobile-styles">.watchlist-sort-toolbar{display:flex;align-items:center;justify-content:flex-end;gap:8px;margin:0 0 9px;min-width:0}.watchlist-sort-toolbar label{font-size:11px;font-weight:650;color:var(--muted)}.watchlist-sort-toolbar select{min-width:180px;max-width:100%;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink);font:inherit;font-size:11px}.watchlist-counts{grid-template-columns:repeat(6,minmax(0,1fr));gap:8px}.watchlist-count-card{padding:9px 10px}.watchlist-count-card span{font-size:10px}.watchlist-count-card b{font-size:20px}#dashCritical{min-width:0;max-width:100%}#dashCritical .tablewrap{max-width:100%;overflow-x:auto;overscroll-behavior-x:contain}#dashCritical .tablewrap table{min-width:760px;width:100%}#dashCritical .tablewrap th{font-size:10px;line-height:1.35;white-space:normal;padding:8px 9px}#dashCritical .tablewrap td{font-size:11px;line-height:1.4;padding:8px 9px;overflow-wrap:anywhere}@media(max-width:800px){.watchlist-counts{grid-template-columns:repeat(3,minmax(0,1fr))}}@media(max-width:560px){.watchlist-counts{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.watchlist-count-card{padding:8px}.watchlist-count-card b{font-size:19px}.watchlist-sort-toolbar{justify-content:stretch;align-items:center}.watchlist-sort-toolbar label{white-space:nowrap}.watchlist-sort-toolbar select{flex:1;min-width:0;width:100%;font-size:12px;padding:9px}#dashCritical .tablewrap table{min-width:700px}#dashCritical .tablewrap th{font-size:9px;padding:7px}#dashCritical .tablewrap td{font-size:10px;padding:7px}.watchlist-count-note{font-size:10px;line-height:1.45}}@media(max-width:360px){#dashCritical .tablewrap table{min-width:660px}}</style>';
  if(!html.includes('</head>'))throw new Error('Missing document head for watchlist CSS');
  html=html.replace('</head>',css+'</head>');
  fs.writeFileSync(file,html);
 }

 html=html.replaceAll("api('/api/feeds/refresh',{})","feedSafeApiRequest('/api/feeds/refresh',{})");
html=html.replaceAll('api("/api/feeds/refresh",{})','feedSafeApiRequest("/api/feeds/refresh",{})');
html=html.replaceAll("api('/api/scan',{})","feedSafeApiRequest('/api/scan',{})");
html=html.replaceAll('api("/api/scan",{})','feedSafeApiRequest("/api/scan",{})');
 html=html.replaceAll("api('/api/feeds/status')","feedSafeApiRequest('/api/feeds/status')");
 html=html.replaceAll('api("/api/feeds/status")','feedSafeApiRequest("/api/feeds/status")');
const feedSafeTransportSource="async function feedSafeApiRequest(path,body){const headers={};if(body!==undefined)headers['content-type']='application/json';if(typeof token!=='undefined'&&token)headers.authorization='Bearer '+token;const response=await fetch(path,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body),credentials:'same-origin',cache:'no-store'});let payload={};try{payload=await response.json()}catch{}if(!response.ok){const error=new Error(payload.error||('Request failed ('+response.status+')'));error.status=response.status;throw error}return payload}";
if(!html.includes('async function feedSafeApiRequest(path,body){')){
 const helperTag='<script id="feed-safe-request-transport-v1">'+feedSafeTransportSource+'</script>';
 const bannerScript=html.indexOf('<script id="global-feed-refresh-status-ui-v1">');
 if(bannerScript>=0)html=html.slice(0,bannerScript)+helperTag+html.slice(bannerScript);
 else if(html.includes('</body>'))html=html.replace('</body>',helperTag+'</body>');
 else html+=helperTag;
 fs.writeFileSync(file,html);
}
}

// Keep the scanner aligned with a feed refresh already started by another user.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('impact-scan-waits-for-active-feed-v1')){
  const marker='/* impact-scan-fetch-feeds-first-v1 */',markerAt=html.indexOf(marker);
  if(markerAt<0)throw new Error('Could not locate the existing feed-first Impact Scanner action');
  const start=html.lastIndexOf('async function scan(){',markerAt);
  if(start<0)throw new Error('Could not locate the Impact Scanner function');
  const end=markerAt+marker.length;
  const scanFunction=[
   "async function scan(){",
   " if(!canEdit())return;",
   " const scanButton=Array.from(document.querySelectorAll('button')).find(x=>String(x.getAttribute('onclick')||'').includes('scan()'));",
   " const originalText=scanButton?scanButton.textContent:'';",
   " if(scanButton){scanButton.disabled=true;scanButton.textContent='Refreshing feeds…'}",
   " try{",
   "  const refresh=await api('/api/feeds/refresh',{});",
   "  if(refresh.alreadyRunning||refresh.running){",
   "   if(window.showToast)window.showToast('A feed refresh is already running. The scanner will continue after it completes.','info');",
   "   let current=await api('/api/feeds/status'),attempts=0;",
   "   while(current.running&&attempts<1800){if(scanButton)scanButton.textContent='Feed refreshing…';await new Promise(resolve=>window.setTimeout(resolve,2000));current=await api('/api/feeds/status');attempts++}",
   "   if(current.running)throw Error('Feed refresh is still running. Retry the impact scan after it completes.');",
   "   if(current.lastError)throw Error('The feed refresh failed: '+current.lastError);",
   "  }",
   "  if(scanButton)scanButton.textContent='Running impact scan…';",
   "  await api('/api/scan',{});await reload();page('results');",
   "  if(window.showToast)window.showToast('Latest threat feeds refreshed and the Impact Scanner completed.','success');",
   " }catch(e){alert('Feed refresh or impact scan failed: '+e.message)}",
   " finally{if(scanButton){scanButton.disabled=false;scanButton.textContent=originalText}}",
   "}",
   "/* impact-scan-waits-for-active-feed-v1 */"
  ].join('\n');
  html=html.slice(0,start)+scanFunction+html.slice(end);
  fs.writeFileSync(file,html);
 }
}

// A shared live banner is displayed to every signed-in user while any feed refresh is active.
{
 const file='public/index.html';
 let html=fs.readFileSync(file,'utf8');
 if(!html.includes('global-feed-refresh-status-ui-v1')){
  const css='<style id="global-feed-refresh-status-styles">#globalFeedRefreshBanner{position:fixed;z-index:100500;top:72px;right:16px;display:none;align-items:center;gap:10px;max-width:min(560px,calc(100vw - 32px));padding:10px 14px;border:1px solid #355b89;border-radius:10px;background:#10233c;color:#f8fafc;box-shadow:0 8px 28px rgba(0,0,0,.22);font-size:12px;line-height:1.4}#globalFeedRefreshBanner.is-visible{display:flex}#globalFeedRefreshBanner .feed-refresh-spinner{width:14px;height:14px;flex:0 0 auto;border:2px solid rgba(255,255,255,.25);border-top-color:#93c5fd;border-radius:50%;animation:feedRefreshSpin .8s linear infinite}#globalFeedRefreshBanner .feed-refresh-copy{min-width:0}#globalFeedRefreshBanner strong{display:block;font-size:12px;font-weight:700}#globalFeedRefreshBanner small{display:block;margin-top:2px;font-size:10px;color:#cbd5e1;overflow-wrap:anywhere}@keyframes feedRefreshSpin{to{transform:rotate(360deg)}}@media(max-width:600px){#globalFeedRefreshBanner{top:62px;left:10px;right:10px;max-width:none;width:auto;padding:9px 11px;font-size:11px}}</style>';
  if(!html.includes('</head>'))throw new Error('Missing document head for feed status banner');
  html=html.replace('</head>',css+'</head>');
  function globalFeedUi(){
   'use strict';
   if(window.__tasGlobalFeedRefreshUi)return;
   window.__tasGlobalFeedRefreshUi=true;
   var banner=null,wasRunning=false,pollBusy=false,hideTimer=null;
   function formatElapsed(started){if(!started)return '';var seconds=Math.max(0,Math.floor((Date.now()-new Date(started).getTime())/1000));if(!Number.isFinite(seconds))return '';var minutes=Math.floor(seconds/60),remaining=seconds%60;return minutes?minutes+'m '+remaining+'s':remaining+'s'}
   function ensureBanner(){
    if(banner&&document.body.contains(banner))return banner;
    banner=document.getElementById('globalFeedRefreshBanner');
    if(!banner){banner=document.createElement('div');banner.id='globalFeedRefreshBanner';banner.setAttribute('role','status');banner.setAttribute('aria-live','polite');banner.innerHTML='<i class="feed-refresh-spinner"></i><div class="feed-refresh-copy"><strong>Feed refresh is running</strong><small></small></div>';document.body.appendChild(banner)}
    return banner;
   }
   function show(state){
    var el=ensureBanner(),small=el.querySelector('small');
    el.classList.add('is-visible');el.querySelector('strong').textContent='Threat feed refresh in progress';
    var parts=[state.phase||'Refreshing enabled threat sources'];if(state.startedBy)parts.push('Started by '+state.startedBy);
    var elapsed=formatElapsed(state.startedAt);if(elapsed)parts.push('Running for '+elapsed);small.textContent=parts.join(' · ');
   }
   function hide(){if(banner)banner.classList.remove('is-visible')}
   async function poll(){
    if(pollBusy||typeof token==='undefined'||!token||typeof feedSafeApiRequest!=='function')return;
    pollBusy=true;
    try{
     var state=await feedSafeApiRequest('/api/feeds/status');
     if(state.running){if(hideTimer){clearTimeout(hideTimer);hideTimer=null}wasRunning=true;show(state)}
     else if(wasRunning){
      wasRunning=false;var el=ensureBanner(),small=el.querySelector('small');
      el.querySelector('strong').textContent=state.lastError?'Threat feed refresh failed':'Threat feed refresh completed';
      el.querySelector('.feed-refresh-spinner').style.display='none';
      small.textContent=state.lastError?state.lastError:(state.lastCompletedAt?'Completed '+new Date(state.lastCompletedAt).toLocaleTimeString():'Refresh completed');
      el.classList.add('is-visible');
      hideTimer=window.setTimeout(function(){hide();var spinner=el.querySelector('.feed-refresh-spinner');if(spinner)spinner.style.display='';hideTimer=null},6000);
     }
    }catch(e){hide()}
    finally{pollBusy=false}
   }
   function start(){poll();window.setInterval(poll,2000);window.addEventListener('focus',poll);document.addEventListener('visibilitychange',function(){if(!document.hidden)poll()})}
   if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start);else start();
  }
  const safeRequest="async function feedSafeApiRequest(path,body){const headers={};if(body!==undefined)headers['content-type']='application/json';if(typeof token!=='undefined'&&token)headers.authorization='Bearer '+token;const response=await fetch(path,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body),credentials:'same-origin',cache:'no-store'});let payload={};try{payload=await response.json()}catch{}if(!response.ok){const error=new Error(payload.error||('Request failed ('+response.status+')'));error.status=response.status;throw error}return payload}";
  const ui=safeRequest+';('+globalFeedUi.toString()+')();';
  html=html.includes('</body>')?html.replace('</body>','<script id="global-feed-refresh-status-ui-v1">'+ui+'</script></body>'):html+'<script id="global-feed-refresh-status-ui-v1">'+ui+'</script>';
  const scripts=html.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
  scripts.forEach((code,index)=>new vm.Script(code,{filename:'team-access-feed-status-ui-'+index+'.js'}));
  fs.writeFileSync(file,html);
 }
}


const feedSafetyTest=[
 "'use strict';",
 "const test=require('node:test');const assert=require('node:assert/strict');const fs=require('node:fs');const vm=require('node:vm');",
 "test('Feed status and passive data refresh use a transport that never clears the login token on transient errors',async()=>{",
 " const html=fs.readFileSync('public/index.html','utf8');",
 " const start=html.indexOf('async function feedSafeApiRequest(path,body){'),marker='return payload}',end=html.indexOf(marker,start)+marker.length;assert.ok(start>=0&&end>marker.length,'auth-safe feed transport must be present');const helper=html.slice(start,end);",
 " assert.ok(html.includes(\"feedSafeApiRequest('/api/feeds/status')\"),'feed status polling must use the auth-safe transport');",
 " assert.ok(html.includes(\"feedSafeApiRequest('/api/data')\"),'passive data refresh must use the auth-safe transport');",
 " assert.ok(html.includes(\"feedSafeApiRequest('/api/feeds/refresh',{})\"),'manual feed refresh must use the auth-safe transport');",
 " let seen=null,tokenCleared=false;const context={token:'session-token',fetch:async(url,options)=>{seen={url,options};return {ok:false,status:503,json:async()=>({error:'Temporary upstream failure'})}},localStorage:{removeItem(){tokenCleared=true}}};",
 " vm.createContext(context);vm.runInContext(helper,context);",
 " const error=await vm.runInContext(\"(async()=>{try{await feedSafeApiRequest('/api/feeds/status')}catch(e){return e.message}})()\",context);",
 " assert.equal(error,'Temporary upstream failure');assert.equal(seen.options.headers.authorization,'Bearer session-token');assert.equal(seen.options.method,'GET');assert.equal(tokenCleared,false,'transient feed status errors must not clear the login token');",
 "});",
 "test('EPSS refresh queries only locally tracked CVEs and never expands the full CSV archive',()=>{",
 " const server=fs.readFileSync('server.js','utf8'),html=fs.readFileSync('public/index.html','utf8');",
 " const start=server.indexOf('async function syncEpssScores(force=true){'),end=server.indexOf('function saveSettings(){write(SETTINGS,settings)}',start);assert.ok(start>=0&&end>start,'EPSS synchronization function must exist');const sync=server.slice(start,end);",
 " assert.ok(sync.includes('epss-local-batch-lookup-v1')||server.includes('epss-local-batch-lookup-v1'),'bounded EPSS implementation marker must exist');",
 " assert.ok(sync.includes(\"URLS.epss+'?cve='\")&&sync.includes('batch.join(\\',\\')'),'EPSS must query local CVEs in batches');",
 " assert.ok(sync.includes('AbortSignal.timeout(30000)'),'EPSS lookup must have a bounded request timeout');",
 " assert.equal(sync.includes('gunzipSync'),false,'EPSS must not synchronously expand the full CSV archive');assert.equal(sync.includes('arrayBuffer()'),false,'EPSS must not buffer the full CSV archive');",
 " assert.ok(html.includes(\"feedSafeApiRequest('/api/feeds/status')\"),'scanner status polling must use the safe request helper');assert.equal(html.includes(\"api('/api/feeds/status')\"),false,'scanner must not use the shared auth-clearing API wrapper for status polling');",
 " for(const marker of ['signal:AbortSignal.timeout(30000)','Fetching NVD published vulnerabilities','FIRST EPSS:'])assert.ok(server.includes(marker),'missing bounded refresh behavior: '+marker);",
 "});"
].join('\n');
fs.mkdirSync('tests',{recursive:true});
fs.writeFileSync('tests/feed-refresh-session.test.js',feedSafetyTest);
console.log('Applied team-scoped data access, shared live feed-refresh status, watchlist sorting and responsive layout.');
