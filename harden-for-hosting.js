#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');

function patch(file, marker, before, after, label) {
  const full = path.join(process.cwd(), file);
  let src = fs.readFileSync(full, 'utf8');
  if (src.includes(marker)) return;
  if (!src.includes(before)) throw new Error('Could not apply hosting hardening patch: ' + label);
  src = src.replace(before, after);
  fs.writeFileSync(full, src);
  console.log('Applied hosting hardening: ' + label);
}

{
  const file = path.join(process.cwd(), 'server.js');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes("server.listen(PORT,'0.0.0.0',")) {
    const listenPattern = /server\.listen\(PORT\s*,\s*HOST\s*,/;
    if (!listenPattern.test(src)) throw new Error('Could not apply hosting hardening patch: server listen binding');
    src = src.replace(listenPattern, "server.listen(PORT,'0.0.0.0',");
    fs.writeFileSync(file, src);
  }
}
patch(
  'server.js',
  'setupTokenRequired:true',
  "if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0});",
  "if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0,setupTokenRequired:true});",
  'setup status'
);
patch(
  'server.js',
  'function safeSecretEqual(a,b)',
  "function verify(pass,u){try{return crypto.timingSafeEqual(Buffer.from(hash(pass,u.salt).hash,'hex'),Buffer.from(u.passwordHash,'hex'))}catch{return false}}",
  "function verify(pass,u){try{return crypto.timingSafeEqual(Buffer.from(hash(pass,u.salt).hash,'hex'),Buffer.from(u.passwordHash,'hex'))}catch{return false}}\nfunction safeSecretEqual(a,b){const aa=Buffer.from(String(a||'')),bb=Buffer.from(String(b||''));return aa.length===bb.length&&aa.length>0&&crypto.timingSafeEqual(aa,bb)}",
  'constant-time secret comparison'
);
patch(
  'server.js',
  'const loginAttempts=new Map();',
  'const sessions=new Map();',
  "const sessions=new Map();\nconst loginAttempts=new Map();\nfunction authAttempt(req){const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',')[0].trim();const now=Date.now();let state=loginAttempts.get(ip);if(!state||now-state.startedAt>15*60*1000)state={count:0,startedAt:now};if(state.count>=10)return {allowed:false,retryAfter:Math.max(1,Math.ceil((15*60*1000-(now-state.startedAt))/1000))};return {allowed:true,ip,state}}\nfunction authFailed(attempt){attempt.state.count++;loginAttempts.set(attempt.ip,attempt.state)}\nfunction authSucceeded(attempt){loginAttempts.delete(attempt.ip)}",
  'authentication rate limiter'
);
patch(
  'server.js',
  "String(process.env.INITIAL_ADMIN_SETUP_TOKEN||'')",
  "if(req.method==='POST'&&u.pathname==='/api/setup'){if(users.length)return send(res,409,{error:'Initial admin already exists.'});const b=await body(req);if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Enter a username and a password of at least 10 characters.'});",
  "if(req.method==='POST'&&u.pathname==='/api/setup'){const attempt=authAttempt(req);if(!attempt.allowed)return send(res,429,{error:'Too many setup attempts. Try again later.'},{'retry-after':String(attempt.retryAfter)});const expected=String(process.env.INITIAL_ADMIN_SETUP_TOKEN||'');if(!expected)return send(res,503,{error:'Initial administrator setup is locked. Configure INITIAL_ADMIN_SETUP_TOKEN in the hosting environment first.'});const b=await body(req);if(!safeSecretEqual(b.setupToken,expected)){authFailed(attempt);return send(res,403,{error:'Invalid one-time setup token.'})}if(users.length)return send(res,409,{error:'Initial admin already exists.'});if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Enter a username and a password of at least 10 characters.'});authSucceeded(attempt);",
  'protect initial administrator creation'
);
patch(
  'server.js',
  'Too many sign-in attempts',
  "if(req.method==='POST'&&u.pathname==='/api/login'){const b=await body(req),user=users.find(x=>norm(x.username)===norm(b.username));if(!user||user.active===false||!verify(String(b.password||''),user))return send(res,401,{error:'Invalid username or password, or account disabled.'});const token=crypto.randomBytes(32).toString('hex');sessions.set(token,user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}",
  "if(req.method==='POST'&&u.pathname==='/api/login'){const attempt=authAttempt(req);if(!attempt.allowed)return send(res,429,{error:'Too many sign-in attempts. Try again later.'},{'retry-after':String(attempt.retryAfter)});const b=await body(req),user=users.find(x=>norm(x.username)===norm(b.username));if(!user||user.active===false||!verify(String(b.password||''),user)){authFailed(attempt);return send(res,401,{error:'Invalid username or password, or account disabled.'})}authSucceeded(attempt);const token=crypto.randomBytes(32).toString('hex');sessions.set(token,user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}",
  'limit repeated sign-in attempts'
);
patch(
  'public/index.html',
  "field('One-time administrator setup token'",
  "document.getElementById('authFields').innerHTML=field('Username','username')+field('Password','password','password');",
  "document.getElementById('authFields').innerHTML=(setup?field('One-time administrator setup token','setupToken','password'):'')+field('Username','username')+field('Password','password','password');",
  'add setup token input'
);
patch(
  'tests/smoke-test.js',
  "INITIAL_ADMIN_SETUP_TOKEN:'smoke-test-setup-token'",
  "env:{...process.env,PORT:String(port),DATA_DIR:dataDir}",
  "env:{...process.env,PORT:String(port),DATA_DIR:dataDir,INITIAL_ADMIN_SETUP_TOKEN:'smoke-test-setup-token'}",
  'pass setup token to test server'
);
patch(
  'tests/smoke-test.js',
  "setupToken:'smoke-test-setup-token'",
  "post('/api/setup',{username:'admin',password:'StrongTestPassword123!',displayName:'Admin'})",
  "post('/api/setup',{username:'admin',password:'StrongTestPassword123!',displayName:'Admin',setupToken:'smoke-test-setup-token'})",
  'pass setup token in test request'
);
const envPath=path.join(process.cwd(),'.env.example');
let env=fs.readFileSync(envPath,'utf8');
if(!env.includes('INITIAL_ADMIN_SETUP_TOKEN=')) {
  env += '\n# Required only for the first administrator account on a new hosted instance\nINITIAL_ADMIN_SETUP_TOKEN=replace-with-a-long-random-one-time-secret\n';
  fs.writeFileSync(envPath,env);
}

{
  const file = path.join(process.cwd(), 'public/index.html');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('hosted-modal-layer-fix')) {
    const css = '<style id="hosted-modal-layer-fix">#modalHost{position:relative;z-index:10000}.modalback,.authback{z-index:10000!important}.modal{position:relative;z-index:10001}#authSub{display:none!important}</style>';
    if (!src.includes('</head>')) throw new Error('Could not apply modal layering fix: document head not found');
    src = src.replace('</head>', css + '</head>');
    fs.writeFileSync(file, src);
  }
}

patch(
  'public/index.html',
  'BRANDING_LABEL_REMOVED',
  '<small>SECURITY OPERATIONS PLATFORM · V4.3</small>',
  '<!-- BRANDING_LABEL_REMOVED -->',
  'remove obsolete security operations platform version label'
);

{
  const file = path.join(process.cwd(), 'server.js');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('function configureDailyEpssSync()')) {
    const scheduler = `
function configureDailyEpssSync(){
 const dayMs=24*60*60*1000;
 const runIfDue=async()=>{
  if(settings.sourceEnabled?.epss===false)return;
  const last=Date.parse(settings.epssLastSync||'');
  const next=Date.parse(settings.epssNextSync||'');
  if((Number.isFinite(last)&&Date.now()-last<dayMs)||(Number.isFinite(next)&&Date.now()<next))return;
  if(feedRunBusy)return;
  feedRunBusy=true;
  settings.epssLastStatus='Running';
  settings.epssLastError='';
  saveSettings();
  try{
   const result=await syncEpssScores(true);
   settings.epssLastStatus='Successful';
   settings.epssLastError='';
   settings.epssNextSync=new Date(Date.now()+dayMs).toISOString();
   settings.epssLastAutoSync=result;
   saveSettings();
   console.log('Daily FIRST EPSS synchronization completed:',JSON.stringify(result));
  }catch(e){
   settings.epssLastStatus='Failed';
   settings.epssLastError=e.message||'Unknown EPSS synchronization error';
   settings.epssNextSync=new Date(Date.now()+60*60*1000).toISOString();
   saveSettings();
   console.error('Daily FIRST EPSS synchronization failed:',settings.epssLastError);
  }finally{feedRunBusy=false}
 };
 const last=Date.parse(settings.epssLastSync||'');
 const scheduled=Date.parse(settings.epssNextSync||'');
 settings.epssNextSync=Number.isFinite(scheduled)&&scheduled>Date.now()?new Date(scheduled).toISOString():(last&&Date.now()-last<dayMs?new Date(last+dayMs).toISOString():new Date().toISOString());
 saveSettings();
 runIfDue().catch(e=>console.error('Initial daily EPSS check:',e.message));
 const timer=setInterval(()=>runIfDue().catch(e=>console.error('Daily EPSS check:',e.message)),60*1000);
 if(timer.unref)timer.unref();
}
`;
    if (!src.includes('configureAutoRefresh();')) throw new Error('Could not enable daily EPSS synchronization: scheduler startup marker missing');
    src = src.replace('configureAutoRefresh();', scheduler + '\nconfigureDailyEpssSync();\nconfigureAutoRefresh();');
    fs.writeFileSync(file, src);
  }
  const statusBefore = "if(req.method==='GET'&&u.pathname==='/api/epss/status'){if(!requireRole(a,res,['admin']))return;return send(res,200,{enabled:settings.sourceEnabled?.epss!==false,lastSync:settings.epssLastSync||null,scoreDate:settings.epssScoreDate||null,lastStatus:settings.epssLastStatus||'Not run',lastError:settings.epssLastError||'',scoresDownloaded:settings.epssScoresDownloaded||0,advisoriesUpdated:settings.epssAdvisoriesUpdated||0,resultsUpdated:settings.epssResultsUpdated||0})}";
  const statusAfter = "if(req.method==='GET'&&u.pathname==='/api/epss/status'){if(!requireRole(a,res,['admin']))return;return send(res,200,{enabled:settings.sourceEnabled?.epss!==false,autoDaily:true,intervalHours:24,nextSync:settings.epssNextSync||null,lastSync:settings.epssLastSync||null,scoreDate:settings.epssScoreDate||null,lastStatus:settings.epssLastStatus||'Not run',lastError:settings.epssLastError||'',scoresDownloaded:settings.epssScoresDownloaded||0,advisoriesUpdated:settings.epssAdvisoriesUpdated||0,resultsUpdated:settings.epssResultsUpdated||0})}";
  if (!src.includes("autoDaily:true")) {
    if (!src.includes(statusBefore)) throw new Error('Could not expose daily EPSS schedule status');
    src=src.replace(statusBefore,statusAfter);
    fs.writeFileSync(file,src);
  }
}


{
  const file = path.join(process.cwd(), 'public/index.html');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('team-horizontal-chart-styles')) {
    const css = '<style id="team-horizontal-chart-styles">.team-bar-chart{padding:8px 0 4px}.team-chart-summary{display:flex;align-items:baseline;gap:8px;margin:2px 0 18px}.team-chart-summary strong{font-size:27px;line-height:1.1;letter-spacing:-.7px;color:var(--ink)}.team-chart-summary span{font-size:12px;color:var(--muted)}.team-chart-list{display:grid;gap:15px}.team-chart-row{display:grid;grid-template-columns:minmax(110px,180px) minmax(80px,1fr) 66px;align-items:center;gap:13px}.team-chart-label{min-width:0;display:flex;align-items:center;gap:8px;font-size:12px;font-weight:650;color:#344054}.team-chart-label span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.team-chart-dot{width:9px;height:9px;border-radius:3px;flex:0 0 auto}.team-chart-track{height:13px;border-radius:999px;background:#edf1f7;overflow:hidden}.team-chart-fill{height:100%;border-radius:999px;min-width:3px;transition:width .25s ease}.team-chart-value{display:flex;align-items:flex-end;flex-direction:column;line-height:1.2}.team-chart-value b{font-size:14px;color:var(--ink)}.team-chart-value small{font-size:10px;color:var(--muted);margin-top:3px}@media(max-width:560px){.team-chart-row{grid-template-columns:minmax(82px,115px) minmax(45px,1fr) 48px;gap:8px}.team-chart-label{font-size:11px}.team-chart-track{height:11px}.team-chart-value b{font-size:13px}}</style>';
    if (!src.includes('</head>')) throw new Error('Could not add horizontal team chart styles: document head not found');
    src = src.replace('</head>', css + '</head>');
  }
  const oldMarkup = '<div class="panel"><h2>Impacts by team</h2><div class="chartwrap"><div id="teamPie" class="donut"><div class="donutcenter"><b id="teamPieTotal">0</b><small>Findings</small></div></div><div id="teamLegend" class="legend"></div></div></div>';
  const newMarkup = '<div class="panel"><h2>Impacts by team</h2><div id="teamBarChart" class="team-bar-chart" role="region" aria-label="Flagged impact findings by team" aria-live="polite"></div></div>';
  if (!src.includes('teamBarChart')) {
    if (!src.includes(oldMarkup)) throw new Error('Could not find dashboard team pie chart markup');
    src = src.replace(oldMarkup, newMarkup);
  }
  const oldRender = "const teamCounts=sums.filter(x=>x.n>0),teamTotal=teamCounts.reduce((a,x)=>a+x.n,0),palette=['#3b82f6','#14b8a6','#f59e0b','#8b5cf6','#ef4444','#06b6d4','#84cc16','#f97316'];let angle=0;const slices=teamCounts.map((x,i)=>{const span=teamTotal?x.n/teamTotal*360:0,part=`${palette[i%palette.length]} ${angle}deg ${angle+span}deg`;angle+=span;return part});document.getElementById('teamPie').style.background=teamTotal?`conic-gradient(${slices.join(',')})`:'conic-gradient(var(--line) 0deg 360deg)';document.getElementById('teamPieTotal').textContent=teamTotal;document.getElementById('teamLegend').innerHTML=teamCounts.map((x,i)=>`<div class=\"legendrow\"><i class=\"legenddot\" style=\"background:${palette[i%palette.length]}\"></i><span>${esc(x.t.name)}</span><b style=\"margin-left:auto\">${x.n}</b></div>`).join('')||'<span class=\"sub\">No assigned findings yet</span>'";
  const newRender = "const teamCounts=sums.filter(x=>x.n>0).sort((a,b)=>b.n-a.n||a.t.name.localeCompare(b.t.name)),teamTotal=teamCounts.reduce((a,x)=>a+x.n,0),palette=['#3b82f6','#14b8a6','#f59e0b','#8b5cf6','#ef4444','#06b6d4','#84cc16','#f97316'],maxTeam=Math.max(1,...teamCounts.map(x=>x.n));const chart=document.getElementById('teamBarChart');if(chart){chart.innerHTML=teamCounts.length?'<div class=\"team-chart-summary\"><strong>'+teamTotal+'</strong><span>flagged findings across '+teamCounts.length+' '+(teamCounts.length===1?'team':'teams')+' · Click a bar to filter</span></div><div class=\"team-chart-list\">'+teamCounts.map((x,i)=>{const pct=teamTotal?x.n/teamTotal*100:0,width=x.n/maxTeam*100,color=palette[i%palette.length];return '<button type=\"button\" class=\"team-chart-row'+(teamFilter===x.t.id?' is-selected':'')+'\" data-team-filter=\"'+esc(x.t.id)+'\" title=\"Filter dashboard by '+esc(x.t.name)+': '+x.n+' findings ('+pct.toFixed(1)+'%)\"><span class=\"team-chart-label\"><i class=\"team-chart-dot\" style=\"background:'+color+'\"></i><span>'+esc(x.t.name)+'</span></span><span class=\"team-chart-track\"><i class=\"team-chart-fill\" style=\"width:'+width.toFixed(1)+'%;background:'+color+'\"></i></span><span class=\"team-chart-value\"><b>'+x.n+'</b><small>'+pct.toFixed(1)+'%</small></span></button>'}).join('')+'</div>':'<div class=\"empty\">No flagged findings for the selected filters.</div>';chart.querySelectorAll('[data-team-filter]').forEach(row=>row.addEventListener('click',()=>{const filter=document.getElementById('dashTeam');if(!filter)return;filter.value=filter.value===row.dataset.teamFilter?'':row.dataset.teamFilter;render()}))}";
  if (src.includes('teamPie')) {
    if (!src.includes(oldRender)) throw new Error('Could not find dashboard team pie chart rendering logic');
    src = src.replace(oldRender, newRender);
  }
  fs.writeFileSync(file, src);
}


patch(
  'server.js',
  'AbortSignal.timeout(600000)',
  "const response=await fetch(EPSS_CSV,{headers:{'user-agent':'ThreatAdvisoryManagement/4.7.6','accept':'application/gzip, application/octet-stream'}});",
  "const response=await fetch(EPSS_CSV,{headers:{'user-agent':'ThreatAdvisoryManagement/4.7.6','accept':'application/gzip, application/octet-stream'},signal:AbortSignal.timeout(600000)});",
  'add a ten-minute timeout to the FIRST EPSS dataset download'
);
patch(
  'server.js',
  'epssNextSyncOnSuccessfulDataset',
  "settings.epssLastSync=new Date().toISOString();settings.epssScoreDate=scoreDate||new Date().toISOString().slice(0,10);",
  "settings.epssLastSync=new Date().toISOString();settings.epssNextSync=new Date(Date.now()+24*60*60*1000).toISOString();settings.epssScoreDate=scoreDate||new Date().toISOString().slice(0,10);",
  'set the next daily EPSS run after every successful dataset synchronization'
);


{
  const file = path.join(process.cwd(), 'public/index.html');
  let src = fs.readFileSync(file, 'utf8');
  const newStatus = "const statusCounts=statuses.map(st=>({st,n:dashRows.filter(x=>(x.status||'Open')===st).length})),statusTotal=dashRows.length,maxStatus=Math.max(1,...statusCounts.map(x=>x.n)),statusColors={'Open':'#3b82f6','In Progress':'#f59e0b','Patched':'#16a34a','Accepted risk':'#8b5cf6','False positive':'#64748b','N/A':'#94a3b8'},statusHost=document.getElementById('statusTrend');if(statusHost){statusHost.innerHTML='<div class=\"status-chart-head\"><strong>'+statusTotal+'</strong><span>findings by action status · Click a bar to filter</span></div><div class=\"status-chart-list\">'+statusCounts.map(x=>{const pct=statusTotal?x.n/statusTotal*100:0,color=statusColors[x.st]||'#64748b';return '<button type=\"button\" class=\"status-chart-row'+(statusFilter===x.st?' is-selected':'')+'\" data-status-filter=\"'+esc(x.st)+'\" title=\"Filter dashboard by '+esc(x.st)+': '+x.n+' findings ('+pct.toFixed(1)+'%)\"><span class=\"status-chart-label\">'+esc(x.st)+'</span><span class=\"status-chart-track\"><i style=\"width:'+(x.n/maxStatus*100).toFixed(1)+'%;background:'+color+'\"></i></span><span class=\"status-chart-value\"><b>'+x.n+'</b><small>'+pct.toFixed(1)+'%</small></span></button>'}).join('')+'</div>';statusHost.querySelectorAll('[data-status-filter]').forEach(row=>row.addEventListener('click',()=>{const filter=document.getElementById('dashStatus');if(!filter)return;filter.value=filter.value===row.dataset.statusFilter?'':row.dataset.statusFilter;render()}))}";
  if (!src.includes('data-status-filter')) {
    const begin = src.indexOf('const statusCounts=statuses.map(');
    const markerEnd = ".join('');";
    const finish = src.indexOf(markerEnd,begin);
    if (begin<0||finish<0) throw new Error('Could not upgrade dashboard remediation status chart');
    src = src.slice(0,begin)+newStatus+';'+src.slice(finish+markerEnd.length);
  }
  if (!src.includes('interactive-dashboard-chart-styles')) {
    const css = '<style id="interactive-dashboard-chart-styles">.team-chart-row{display:grid;grid-template-columns:minmax(110px,180px) minmax(80px,1fr) 66px;align-items:center;gap:13px;width:100%;padding:5px 6px;border:1px solid transparent;border-radius:10px;background:transparent;text-align:left;color:inherit;cursor:pointer}.team-chart-row:hover,.team-chart-row:focus-visible,.team-chart-row.is-selected{background:#f2f6ff;border-color:#d6e3ff;outline:none}.team-chart-label{min-width:0;display:flex;align-items:center;gap:8px;font-size:12px;font-weight:650;color:#344054}.team-chart-label span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.team-chart-track{display:block;height:13px;border-radius:999px;background:#edf1f7;overflow:hidden}.team-chart-fill{display:block;height:100%;border-radius:999px;min-width:3px;transition:width .3s ease}.team-chart-value{display:flex;align-items:flex-end;flex-direction:column;line-height:1.2}.team-chart-value b{font-size:14px;color:var(--ink)}.team-chart-value small{font-size:10px;color:var(--muted);margin-top:3px}.status-chart-head{display:flex;align-items:baseline;gap:10px;margin:4px 0 16px}.status-chart-head strong{font-size:27px;line-height:1.1;color:var(--ink)}.status-chart-head span{font-size:11px;color:var(--muted)}.status-chart-list{display:grid;gap:9px}.status-chart-row{display:grid;grid-template-columns:minmax(95px,130px) minmax(60px,1fr) 58px;align-items:center;gap:10px;width:100%;padding:7px 6px;border:1px solid transparent;border-radius:9px;background:transparent;text-align:left;cursor:pointer}.status-chart-row:hover,.status-chart-row:focus-visible,.status-chart-row.is-selected{background:#f8fafc;border-color:#dce3ed;outline:none}.status-chart-label{font-size:12px;font-weight:600;color:#344054}.status-chart-track{display:block;height:11px;border-radius:99px;background:#edf1f7;overflow:hidden}.status-chart-track i{display:block;height:100%;border-radius:99px;transition:width .3s ease}.status-chart-value{display:flex;align-items:flex-end;flex-direction:column;line-height:1.15}.status-chart-value b{font-size:13px;color:var(--ink)}.status-chart-value small{font-size:10px;color:var(--muted)}.team-chart-list{gap:9px}@media(max-width:560px){.team-chart-row{grid-template-columns:minmax(82px,115px) minmax(45px,1fr) 48px;gap:8px}.status-chart-row{grid-template-columns:minmax(75px,95px) minmax(35px,1fr) 48px;gap:7px}}</style>';
    if (!src.includes('</head>')) throw new Error('Could not add interactive dashboard chart styles');
    src = src.replace('</head>',css+'</head>');
  }
  fs.writeFileSync(file,src);
}


{
  const file = path.join(process.cwd(), 'public/index.html');
  let src = fs.readFileSync(file, 'utf8');
  const replacement = "async function loadEpssStatus(){\n const el=document.getElementById('epssSyncStatus');if(!el)return;\n try{\n  const s=await api('/api/epss/status'),fmt=value=>value?new Date(value).toLocaleString():'Not available';\n  const enabled=!!s.enabled,status=String(s.lastStatus||'Not run'),statusClass=status==='Successful'?'is-ok':status==='Failed'?'is-error':status==='Running'?'is-running':'is-idle';\n  el.className='epss-status-card';\n  el.innerHTML='<div class=\"epss-status-head\"><div><span class=\"epss-kicker\">FIRST EXPLOIT PREDICTION SCORING SYSTEM</span><div class=\"epss-status-title\"><b>'+(enabled?'Automatic daily sync is enabled':'Automatic daily sync is paused')+'</b><span class=\"epss-status-pill '+statusClass+'\">'+esc(status)+'</span></div><div class=\"epss-status-muted\">Full dataset synchronization · Every '+Number(s.intervalHours||24)+' hours'+(enabled?'':' · Enable FIRST EPSS in Source Catalog to resume')+'</div></div><div class=\"epss-next-run\"><span>Next scheduled run</span><b>'+(enabled?fmt(s.nextSync):'Paused')+'</b></div></div><div class=\"epss-metrics\"><div><span>Dataset score date</span><b>'+esc(s.scoreDate||'Not synchronized')+'</b></div><div><span>Last successful sync</span><b>'+esc(fmt(s.lastSync))+'</b></div><div><span>Scores downloaded</span><b>'+Number(s.scoresDownloaded||0).toLocaleString()+'</b></div><div><span>Advisories updated</span><b>'+Number(s.advisoriesUpdated||0).toLocaleString()+'</b></div><div><span>Impact rows updated</span><b>'+Number(s.resultsUpdated||0).toLocaleString()+'</b></div></div>'+(s.lastError?'<div class=\"epss-error-note\">'+esc(s.lastError)+'</div>':'');\n }catch(e){el.className='notice';el.textContent='Could not load EPSS status: '+e.message}\n}";
  if (!src.includes('epss-status-head')) {
    const begin = src.indexOf('async function loadEpssStatus()');
    const end = src.indexOf('\nasync function refreshEpss()',begin);
    if (begin<0||end<0) throw new Error('Could not locate FIRST EPSS status display');
    src = src.slice(0,begin)+replacement+src.slice(end);
  }
  if (!src.includes('epss-status-ui')) {
    if (!src.includes('</head>')) throw new Error('Could not add EPSS status presentation styles');
    src = src.replace('</head>',"<style id=\"epss-status-ui\">.epss-status-card{padding:16px;border:1px solid #e5eaf2;border-radius:13px;background:linear-gradient(145deg,#fbfdff,#f3f7ff)}.epss-status-head{display:flex;justify-content:space-between;align-items:flex-start;gap:18px;flex-wrap:wrap}.epss-kicker{font-size:10px;letter-spacing:.09em;font-weight:750;color:#64748b}.epss-status-title{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:7px 0}.epss-status-title>b{font-size:16px;color:#172033}.epss-status-pill{display:inline-flex;align-items:center;padding:4px 9px;border-radius:999px;font-size:10px;font-weight:750}.epss-status-pill.is-ok{background:#dcfce7;color:#166534}.epss-status-pill.is-error{background:#fee2e2;color:#991b1b}.epss-status-pill.is-running{background:#dbeafe;color:#1d4ed8}.epss-status-pill.is-idle{background:#e2e8f0;color:#475569}.epss-status-muted{font-size:11px;color:#64748b}.epss-next-run{min-width:190px;padding:10px 12px;border:1px solid #dce6f5;border-radius:10px;background:#fff}.epss-next-run span,.epss-metrics span{display:block;font-size:10px;color:#64748b}.epss-next-run b{display:block;margin-top:5px;font-size:12px;color:#1e293b}.epss-metrics{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin-top:15px}.epss-metrics>div{padding:10px;background:#fff;border:1px solid #e8edf4;border-radius:9px;min-width:0}.epss-metrics b{display:block;margin-top:5px;font-size:14px;color:#172033;overflow-wrap:anywhere}.epss-error-note{margin-top:11px;padding:9px 11px;border-radius:8px;background:#fff1f2;color:#9f1239;font-size:11px;overflow-wrap:anywhere}@media(max-width:700px){.epss-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.epss-metrics>div:last-child{grid-column:1/-1}}@media(max-width:420px){.epss-status-card{padding:11px}.epss-metrics{grid-template-columns:1fr 1fr}}</style>"+'</head>');
  }
  if(src.includes("async function refreshEpss(){const el=document.getElementById('epssSyncStatus');if(el)el.textContent='Downloading and validating the latest FIRST EPSS dataset. Please keep this page open…';")) src=src.replace("async function refreshEpss(){const el=document.getElementById('epssSyncStatus');if(el)el.textContent='Downloading and validating the latest FIRST EPSS dataset. Please keep this page open…';","async function refreshEpss(){const el=document.getElementById('epssSyncStatus');if(el)el.textContent='The server is downloading and validating the latest FIRST EPSS dataset…';");
  fs.writeFileSync(file,src);
}


patch(
  'public/index.html',
  'Daily (independent)',
  "src.enabled?'Every '+globalInterval+' min (global)':'—'",
  "src.enabled?(src.id==='epss'?'Daily (independent)':'Every '+globalInterval+' min (global)'):'—'",
  'show FIRST EPSS as an independent daily source'
);


patch(
  'public/index.html',
  'General threat sources use the global interval',
  'All enabled threat sources are checked together using this single global interval.',
  'General threat sources use the global interval; FIRST EPSS runs independently every 24 hours.',
  'clarify the independent EPSS cadence in the source panel'
);
