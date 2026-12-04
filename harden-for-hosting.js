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



{
 const file=path.join(process.cwd(),'public/index.html');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('id="professional-ui-design-system"')){
  const styleTag='<style id="professional-ui-design-system">'+":root{--bg:#f5f7fb;--panel:#fff;--surface:#f8faff;--ink:#172033;--muted:#667085;--line:#e6eaf1;--nav:#101b31;--blue:#4568f5;--accent:#4568f5;--red:#b42318;--orange:#b54708;--green:#027a48;--radius-sm:9px;--radius-md:13px;--radius-lg:17px;--shadow-sm:0 2px 8px rgba(16,24,40,.04);--shadow-md:0 8px 24px rgba(16,24,40,.07);--shadow-lg:0 24px 64px rgba(16,24,40,.18);--focus:0 0 0 3px rgba(69,104,245,.22)}html{scroll-behavior:smooth}body{font-family:Inter,ui-sans-serif,system-ui,-apple-system,\"Segoe UI\",sans-serif;background:var(--bg);color:var(--ink);letter-spacing:-.01em}h1,h2,h3,.brand,#title{font-family:Manrope,Inter,ui-sans-serif,system-ui,sans-serif;letter-spacing:-.035em}button,input,select,textarea{font:inherit}.top{background:var(--panel);border-color:var(--line);color:var(--ink);box-shadow:0 3px 18px rgba(16,24,40,.045)}.content{max-width:1760px}.page>.head{background:rgba(245,247,251,.94);border-color:var(--line)}.card,.panel{background:var(--panel);border-color:var(--line);border-radius:var(--radius-md);box-shadow:var(--shadow-sm)}.card{transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease}.card:hover{transform:translateY(-2px);box-shadow:var(--shadow-md);border-color:#d8e1f0}.panel{transition:border-color .2s ease,box-shadow .2s ease}.panel h2{font-size:15px;font-weight:720;color:var(--ink)}.metric{font-family:Manrope,Inter,ui-sans-serif,system-ui,sans-serif;font-variant-numeric:tabular-nums;letter-spacing:-.045em}.btn{position:relative;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:36px;border-radius:10px;padding:8px 13px;background:var(--panel);color:var(--ink);border:1px solid var(--line);font-weight:650;transition:transform .16s ease,box-shadow .16s ease,border-color .16s ease,background .16s ease,color .16s ease}.btn:hover:not(:disabled){transform:translateY(-1px);box-shadow:var(--shadow-sm);border-color:#c8d3e4}.btn:active:not(:disabled){transform:translateY(0) scale(.985);box-shadow:none}.btn.primary{background:linear-gradient(135deg,#3b5de8,#304fc7);border-color:#4568f5;color:#fff;box-shadow:0 4px 12px rgba(69,104,245,.2)}.btn.primary:hover:not(:disabled){background:linear-gradient(135deg,#3557d7,#2946b8);box-shadow:0 7px 18px rgba(69,104,245,.25)}.btn.danger{color:#b42318}.btn:disabled{cursor:not-allowed;transform:none;box-shadow:none}input,select,textarea{background:var(--panel);color:var(--ink);border:1px solid #d9e0eb;border-radius:10px;transition:border-color .16s ease,box-shadow .16s ease,background .16s ease}input:hover,select:hover,textarea:hover{border-color:#bdc9dc}input:focus,select:focus,textarea:focus{outline:none;border-color:#6685ff;box-shadow:var(--focus)}input[aria-invalid=true],select[aria-invalid=true],textarea[aria-invalid=true]{border-color:#d92d20;box-shadow:0 0 0 3px rgba(217,45,32,.10)}label{color:var(--ink)}.field label{font-weight:620;color:var(--muted)}a{color:#4568d8;text-underline-offset:3px}a:hover{text-decoration-thickness:2px}th{background:#f6f8fc;color:#667085}td{border-color:var(--line)}tbody tr{transition:background .14s ease}tbody tr:hover{background:#f8faff}.tablewrap{border:1px solid var(--line);border-radius:11px}.tablewrap table{border:0}.empty{border:1px dashed var(--line);border-radius:12px;background:var(--surface);padding:34px 18px}.notice{border:1px solid #dce7ff;background:#f2f6ff;color:#344b82;border-radius:10px}.feedrow{border-color:var(--line)}.modalback,.authback{background:rgba(10,18,34,.58);backdrop-filter:blur(5px)}.modal,.authbox{background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:var(--radius-lg);box-shadow:var(--shadow-lg)}.modal h2,.authbox h1{color:var(--ink)}.teamtag{background:#edf2ff;color:#344b82}.theme-toggle{white-space:nowrap}.theme-toggle .theme-icon{font-size:16px;line-height:1}.theme-toggle .theme-label{font-size:11px}#themeToggle{min-width:80px}#toastHost{position:fixed;right:20px;bottom:20px;z-index:12000;display:grid;gap:9px;width:min(380px,calc(100vw - 28px));pointer-events:none}.ui-toast{display:flex;align-items:flex-start;gap:10px;padding:12px 14px;border:1px solid var(--line);border-radius:12px;background:var(--panel);color:var(--ink);box-shadow:var(--shadow-lg);font-size:12px;line-height:1.45;pointer-events:auto;animation:toast-in .22s ease both}.ui-toast:before{content:\"\";width:8px;height:8px;margin-top:4px;border-radius:50%;background:#64748b;flex:0 0 auto}.ui-toast.success:before{background:#16a34a}.ui-toast.error:before{background:#dc2626}.ui-toast.info:before{background:#3b82f6}.ui-toast button{margin-left:auto;border:0;background:transparent;color:var(--muted);font-size:16px;cursor:pointer;padding:0 2px}#apiProgress{position:fixed;top:0;left:0;width:100%;height:3px;z-index:13000;opacity:0;pointer-events:none;transition:opacity .18s ease}#apiProgress:after{content:\"\";display:block;height:100%;width:38%;background:linear-gradient(90deg,#4568f5,#23b5a5);border-radius:0 99px 99px 0;transform:translateX(-110%)}#apiProgress.active{opacity:1}#apiProgress.active:after{animation:api-progress 1.1s ease-in-out infinite}.btn.is-loading{pointer-events:none;opacity:.82}.btn.is-loading:before{content:\"\";width:12px;height:12px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:ui-spin .7s linear infinite}.skip-link{position:fixed;top:8px;left:8px;z-index:15000;padding:9px 13px;border-radius:8px;background:#172033;color:#fff;transform:translateY(-150%)}.skip-link:focus{transform:translateY(0)}:focus-visible{outline:3px solid rgba(69,104,245,.65);outline-offset:2px}button:focus:not(:focus-visible){outline:none}.page.active{animation:page-in .24s ease both}.ui-reveal{opacity:0;transform:translateY(9px);transition:opacity .36s ease,transform .36s ease}.ui-reveal.is-visible{opacity:1;transform:none}.team-chart-row,.status-chart-row{transition:background .16s ease,border-color .16s ease,transform .16s ease}.team-chart-row:hover,.status-chart-row:hover{transform:translateX(2px)}@keyframes page-in{from{opacity:.55;transform:translateY(5px)}to{opacity:1;transform:none}}@keyframes toast-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}@keyframes ui-spin{to{transform:rotate(360deg)}}@keyframes api-progress{0%{transform:translateX(-110%)}55%{transform:translateX(160%)}100%{transform:translateX(290%)}}html[data-theme=dark]{color-scheme:dark;--bg:#0b1120;--panel:#121b2c;--surface:#172338;--ink:#e8edf6;--muted:#a0aec0;--line:#2b374b;--nav:#090f1d;--blue:#7793ff;--accent:#7793ff;--red:#ff7777;--orange:#ffb86b;--green:#5ad6a0;--shadow-sm:0 2px 10px rgba(0,0,0,.16);--shadow-md:0 8px 26px rgba(0,0,0,.25);--shadow-lg:0 24px 64px rgba(0,0,0,.48)}html[data-theme=dark] body{background:radial-gradient(ellipse at 15% 0%,#14213a 0%,#0b1120 45%);color:var(--ink)}html[data-theme=dark] .top{background:#10192a;border-color:var(--line);color:var(--ink)}html[data-theme=dark] .side{background:linear-gradient(180deg,#090f1d,#111d32);box-shadow:8px 0 30px rgba(0,0,0,.18)}html[data-theme=dark] .page>.head{background:rgba(11,17,32,.93);border-color:var(--line)}html[data-theme=dark] .card,html[data-theme=dark] .panel,html[data-theme=dark] .modal,html[data-theme=dark] .authbox{background:var(--panel);border-color:var(--line);color:var(--ink)}html[data-theme=dark] .card:hover{border-color:#40516d}html[data-theme=dark] input,html[data-theme=dark] select,html[data-theme=dark] textarea{background:#0e1727;border-color:#39465c;color:var(--ink)}html[data-theme=dark] input::placeholder,html[data-theme=dark] textarea::placeholder{color:#91a0b6}html[data-theme=dark] th{background:#1a263a;color:#afbbcd;border-color:var(--line)}html[data-theme=dark] td{border-color:var(--line);color:#dce4f0}html[data-theme=dark] tbody tr:hover{background:#18253a}html[data-theme=dark] .tablewrap{border-color:var(--line)}html[data-theme=dark] .empty{background:#101a2b;border-color:#34445d;color:var(--muted)}html[data-theme=dark] .notice{background:#172b48;border-color:#2d4a74;color:#c7d8f7}html[data-theme=dark] .sub,html[data-theme=dark] .userchip,html[data-theme=dark] .card label,html[data-theme=dark] .field label{color:var(--muted)}html[data-theme=dark] a{color:#9db4ff}html[data-theme=dark] .teamtag{background:#243552;color:#c6d7ff}html[data-theme=dark] .p-red{background:#4b252b;color:#ffb4b4}html[data-theme=dark] .p-orange{background:#4a3421;color:#ffd09b}html[data-theme=dark] .p-yellow{background:#49401f;color:#f8df8a}html[data-theme=dark] .p-green{background:#173d33;color:#9ce8c2}html[data-theme=dark] .p-grey{background:#293548;color:#c0cad9}html[data-theme=dark] .red{color:#ff8585}html[data-theme=dark] .orange{color:#ffc17f}html[data-theme=dark] .green{color:#6de0ad}html[data-theme=dark] .team-chart-label,html[data-theme=dark] .status-chart-label{color:#d8e1ef}html[data-theme=dark] .team-chart-track,html[data-theme=dark] .status-chart-track{background:#29384e}html[data-theme=dark] .team-chart-row:hover,html[data-theme=dark] .team-chart-row.is-selected{background:#1b2c49;border-color:#354c71}html[data-theme=dark] .status-chart-row:hover,html[data-theme=dark] .status-chart-row.is-selected{background:#1a293f;border-color:#35445c}html[data-theme=dark] .team-chart-summary strong,html[data-theme=dark] .team-chart-value b,html[data-theme=dark] .status-chart-head strong,html[data-theme=dark] .status-chart-value b{color:var(--ink)}html[data-theme=dark] .epss-status-card{background:linear-gradient(145deg,#14223a,#101a2b);border-color:#2b3d58}html[data-theme=dark] .epss-status-title>b,html[data-theme=dark] .epss-next-run b,html[data-theme=dark] .epss-metrics b{color:var(--ink)}html[data-theme=dark] .epss-next-run,html[data-theme=dark] .epss-metrics>div{background:#111c2e;border-color:#2b3b52}html[data-theme=dark] .epss-status-muted,html[data-theme=dark] .epss-kicker,html[data-theme=dark] .epss-next-run span,html[data-theme=dark] .epss-metrics span{color:#a8b6ca}html[data-theme=dark] .ui-toast{background:#172338;border-color:#34445d;color:var(--ink)}html[data-theme=dark] .ui-toast button{color:#bac6d7}html[data-theme=dark] .btn:not(.primary){background:#172338;border-color:#35445a;color:#e2eaf5}html[data-theme=dark] .btn:not(.primary):hover{background:#20304a;border-color:#4b5f7e}html[data-theme=dark] .modalback,html[data-theme=dark] .authback{background:rgba(0,0,0,.68)}html[data-theme=dark] ::selection{background:#3b568b;color:white}@media(max-width:950px){.shell{grid-template-columns:1fr}.side{padding:13px 14px 8px}.nav{display:flex;gap:4px;overflow-x:auto;overscroll-behavior-x:contain;scrollbar-width:thin;padding-bottom:4px}.nav button{flex:0 0 auto;min-height:38px}.top{padding:0 18px}.content{padding:20px}}@media(max-width:560px){.side{padding:10px 10px 6px}.brand{font-size:15px;margin:2px 8px}.brand small{display:none}.nav{margin:8px 0 0}.nav button{padding:9px 11px;font-size:11px}.top{height:auto;min-height:60px;padding:9px 12px;gap:8px}.top>#title{font-size:14px}.right{gap:5px;flex-wrap:wrap;justify-content:flex-end}.userchip{display:none}#themeToggle{min-width:38px;padding:7px 9px}#themeToggle .theme-label{display:none}.content{padding:13px}.page>.head{top:60px}.cards{gap:9px}.card,.panel{padding:14px}#toastHost{right:10px;bottom:10px;width:calc(100vw - 20px)}}@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important;scroll-behavior:auto!important}.ui-reveal{opacity:1!important;transform:none!important}}"+'</style>';
  if(!src.includes('</head>'))throw new Error('Could not add the design system: document head not found');
  src=src.replace('</head>',styleTag+'</head>');
 }
 if(!src.includes('id="themeToggle"')){
  const anchor='<span class="userchip" id="who"></span>';
  const control='<button class="btn theme-toggle" id="themeToggle" type="button" aria-label="Switch to dark mode" aria-pressed="false" title="Switch to dark mode"><span class="theme-icon" aria-hidden="true">◐</span><span class="theme-label">Dark</span></button>';
  if(!src.includes(anchor))throw new Error('Could not add the light/dark mode control to the application header');
  src=src.replace(anchor,control+anchor);
 }
 if(!src.includes('class="skip-link"')){
  const main='<main class="main">';
  if(!src.includes(main))throw new Error('Could not add keyboard skip navigation');
  src=src.replace(main,'<a class="skip-link" href="#mainContent">Skip to main content</a>'+main);
  src=src.replace('<div class="content">','<div class="content" id="mainContent" tabindex="-1">');
 }
 if(!src.includes('id="toastHost"')){
  const injected='<div id="apiProgress" aria-hidden="true"></div><div id="toastHost" aria-live="polite" aria-atomic="false"></div><script>'+"(function(){'use strict';var root=document.documentElement,button=document.getElementById('themeToggle');function setTheme(theme,persist){root.setAttribute('data-theme',theme);if(persist){try{localStorage.setItem('tas_theme',theme)}catch(e){}}if(button){var dark=theme==='dark';button.setAttribute('aria-pressed',String(dark));button.setAttribute('aria-label',dark?'Switch to light mode':'Switch to dark mode');button.title=dark?'Switch to light mode':'Switch to dark mode';var icon=button.querySelector('.theme-icon'),label=button.querySelector('.theme-label');if(icon)icon.textContent=dark?'☼':'◐';if(label)label.textContent=dark?'Light':'Dark';}}setTheme(root.getAttribute('data-theme')||'light',false);if(button)button.addEventListener('click',function(){setTheme(root.getAttribute('data-theme')==='dark'?'light':'dark',true)});var toastHost=document.getElementById('toastHost');function toast(message,type){if(!toastHost)return;var text=String(message==null?'':message).trim();if(!text)return;var kind=type||(/fail|error|invalid|unable|could not|required|not found|denied|must be|only http|locked/i.test(text)?'error':(/saved|success|completed|created|updated|approved|deleted|removed|imported|generated/i.test(text)?'success':'info'));var el=document.createElement('div');el.className='ui-toast '+kind;el.setAttribute('role',kind==='error'?'alert':'status');var span=document.createElement('span');span.textContent=text;var close=document.createElement('button');close.type='button';close.setAttribute('aria-label','Dismiss notification');close.textContent='×';close.addEventListener('click',function(){el.remove()});el.appendChild(span);el.appendChild(close);toastHost.appendChild(el);window.setTimeout(function(){if(el.isConnected)el.remove()},5200);}window.showToast=toast;window.alert=function(message){toast(message)};var progress=document.getElementById('apiProgress'),nativeFetch=window.fetch.bind(window),pending=0,buttons=new Set(),releaseTimer;window.fetch=function(){var args=arguments,url=args[0] instanceof Request?args[0].url:String(args[0]||'');if(!/\\/api\\//.test(url))return nativeFetch.apply(window,args);pending++;if(progress)progress.classList.add('active');var active=document.activeElement;if(active&&active.tagName==='BUTTON'&&(active.closest('#app')||active.closest('#auth')||active.closest('#modalHost'))&&!active.disabled){active.classList.add('is-loading');active.setAttribute('aria-busy','true');buttons.add(active);}window.clearTimeout(releaseTimer);return nativeFetch.apply(window,args).finally(function(){pending=Math.max(0,pending-1);if(!pending)releaseTimer=window.setTimeout(function(){if(progress)progress.classList.remove('active');buttons.forEach(function(item){item.classList.remove('is-loading');item.removeAttribute('aria-busy')});buttons.clear();},160);});};document.body.classList.add('ui-ready');if(!window.matchMedia('(prefers-reduced-motion: reduce)').matches&&'IntersectionObserver' in window){var observer=new IntersectionObserver(function(entries){entries.forEach(function(entry){if(entry.isIntersecting){entry.target.classList.add('is-visible');observer.unobserve(entry.target);}});},{threshold:.08});function observeCards(scope){scope.querySelectorAll('.card,.panel').forEach(function(el){if(!el.classList.contains('ui-reveal')){el.classList.add('ui-reveal');observer.observe(el);}});}observeCards(document);var app=document.getElementById('app');if(app&&'MutationObserver' in window){new MutationObserver(function(records){records.forEach(function(record){record.addedNodes.forEach(function(node){if(node.nodeType===1){if(node.matches('.card,.panel')){node.classList.add('ui-reveal');observer.observe(node);}observeCards(node);}});});}).observe(app,{childList:true,subtree:true});}}window.addEventListener('unhandledrejection',function(event){if(event.reason&&event.reason.message)toast(event.reason.message,'error');});})();"+'</script>';
  src=src.replace('</body>',injected+'</body>');
 }
 if(!src.includes('id="theme-preload"')){
  src=src.replace('</head>','<script id="theme-preload">'+"(function(){try{var saved=localStorage.getItem('tas_theme');var theme=saved==='dark'||saved==='light'?saved:(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');document.documentElement.setAttribute('data-theme',theme);}catch(e){document.documentElement.setAttribute('data-theme','light');}})();"+'</script></head>');
 }
 const required=['id="professional-ui-design-system"','id="themeToggle"','class="skip-link"','id="toastHost"','id="apiProgress"','id="theme-preload"'];
 const missing=required.filter(value=>!src.includes(value));
 if(missing.length)throw new Error('Professional UI enhancements missing: '+missing.join(', '));
 const toastPos=src.indexOf('id="toastHost"'),scriptStart=src.indexOf('<script>',toastPos),scriptEnd=src.indexOf('</script>',scriptStart);
 if(toastPos<0||scriptStart<0||scriptEnd<0)throw new Error('Could not validate UI interaction script');
 new (require('node:vm').Script)(src.slice(scriptStart+8,scriptEnd),{filename:'professional-ui-interactions.js'});
 console.log('Applied professional responsive UI, theme toggle, accessibility, loading feedback and toast notifications');
 fs.writeFileSync(file,src);
}


{
 const file=path.join(process.cwd(),'public/index.html');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('id="sidebarCollapse"')){
  const sideHeader='<aside class="side"><div class="brand">Threat Advisory<br>Management<!-- BRANDING_LABEL_REMOVED --></div><nav class="nav">';
  const sideHeaderWithToggle='<aside class="side" id="appSidebar"><div class="sidehead"><div class="brand">Threat Advisory<br>Management<!-- BRANDING_LABEL_REMOVED --></div><button type="button" class="side-toggle" id="sidebarCollapse" title="Hide sidebar" aria-label="Hide sidebar" aria-expanded="true">‹</button></div><nav class="nav">';
  if(!src.includes(sideHeader))throw new Error('Could not locate the sidebar brand/header after the branding step');
  src=src.replace(sideHeader,sideHeaderWithToggle);
 }
 if(!src.includes('id="sidebarExpand"')){
  const topbar='<header class="top">';
  const expand='<button type="button" id="sidebarExpand" class="sidebar-expand hidden" title="Show sidebar" aria-label="Show sidebar" aria-expanded="false">☰</button>';
  if(!src.includes(topbar))throw new Error('Could not locate the top navigation bar to place the sidebar restore control');
  src=src.replace(topbar,topbar+expand);
 }
 if(!src.includes('id="sidebar-only-collapse-layout"')){
  const css='<style id="sidebar-only-collapse-layout">.sidehead{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}.sidehead .brand{flex:1;min-width:0}.side-toggle{flex:0 0 30px;width:30px;height:30px;padding:0;border:1px solid #ffffff2b;border-radius:8px;background:#ffffff10;color:#fff;font-size:21px;line-height:1;cursor:pointer}.side-toggle:hover{background:#ffffff24}.top{display:flex;align-items:center;min-width:0}#title{flex:1;min-width:0}.sidebar-expand{position:static;flex:0 0 38px;width:38px;height:38px;margin:0 12px 0 0;border:1px solid #dce3ef;border-radius:10px;background:#fff;color:#24334d;box-shadow:0 5px 18px #1823381c;font-size:18px;cursor:pointer}.sidebar-expand:hover{background:#f3f6ff;border-color:#b8c8ff}#app.shell.sidebar-collapsed{grid-template-columns:minmax(0,1fr)!important}#app.shell.sidebar-collapsed>.side{display:none!important;width:0!important;min-width:0!important}#app.shell.sidebar-collapsed>.main{grid-column:1;min-width:0;width:100%}@media(max-width:950px){#app.shell{grid-template-columns:1fr}#app.shell.sidebar-collapsed{grid-template-columns:1fr!important}#app.shell.sidebar-collapsed>.side{display:none!important}}</style>';
  if(!src.includes('</head>'))throw new Error('Could not add sidebar-only collapse styles: document head is missing');
  src=src.replace('</head>',css+'</head>');
 }
 if(!src.includes('id="sidebar-only-collapse-script"')){
  const js="(function(){var app=document.getElementById('app'),collapse=document.getElementById('sidebarCollapse'),expand=document.getElementById('sidebarExpand');if(!app||!collapse||!expand)return;function setCollapsed(value,persist){var hidden=!!value;app.classList.toggle('sidebar-collapsed',hidden);expand.classList.toggle('hidden',!hidden);collapse.setAttribute('aria-expanded',String(!hidden));expand.setAttribute('aria-expanded',String(hidden));collapse.setAttribute('aria-label',hidden?'Sidebar hidden':'Hide sidebar');collapse.title=hidden?'Sidebar hidden':'Hide sidebar';if(persist){try{localStorage.setItem('tas_sidebar_collapsed',hidden?'1':'0')}catch(e){}}}collapse.addEventListener('click',function(){setCollapsed(true,true)});expand.addEventListener('click',function(){setCollapsed(false,true)});var saved=false;try{saved=localStorage.getItem('tas_sidebar_collapsed')==='1'}catch(e){}setCollapsed(saved,false);})();";
  new (require('node:vm').Script)(js,{filename:'sidebar-only-collapse.js'});
  src=src.replace('</body>','<script id="sidebar-only-collapse-script">'+js+'</script></body>');
 }
 if(src.includes('id="sidebarToggle"'))throw new Error('Legacy top-bar sidebar toggle remains in the page');
 fs.writeFileSync(file,src);
 const packagePath=path.join(process.cwd(),'package.json');
 if(fs.existsSync(packagePath)){const pkg=JSON.parse(fs.readFileSync(packagePath,'utf8'));pkg.version='4.8.1';fs.writeFileSync(packagePath,JSON.stringify(pkg,null,2)+'\n');}
 const readmePath=path.join(process.cwd(),'README.txt');
 if(fs.existsSync(readmePath)){let readme=fs.readFileSync(readmePath,'utf8');readme=readme.replace('Version 4.8.0','Version 4.8.1');fs.writeFileSync(readmePath,readme);}
 console.log('Applied sidebar-only collapse and restore controls inside the navigation sidebar');
}



{
 const file=path.join(process.cwd(),'public/index.html');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('dashboard-watchlist-data-merge-v2')){
  const begin=src.indexOf("const criticalLimit=Number(document.getElementById('dashCriticalLimit')");
  const end=src.indexOf('\nconst invTeamSelect',begin);
  if(begin<0||end<0)throw new Error('Could not locate the dashboard High-risk CVE / EPSS watchlist renderer');
  src=src.slice(0,begin)+"/* dashboard-watchlist-data-merge-v2 */\nconst criticalLimit=Number(document.getElementById('dashCriticalLimit')?.value)||10;\nconst watchRules=db.priorityRules||{},watchThreshold=Number(watchRules.epssThreshold??0.1);\nconst watchPriority=x=>{\n const rawCvss=x.cvss,rawEpss=x.epss,hasCvss=rawCvss!==undefined&&rawCvss!==null&&rawCvss!==''&&Number.isFinite(Number(rawCvss)),hasEpss=rawEpss!==undefined&&rawEpss!==null&&rawEpss!==''&&Number.isFinite(Number(rawEpss)),cvss=hasCvss?Number(rawCvss):null,epss=hasEpss?Number(rawEpss):null;\n if(x.kev===true||String(x.kev||'').toLowerCase()==='yes')return 'Critical';\n if(hasCvss&&cvss>=Number(watchRules.critical?.cvss??9))return 'Critical';\n if(hasCvss&&cvss>=Number(watchRules.high?.cvss??7))return hasEpss&&epss>=watchThreshold?'Critical':'High';\n if(hasCvss&&cvss>=Number(watchRules.medium?.cvss??4))return hasEpss&&epss>=watchThreshold?'High':'Medium';\n if(hasCvss&&cvss>=Number(watchRules.low?.cvss??0.1))return hasEpss&&epss>=watchThreshold?'Medium':'Low';\n if(!hasCvss&&hasEpss&&epss>=watchThreshold)return 'High';\n return hasCvss?'Low':'Unrated';\n};\nconst watchKey=x=>{const cve=String(x.cve||x.advisoryId||'').trim().toUpperCase();return cve?cve+'|'+String(x.component||'').trim().toLowerCase():''};\nconst advisoryByKey=new Map();\n(db.advisories||[]).forEach(a=>{const key=watchKey(a);if(key&&!advisoryByKey.has(key))advisoryByKey.set(key,a)});\nconst matchedAdvisories=new Set(),watchCandidates=[];\n(db.results||[]).forEach(row=>{\n const key=watchKey(row),advisory=key?advisoryByKey.get(key):null;\n if(key&&advisory)matchedAdvisories.add(key);\n const preferred=(value,fallback)=>value!==undefined&&value!==null&&value!==''?value:fallback;\n watchCandidates.push(advisory?{...advisory,...row,cvss:preferred(row.cvss,advisory.cvss),epss:preferred(row.epss,advisory.epss),epssPercentile:preferred(row.epssPercentile,advisory.epssPercentile),kev:preferred(row.kev,advisory.kev),component:preferred(row.component,advisory.component),source:preferred(row.source,advisory.source)}:row);\n});\nadvisoryByKey.forEach((advisory,key)=>{if(!matchedAdvisories.has(key))watchCandidates.push({...advisory,product:'—',verdict:'NO PRODUCT USES THIS COMPONENT'})});\nconst uniqueWatch=new Map();\nwatchCandidates.forEach(row=>{const key=watchKey(row)+'|'+String(row.product||'').trim().toLowerCase();if(!uniqueWatch.has(key))uniqueWatch.set(key,row)});\nconst isKev=row=>row.kev===true||String(row.kev||'').toLowerCase()==='yes';\nconst highRisk=Array.from(uniqueWatch.values()).map(row=>({...row,watchPriority:watchPriority(row)})).filter(row=>isKev(row)||['Critical','High'].includes(row.watchPriority)).sort((a,b)=>(Number(isKev(b))-Number(isKev(a)))||({Critical:4,High:3,Medium:2,Low:1,Unrated:0}[b.watchPriority]-{Critical:4,High:3,Medium:2,Low:1,Unrated:0}[a.watchPriority])||(Number(b.epss??-1)-Number(a.epss??-1))||(Number(b.cvss??-1)-Number(a.cvss??-1)));\nconst watchHost=document.getElementById('dashCritical'),watchSummary='<div class=\"sub\" style=\"margin:0 0 10px\">Evaluated '+(db.advisories||[]).length+' tracked advisories and '+(db.results||[]).length+' impact rows · '+highRisk.length+' Critical / High / KEV entries.</div>';\nif(watchHost)watchHost.innerHTML=watchSummary+(highRisk.length?table(['CVE','Component','Product / inventory','CVSS','EPSS','Exploitation signal','Priority','Inventory status'],highRisk.slice(0,criticalLimit).map(x=>{\n const hasCvss=x.cvss!==undefined&&x.cvss!==null&&x.cvss!==''&&Number.isFinite(Number(x.cvss)),hasEpss=x.epss!==undefined&&x.epss!==null&&x.epss!==''&&Number.isFinite(Number(x.epss)),kev=isKev(x),product=x.product&&x.product!=='—'?x.product:'No inventory match',inventoryStatus=x.verdict==='NO PRODUCT USES THIS COMPONENT'?'No inventory match':(x.verdict||'Not assessed'),signal=kev?'Exploited (CISA KEV)':(hasEpss?(Number(x.epss)>=watchThreshold?'EPSS above threshold':'EPSS below threshold'):'EPSS unavailable');\n return '<tr><td><b>'+esc(x.cve||x.advisoryId||'—')+'</b></td><td>'+esc(x.component||'—')+'</td><td>'+esc(product)+'</td><td><b>'+(hasCvss?Number(x.cvss).toFixed(1):'—')+'</b></td><td><b>'+(hasEpss?(Number(x.epss)*100).toFixed(2)+'%':'—')+'</b></td><td>'+esc(signal)+'</td><td>'+pill(x.watchPriority)+'</td><td>'+pill(inventoryStatus)+'</td></tr>';\n})):'<div class=\"empty\">No Critical / High CVEs or CISA KEV entries currently meet the configured watchlist rules. The watchlist now evaluates both advisories and impact results, including records without an exact inventory match. Refresh enabled threat feeds and verify the CVSS / EPSS thresholds in Risk Prioritization.</div>');"+src.slice(end);
 }
 fs.writeFileSync(file,src);
}


{
 const file=path.join(process.cwd(),'public/index.html');
 const html=fs.readFileSync(file,'utf8');
 if(!html.includes('dashboard-watchlist-data-merge-v2'))throw new Error('Dashboard high-risk CVE / EPSS watchlist patch was not applied');
 const scripts=html.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(source=>source.trim());
 scripts.forEach((source,index)=>new (require('node:vm').Script)(source,{filename:'dashboard-inline-'+index+'.js'}));
 console.log('Validated dashboard high-risk CVE / EPSS watchlist and '+scripts.length+' inline JavaScript blocks');

{
 const file=path.join(process.cwd(),'server.js');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('cve-inventory-tracking-remediation-v1')){
  const scanStart=src.indexOf('function scan(){');
  const scanEnd=src.indexOf('\nfunction saveDb()',scanStart);
  if(scanStart<0||scanEnd<0)throw new Error('Could not locate the existing impact scan function for CVE tracking updates');
  const replacement="function resultTrackingKey(cve,inventory){\n const cv=String(cve||'').trim().toUpperCase(),master=(db.products||[]).find(p=>norm(p.name)===norm(inventory.product)),product=String(inventory.productId||inventory.productMasterId||master?.id||norm(inventory.product)),component=String(inventory.componentId||norm(inventory.component)),environment=norm(inventory.environment||'unspecified'),scope=norm(inventory.scope||'product');\n return [cv,product,component,environment,scope].join('|');\n}\nfunction legacyResultTrackingKey(result){\n return [String(result.cve||result.advisoryId||'').trim().toUpperCase(),norm(result.product),norm(result.matched||result.component),norm(result.environment||'unspecified'),norm(result.scope||'product')].join('|');\n}\nfunction dedupeAdvisoryRecords(){\n const records=new Map();\n for(const row of db.advisories||[]){\n  const cve=String(row.cve||'').trim().toUpperCase(),identity=cve||String(row.advisoryId||row.id||'').trim().toUpperCase(),key=[identity,norm(row.component)].join('|');\n  if(!identity){records.set('unkeyed:'+crypto.randomUUID(),row);continue}\n  const old=records.get(key);\n  if(!old){records.set(key,row);continue}\n  for(const field of ['advisoryId','severity','cvss','epss','epssPercentile','epssDate','kev','description','publishedDate','lastModifiedDate','source','affected','fixed','url','priority','lastEnrichedAt','lastSeenAt'])if(row[field]!==undefined&&row[field]!==null&&row[field]!=='')old[field]=row[field];\n  old.references=[...new Map([...(old.references||[]),...(row.references||[])].filter(x=>x&&x.url).map(x=>[x.url,x])).values()];\n  old.discoverySources=[...new Set([...(old.discoverySources||[]),...(row.discoverySources||[]),row.source].filter(Boolean))];\n  old.newsSources=[...new Set([...(old.newsSources||[]),...(row.newsSources||[])])];\n }\n const values=[...records.values()],hasComponents=new Set(values.filter(x=>x.cve&&norm(x.component)).map(x=>String(x.cve).toUpperCase()));\n db.advisories=values.filter(x=>!(x.cve&&!norm(x.component)&&hasComponents.has(String(x.cve).toUpperCase())));\n}\nfunction isActionableVerdict(verdict){return ['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(verdict)}\nfunction logAutomaticRemediationChange(result,previousStatus,status,reason){\n const now=new Date().toISOString();\n db.auditLog=db.auditLog||[];\n db.auditLog.unshift({id:crypto.randomUUID(),resultId:result.id,cve:result.cve||result.advisoryId||'',component:result.component||'',product:result.product||'',teamId:result.teamId||'',teamName:(teams.find(t=>t.id===result.teamId)||{}).name||'Unassigned',assignedTo:(users.find(x=>x.id===result.assignedTo)||{}).displayName||'',status,previousStatus,comment:result.notes||'',reason,changedBy:'System - automated CVE verification',changedAt:now,source:'Automatic inventory rescan'});\n db.auditLog=db.auditLog.slice(0,5000);\n result.updatedAt=now;\n}\nfunction scan(){\n dedupeAdvisoryRecords();\n const previousByTracking=new Map(),previousByLegacy=new Map();\n for(const old of db.results){if(old.trackingKey)previousByTracking.set(old.trackingKey,old);const legacy=legacyResultTrackingKey(old);if(!previousByLegacy.has(legacy))previousByLegacy.set(legacy,old)}\n const rawInventory=[...(db.inventory||[]).map(x=>({...x,scope:'product'})),...(db.onPremInventory||[]).map(x=>({...x,scope:'onprem'}))],inventoryByKey=new Map();\n for(const item of rawInventory){const master=(db.products||[]).find(p=>norm(p.name)===norm(item.product)),productId=String(item.productId||item.productMasterId||master?.id||norm(item.product)),key=[productId,norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');inventoryByKey.set(key,{...item,productId})}\n const out=[],allInventory=[...inventoryByKey.values()];\n for(const a of db.advisories){\n  const component=norm(a.component),hits=component?allInventory.filter(i=>component===norm(i.component)) : [];\n  if(!hits.length){\n   const trackingKey=[String(a.cve||a.advisoryId||a.id||'').trim().toUpperCase(),'NO_INVENTORY',norm(a.component),'unspecified','product'].join('|');\n   const legacy=[String(a.cve||a.advisoryId||a.id||'').trim().toUpperCase(),'—','—','unspecified','product'].join('|');\n   const old=previousByTracking.get(trackingKey)||previousByLegacy.get(legacy);\n   out.push({id:old?.id||crypto.randomUUID(),trackingKey,advisoryId:a.advisoryId||a.id,cve:a.cve,component:a.component,severity:a.severity,cvss:a.cvss,epss:a.epss,epssPercentile:a.epssPercentile,epssDate:a.epssDate,description:a.description||'',publishedDate:a.publishedDate||a.publishedAt||'',lastModifiedDate:a.lastModifiedDate||'',source:a.source||'',discoverySources:a.discoverySources||[],affected:a.affected||'',fixed:a.fixed||'',url:a.url||'',references:a.references||[],product:'—',matched:'—',version:'',environment:'unspecified',verdict:'NO PRODUCT USES THIS COMPONENT',versionCheck:'No exact inventory match',status:'N/A',notes:old?.notes||'',teamId:'',assignedTo:'',scope:'product',lastSeenAt:new Date().toISOString()});\n  }\n  for(const i of hits){\n   const v=assess(a,i,'Exact'),trackingKey=resultTrackingKey(a.cve||a.advisoryId||a.id,i),legacy=legacyResultTrackingKey({cve:a.cve||a.advisoryId||a.id,product:i.product,matched:i.component,environment:i.environment,scope:i.scope||'product'}),old=previousByTracking.get(trackingKey)||previousByLegacy.get(legacy),productMaster=(db.products||[]).find(p=>norm(p.name)===norm(i.product)),teamId=i.teamId||productMaster?.teamId||old?.teamId||'',owner=findInventoryOwner(i.owner),productSpoc=users.find(u=>u.id===(i.spocId||productMaster?.spocId)&&u.active!==false&&(u.teamIds||[]).includes(teamId)),teamSpoc=users.find(u=>u.active!==false&&u.isSpoc&&(u.teamIds||[]).includes(teamId)),assignedTo=productSpoc?.id||teamSpoc?.id||owner?.id||old?.assignedTo||'';\n   const actionable=isActionableVerdict(v.verdict),fixedVersionConfirmed=v.versionCheck==='Version is at or above fixed version',oldStatus=old?.status||'',wasActionable=!!old&&isActionableVerdict(old.verdict),patchStatuses=['Patch Applied','Validation Pending','Patched','Verified Patched'];\n   let status=oldStatus||(actionable?'Open':'N/A'),autoReason='';\n   if(actionable){\n    if(patchStatuses.includes(oldStatus)){status='Open';autoReason='The latest inventory version is still within the affected range; the finding has been reopened for remediation.';}\n    else if(!status||status==='N/A')status='Open';\n   }else if(v.verdict==='NOT AFFECTED'){\n    if(fixedVersionConfirmed&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';\n    else if(wasActionable){status='Not Affected';autoReason='The latest inventory version is outside the affected version range.';}\n    else if(!old)status='N/A';\n   }\n   const result={id:old?.id||crypto.randomUUID(),trackingKey,inventoryItemId:i.id||'',productId:i.productId||productMaster?.id||'',componentId:i.componentId||norm(i.component),advisoryId:a.advisoryId||a.id,cve:a.cve,component:a.component,severity:a.severity,cvss:a.cvss,epss:a.epss,epssPercentile:a.epssPercentile,epssDate:a.epssDate,kev:a.kev,description:a.description||'',publishedDate:a.publishedDate||a.publishedAt||'',lastModifiedDate:a.lastModifiedDate||'',source:a.source||'',discoverySources:a.discoverySources||[],affected:a.affected||'',fixed:a.fixed||'',url:a.url||'',references:a.references||[],product:i.product,matched:i.component,version:i.version,versionCheck:v.versionCheck,verdict:v.verdict,owner:i.owner,usedFor:i.usedFor,environment:i.environment,teamId,assignedTo,scope:i.scope||'product',status,notes:old?.notes||'',priority:priorityFor({cvss:a.cvss,epss:a.epss,kev:a.kev}),exploitationSignal:exploitationSignal({cvss:a.cvss,epss:a.epss,kev:a.kev}),lastSeenAt:new Date().toISOString(),verifiedAt:status==='Verified Patched'?(old?.verifiedAt||new Date().toISOString()):'',verifiedVersion:status==='Verified Patched'?i.version:'',reopenedAt:actionable&&patchStatuses.includes(oldStatus)?new Date().toISOString():(old?.reopenedAt||''),reopenReason:actionable&&patchStatuses.includes(oldStatus)?'Latest inventory version remains affected.':(old?.reopenReason||'')};\n   if(status!==oldStatus&&old){\n    if(status==='Verified Patched')logAutomaticRemediationChange(result,oldStatus,status,'Installed inventory version '+(i.version||'(not recorded)')+' is at or above the vendor fixed version '+(a.fixed||'(not supplied)')+'.');\n    else if(status==='Open'&&autoReason)logAutomaticRemediationChange(result,oldStatus,status,autoReason);\n    else if(status==='Not Affected'&&autoReason)logAutomaticRemediationChange(result,oldStatus,status,autoReason);\n   }\n   out.push(result);if(actionable)queueDraft(result,result.scope);\n  }\n  a.scanStatus='Scanned';a.lastScanned=new Date().toISOString();\n }\n db.results=out;saveDb();return out;\n}";
  src=src.slice(0,scanStart)+replacement+src.slice(scanEnd);
  const queueBefore="const key=[result.cve,result.product,result.matched,result.assignedTo,scope].join('|');\n if(db.notificationQueue.some(n=>n.dedupeKey===key))return;";
  const queueAfter="const key=result.trackingKey||[String(result.cve||result.advisoryId||'').toUpperCase(),result.product,result.matched,result.environment,scope].join('|');\n if(db.notificationQueue.some(n=>n.dedupeKey===key||(n.resultId===result.id&&n.scope===scope)))return;";
  if(src.includes(queueBefore))src=src.replace(queueBefore,queueAfter);
  else if(!src.includes('result.trackingKey||'))throw new Error('Could not update notification deduplication to use the stable CVE tracking key');
  const cveBefore="  if(!rows.length){fetchCveIds.push(id);continue}";
  const cveAfter="  const changedInCveProgram=(candidateSources.get(id)||[]).includes('CVE Program');\n  if(!rows.length||changedInCveProgram){fetchCveIds.push(id);continue}";
  if(!src.includes(cveBefore))throw new Error('Could not locate CVE Program cache decision for refreshed CVE records');
  src=src.replace(cveBefore,cveAfter);
  const rangeBefore="if(!existing.affected&&cp.affected)existing.affected=cp.affected;if(!existing.fixed&&cp.fixed)existing.fixed=cp.fixed;";
  const rangeAfter="if(cp.affected!==undefined&&cp.affected!=='')existing.affected=cp.affected;if(cp.fixed!==undefined&&cp.fixed!=='')existing.fixed=cp.fixed;";
  if(!src.includes(rangeBefore))throw new Error('Could not locate advisory affected/fixed version refresh logic');
  src=src.replace(rangeBefore,rangeAfter);
  const seenBefore="existing.newsSources=[...new Set([...(existing.newsSources||[]),...(news||[]).map(x=>x.source)])];";
  const seenAfter="existing.newsSources=[...new Set([...(existing.newsSources||[]),...(news||[]).map(x=>x.source)])];existing.lastSeenAt=new Date().toISOString();existing.lastUpdatedAt=new Date().toISOString();";
  if(!src.includes(seenBefore))throw new Error('Could not locate advisory last-seen update position');
  src=src.replace(seenBefore,seenAfter);
  const promoteBefore="function promoteAndScan(){if(settings.autoPromote===false)return 0;const before=db.advisories.filter(a=>String(a.id||'').startsWith('FEED-')&&a.scanStatus!=='Scanned'&&!a.needsComponent).length;if(settings.autoScan!==false&&before)scan();return before}";
  const promoteAfter="function promoteAndScan(){if(settings.autoPromote===false)return 0;const before=db.advisories.filter(a=>String(a.id||'').startsWith('FEED-')&&a.scanStatus!=='Scanned'&&!a.needsComponent).length;if(settings.autoScan!==false){const rows=scan();return rows.length}return before}";
  if(!src.includes(promoteBefore))throw new Error('Could not update scheduled rescan behaviour');
  src=src.replace(promoteBefore,promoteAfter);
  const addInventoryBefore="const added=items.map(x=>({id:crypto.randomUUID(),product:product.name,component:String(x.component).trim()";
  const addInventoryAfter="const added=items.map(x=>({id:crypto.randomUUID(),productId:product.id,product:product.name,component:String(x.component).trim()";
  if(src.includes(addInventoryBefore))src=src.replace(addInventoryBefore,addInventoryAfter);
  const uploadBefore="added.push({id:crypto.randomUUID(),product:productMaster.name,component,version:";
  const uploadAfter="added.push({id:crypto.randomUUID(),productId:productMaster.id,product:productMaster.name,component,version:";
  if(src.includes(uploadBefore))src=src.replace(uploadBefore,uploadAfter);
  const editBefore="Object.assign(item,{product:product.name,component,version:";
  const editAfter="Object.assign(item,{productId:product.id,product:product.name,component,version:";
  if(src.includes(editBefore))src=src.replace(editBefore,editAfter);
  src=src.replace("let scanned=0;if(settings.autoPromote!==false&&settings.autoScan!==false)scanned=promoteAndScan();","let scanned=0;if(settings.autoScan!==false&&settings.autoPromote!==false)scanned=promoteAndScan();");
  src=src.replace('function scan(){','/* cve-inventory-tracking-remediation-v1 */\nfunction scan(){');
  fs.writeFileSync(file,src);
  console.log('Applied CVE-based inventory identity, feed upsert refresh, automatic patch verification and reopen logic');
 }
}

{
 const file=path.join(process.cwd(),'public/index.html');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('verified-patched-dashboard-status-v1')){
  const oldStatuses="const roles=['admin','analyst','viewer'],statuses=['Open','In Progress','Patched','Accepted risk','False positive','N/A'];";
  const newStatuses="const roles=['admin','analyst','viewer'],statuses=['Open','Acknowledged','In Progress','Patch Applied','Validation Pending','Patched','Verified Patched','Not Affected','Accepted risk','False positive','N/A'];";
  if(!src.includes(oldStatuses))throw new Error('Could not locate the remediation status options in the dashboard');
  src=src.replace(oldStatuses,newStatuses);
  src=src.replace("document.getElementById('nPatched').textContent=flagged.filter(x=>x.status==='Patched').length;","document.getElementById('nPatched').textContent=db.results.filter(x=>['Patched','Verified Patched'].includes(x.status)).length;");
  src=src.replace("patched:dashFlagged.filter(x=>x.teamId===t.id&&x.status==='Patched').length","patched:dashRows.filter(x=>x.teamId===t.id&&['Patched','Verified Patched'].includes(x.status)).length");
  src=src.replace("open:dashFlagged.filter(x=>x.teamId===t.id&&!['Patched','False positive','N/A','Accepted risk'].includes(x.status)).length","open:dashFlagged.filter(x=>x.teamId===t.id&&!['Patched','Verified Patched','False positive','N/A','Not Affected','Accepted risk'].includes(x.status)).length");
  src=src.replace("dashRows.filter(x=>['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict)).slice(0,30)","dashRows.filter(x=>['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict)||x.status==='Verified Patched').slice(0,30)");
  if(!src.includes("status==='Verified Patched'"))throw new Error('Verified patch status is missing from the dashboard refresh logic');
  src=src.replace('</head>','<meta name="cve-remediation-update" content="verified-patched-dashboard-status-v1"></head>');
  fs.writeFileSync(file,src);
  const inlineScripts=src.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(source=>source.trim());
  inlineScripts.forEach((source,index)=>new (require('node:vm').Script)(source,{filename:'remediation-dashboard-inline-'+index+'.js'}));
  console.log('Updated dashboard and remediation status options; validated '+inlineScripts.length+' inline JavaScript blocks');
 }
}

{
 const file=path.join(process.cwd(),'tests/smoke-test.js');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('cve-identity-remediation-regression-v1')){
  const anchor="let afterUpload=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.equal(afterUpload.inventory.find(x=>x.component==='nginx').spocId,spoc);\n});";
  const addition="/* cve-identity-remediation-regression-v1 */\nlet afterUpload=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();assert.equal(afterUpload.inventory.find(x=>x.component==='nginx').spocId,spoc);\n\n // CVE identity is stable across feed refreshes; each inventory product/environment keeps its own impact row.\n const cve='CVE-2026-50001';\n const cveInventory=[\n  {id:'asset-a-prod',productId:'product-a',product:'Platform A',component:'OpenSSL',version:'3.0.1',environment:'Production',teamId:team,spocId:spoc},\n  {id:'asset-b-prod',productId:'product-b',product:'Platform B',component:'OpenSSL',version:'3.0.1',environment:'Production',teamId:team,spocId:spoc},\n  {id:'asset-a-stage',productId:'product-a',product:'Platform A',component:'OpenSSL',version:'3.0.1',environment:'Staging',teamId:team,spocId:spoc}\n ];\n const cveAdvisories=[\n  {id:'feed-one',advisoryId:'FEED-CVE-2026-50001',cve,component:'OpenSSL',severity:'High',cvss:8.1,epss:0.2,affected:'all',fixed:'3.0.2'},\n  {id:'feed-duplicate',advisoryId:'NVD-CVE-2026-50001',cve,component:'openssl',severity:'Critical',cvss:9.1,epss:0.3,affected:'all',fixed:'3.0.2'}\n ];\n r=await post('/api/data',{inventory:cveInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);\n r=await post('/api/scan',{},token);assert.equal(r.status,200);let cveResults=(await r.json()).results.filter(x=>x.cve===cve);\n assert.equal(cveResults.length,3,'duplicate feed entries merge, but product/environment inventory instances remain separate');\n assert.equal(new Set(cveResults.map(x=>x.trackingKey)).size,3);\n const originalIds=new Set(cveResults.map(x=>x.id));\n r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);\n assert.equal(cveResults.length,3);assert.deepEqual(new Set(cveResults.map(x=>x.id)),originalIds,'daily re-scan must update existing impact records, not create duplicates');\n assert.equal(cveResults[0].cvss,9.1,'latest duplicate CVE metadata should be retained');\n const prodFinding=cveResults.find(x=>x.environment==='Production'&&x.product==='Platform A');assert.ok(prodFinding);\n r=await post('/api/result',{id:prodFinding.id,status:'Patch Applied',notes:'Patch deployed to OpenSSL 3.0.2'},token);assert.equal(r.status,200);\n const fixedInventory=cveInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.2'}:x);\n r=await post('/api/data',{inventory:fixedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);\n r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);\n const verified=cveResults.find(x=>x.id===prodFinding.id);assert.equal(verified.status,'Verified Patched');assert.equal(verified.version,'3.0.2');assert.ok(verified.verifiedAt);\n const revertedInventory=fixedInventory.map(x=>x.id==='asset-a-prod'?{...x,version:'3.0.1'}:x);\n r=await post('/api/data',{inventory:revertedInventory,advisories:cveAdvisories},token);assert.equal(r.status,200);\n r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);\n const reopened=cveResults.find(x=>x.id===prodFinding.id);assert.equal(reopened.status,'Open');assert.ok(reopened.reopenedAt);\n let latest=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();\n assert.ok(latest.auditLog.some(x=>x.resultId===prodFinding.id&&x.status==='Verified Patched'));\n assert.ok(latest.auditLog.some(x=>x.resultId===prodFinding.id&&x.status==='Open'&&String(x.reason).includes('reopened')));\n const secondCve='CVE-2026-50002',secondAdvisories=[...cveAdvisories,{id:'feed-other-cve',advisoryId:'FEED-CVE-2026-50002',cve:secondCve,component:'OpenSSL',severity:'High',cvss:7.4,epss:0.15,affected:'all',fixed:'3.0.3'}];\n r=await post('/api/data',{inventory:revertedInventory,advisories:secondAdvisories},token);assert.equal(r.status,200);\n r=await post('/api/scan',{},token);const afterSecondCve=(await r.json()).results;\n const secondCveRows=afterSecondCve.filter(x=>x.cve===secondCve),firstCveRows=afterSecondCve.filter(x=>x.cve===cve);\n assert.equal(secondCveRows.length,3,'a different CVE on the same component must create separate findings');\n assert.equal(firstCveRows.length,3);\n assert.ok(!secondCveRows.some(x=>firstCveRows.some(y=>x.id===y.id)));\n});";
  if(!src.includes(anchor))throw new Error('Could not locate the end of the existing API smoke test to add CVE regression coverage');
  src=src.replace(anchor,addition);
  fs.writeFileSync(file,src);
  console.log('Added regression tests for duplicate CVEs, multiple inventory assets, patch verification and reopening');
 }
}
}


{
 const file=path.join(process.cwd(),'public/index.html');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('id="dashboard-live-refresh-script"')){
  const js="(function(){var busy=false;async function refreshDashboard(){try{var dashboard=document.getElementById('dashboard');if(busy||!token||document.hidden||!dashboard||!dashboard.classList.contains('active'))return;var modalHost=document.getElementById('modalHost');if(modalHost&&modalHost.querySelector('.modal'))return;busy=true;var latest=await api('/api/data');if(latest.updatedAt&&latest.updatedAt!==db.updatedAt){db=latest;teams=db.teams||teams;notifications=db.notifications||[];var count=document.getElementById('notifyCount');if(count)count.textContent=notifications.length;render();}}catch(e){}finally{busy=false}}window.setInterval(refreshDashboard,30000);window.addEventListener('focus',refreshDashboard);document.addEventListener('visibilitychange',function(){if(!document.hidden)refreshDashboard()});})();";
  new (require('node:vm').Script)(js,{filename:'dashboard-live-refresh.js'});
  src=src.replace('</body>','<script id="dashboard-live-refresh-script">'+js+'</script></body>');
  fs.writeFileSync(file,src);
  console.log('Enabled 30-second live dashboard refresh when server-side CVE or remediation data changes');
 }
}

{
 const file=path.join(process.cwd(),'tests/smoke-test.js');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('dashboard-live-refresh-script')){
  const anchor=" assert.match(html,/onclick=\"saveFeedSchedule\\(\\)\"/,'Feed configuration must expose an explicit Save schedule action');";
  if(!src.includes(anchor))throw new Error('Could not add the live dashboard refresh regression assertion');
  src=src.replace(anchor,anchor+"\n assert.match(html,/id=\"dashboard-live-refresh-script\"/,'Open dashboard must refresh after server-side CVE remediation updates');");
  fs.writeFileSync(file,src);
 }
}

{
 const file=path.join(process.cwd(),'public/index.html');
 const html=fs.readFileSync(file,'utf8');
 const liveStart=html.indexOf('<script id="dashboard-live-refresh-script">'),liveEnd=html.indexOf('</script>',liveStart);
 if(liveStart<0||liveEnd<0)throw new Error('Dashboard live refresh script was not written');
 new (require('node:vm').Script)(html.slice(html.indexOf('>',liveStart)+1,liveEnd),{filename:'dashboard-live-refresh-validation.js'});
 console.log('Validated dashboard live refresh script');
}

{
 const file=path.join(process.cwd(),'server.js');
 let src=fs.readFileSync(file,'utf8');
 const reopenBefore="if(patchStatuses.includes(oldStatus)){status='Open';autoReason='The latest inventory version is still within the affected range; the finding has been reopened for remediation.';}";
 const reopenAfter="if(oldStatus==='Verified Patched'){status='Open';autoReason='The latest inventory version is still within the affected range; the previously verified finding has been reopened for remediation.';}";
 if(src.includes(reopenBefore))src=src.replace(reopenBefore,reopenAfter);
 else if(!src.includes(reopenAfter))throw new Error('Could not update remediation status preservation in the scheduled impact scan');

 const routeStart=src.indexOf("if(req.method==='POST'&&u.pathname==='/api/result'){");
 const routeEnd=src.indexOf('\n',routeStart);
 if(routeStart<0||routeEnd<0)throw new Error('Could not locate the remediation result update route');
 let route=src.slice(routeStart,routeEnd);
 const saveBefore="saveDb();return send(res,200,{ok:true,updatedAt:db.updatedAt})}";
 const saveAfter="saveDb();const persisted=read(DB,null);if(!persisted||!Array.isArray(persisted.results)||!persisted.results.some(x=>x.id===r.id&&x.status===r.status&&x.notes===r.notes))return send(res,500,{error:'Remediation update could not be confirmed on disk. Please retry.'});return send(res,200,{ok:true,updatedAt:db.updatedAt,result:{...r}})}";
 if(!route.includes(saveBefore))throw new Error('Could not locate the result save confirmation in the remediation route');
 route=route.replace(saveBefore,saveAfter);
 src=src.slice(0,routeStart)+route+src.slice(routeEnd);

 const notificationsBefore="return visibleResults(user).filter(r=>r.assignedTo===user.id&&['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(r.verdict)).map";
 const notificationsAfter="return visibleResults(user).filter(r=>r.assignedTo===user.id&&['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(r.verdict)&&!['Verified Patched','Not Affected','False positive','Accepted risk'].includes(r.status)).map";
 if(src.includes(notificationsBefore))src=src.replace(notificationsBefore,notificationsAfter);
 else if(!src.includes(notificationsAfter))throw new Error('Could not update the active assigned-notification filter');
 fs.writeFileSync(file,src);
 console.log('Preserved saved remediation status until verification; confirmed persisted writes; filtered resolved notifications');
}

{
 const file=path.join(process.cwd(),'public/index.html');
 let src=fs.readFileSync(file,'utf8');
 const notificationStart=src.indexOf('function showNotifications(){');
 const notificationEnd=src.indexOf('\n\nasync function loadSources',notificationStart);
 if(notificationStart<0||notificationEnd<0)throw new Error('Could not locate the assigned advisory notification modal');
 const notificationFunction=[
  "function showNotifications(){",
  " const content=notifications.length?'<div class=\"notification-list\">'+notifications.map(n=>'<article class=\"notification-card\"><div class=\"notification-card-head\"><strong>'+esc(n.cve||'—')+'</strong>'+pill(n.verdict)+'</div><div class=\"notification-card-grid\"><div><span>Component</span><b>'+esc(n.component||'—')+'</b></div><div><span>Product</span><b>'+esc(n.product||'—')+'</b></div><div><span>Action status</span><b>'+esc(n.status||'Open')+'</b></div><div><span>Severity</span><b>'+esc(n.severity||'—')+'</b></div></div></article>').join('')+'</div>':'<div class=\"empty\">No active advisories are currently assigned to you.</div>';",
  " modal('Assigned advisory notifications',content,()=>closeModal());",
  "}"
 ].join('\n');
 src=src.slice(0,notificationStart)+notificationFunction+src.slice(notificationEnd);

 const paginationStart=src.indexOf('function paginatedTable(');
 const paginationEnd=src.indexOf('\nasync function loadCertInLatest',paginationStart);
 if(paginationStart<0||paginationEnd<0)throw new Error('Could not locate the shared table pagination renderer');
 const pagination=src.slice(paginationStart,paginationEnd);
 if(!pagination.includes('const wrap=el.querySelector')) {
  const close=pagination.lastIndexOf('}');
  if(close<0)throw new Error('Could not locate the pagination function end');
  const updated=pagination.slice(0,close)+";const wrap=el.querySelector('.tablewrap');if(wrap){wrap.scrollLeft=0;wrap.scrollTop=0;}"+pagination.slice(close);
  src=src.slice(0,paginationStart)+updated+src.slice(paginationEnd);
 }

 const saveStart=src.indexOf('async function saveResult(id,b){');
 const saveEnd=src.indexOf('\nasync function scan()',saveStart);
 if(saveStart<0||saveEnd<0)throw new Error('Could not locate the Impact Results save handler');
 const saveFunction=[
  "async function saveResult(id,b){",
  " const statusControl=document.getElementById('status-'+id),notesControl=document.getElementById('notes-'+id);",
  " if(!statusControl||!notesControl)return alert('The remediation fields could not be found. Refresh the page and try again.');",
  " const payload={id,status:statusControl.value,notes:notesControl.value};",
  " const old=b.textContent;b.disabled=true;b.textContent='Saving';",
  " try{",
  "  const response=await api('/api/result',payload);",
  "  if(response.result&&(response.result.status!==payload.status||response.result.notes!==payload.notes))throw Error('The server response did not match the selected remediation update.');",
  "  await reload();",
  "  const saved=db.results.find(x=>x.id===id);",
  "  if(!saved||saved.status!==payload.status||saved.notes!==payload.notes)throw Error('The remediation update was not retained. Please try again and check the server logs.');",
  "  page('results');",
  "  if(window.showToast)window.showToast('Remediation status and notes saved successfully.','success');",
  " }catch(e){alert(e.message)}",
  " finally{b.disabled=false;b.textContent=old}",
  "}"
 ].join('\n');
 src=src.slice(0,saveStart)+saveFunction+src.slice(saveEnd);

 if(!src.includes('id=\"impact-result-persistence-and-responsive-notifications\"')){
  const css='<style id=\"impact-result-persistence-and-responsive-notifications\">#modalHost .modal{width:min(680px,calc(100vw - 28px));max-width:calc(100vw - 28px);min-width:0}#modalHost .modal>.grid{min-width:0;grid-template-columns:minmax(0,1fr)}.notification-list{display:grid;grid-column:1/-1;gap:10px;width:100%;min-width:0}.notification-card{border:1px solid var(--line);border-radius:10px;padding:12px;min-width:0;background:var(--surface,transparent)}.notification-card-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}.notification-card-head strong{overflow-wrap:anywhere;min-width:0}.notification-card-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 14px;min-width:0}.notification-card-grid>div{min-width:0}.notification-card-grid span{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.35px;margin-bottom:3px}.notification-card-grid b{display:block;font-size:12px;font-weight:600;overflow-wrap:anywhere;white-space:normal;word-break:break-word}#resTable{width:100%;min-width:0}#resTable .tablewrap{display:block;width:100%;max-width:100%;overflow-x:auto;overflow-y:hidden;overscroll-behavior-x:contain;direction:ltr;scrollbar-gutter:stable}#resTable .tablewrap table{min-width:1750px;max-width:none}#resTable .tablewrap th,#resTable .tablewrap td{white-space:normal;overflow-wrap:anywhere}#resTable .tablewrap td select,#resTable .tablewrap td input{min-width:125px;max-width:180px;width:100%}@media(max-width:560px){.notification-card-grid{grid-template-columns:minmax(0,1fr)}#modalHost .modal{padding:16px}}</style>';
  if(!src.includes('</head>'))throw new Error('Could not add responsive notification and impact results styles');
  src=src.replace('</head>',css+'</head>');
 }
 fs.writeFileSync(file,src);
 const scripts=src.split('<script').slice(1).map(part=>{const open=part.indexOf('>'),close=part.indexOf('</script>');return open>=0&&close>open?part.slice(open+1,close):''}).filter(x=>x.trim());
 scripts.forEach((code,index)=>new (require('node:vm').Script)(code,{filename:'result-notification-ui-'+index+'.js'}));
 console.log('Updated notification modal, Impact Results horizontal alignment and save confirmation UI');
}

{
 const file=path.join(process.cwd(),'tests/smoke-test.js');
 let src=fs.readFileSync(file,'utf8');
 if(!src.includes('result-status-persistence-regression-v1')){
  const needle="r=await post('/api/result',{id:prodFinding.id,status:'Patch Applied',notes:'Patch deployed to OpenSSL 3.0.2'},token);assert.equal(r.status,200);";
  if(!src.includes(needle))throw new Error('Could not locate the existing CVE remediation test to add status persistence coverage');
  const addition=needle+"\n // Manual progress must survive an immediate impact re-scan until inventory proves the installed version is fixed.\n const savedPatchResponse=await r.json();assert.equal(savedPatchResponse.result.status,'Patch Applied');assert.equal(savedPatchResponse.result.notes,'Patch deployed to OpenSSL 3.0.2');\n r=await post('/api/scan',{},token);cveResults=(await r.json()).results.filter(x=>x.cve===cve);\n const pendingPatch=cveResults.find(x=>x.id===prodFinding.id);assert.equal(pendingPatch.status,'Patch Applied');assert.equal(pendingPatch.notes,'Patch deployed to OpenSSL 3.0.2');\n let persistedData=await (await fetch(base+'/api/data',{headers:{authorization:'Bearer '+token}})).json();\n const persistedPatch=persistedData.results.find(x=>x.id===prodFinding.id);assert.equal(persistedPatch.status,'Patch Applied');assert.equal(persistedPatch.notes,'Patch deployed to OpenSSL 3.0.2');";
  src=src.replace(needle,addition);
  const uiNeedle="assert.match(html,/id=\"dashboard-live-refresh-script\"/,'Open dashboard must refresh after server-side CVE remediation updates');";
  if(src.includes(uiNeedle)){
   src=src.replace(uiNeedle,uiNeedle+"\n assert.match(html,/notification-list/,'Assigned notifications must use responsive cards rather than a clipped wide table');\n assert.match(html,/scrollLeft=0/,'Impact Results must return to the first column after refresh');\n assert.match(html,/Remediation status and notes saved successfully/,'The save action must verify and confirm persisted remediation updates');");
  }
  fs.writeFileSync(file,src);
  console.log('Added regression checks for persistent remediation progress and responsive notifications');
 }
}
