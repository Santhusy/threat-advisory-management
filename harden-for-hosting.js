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
  const newRender = "const teamCounts=sums.filter(x=>x.n>0).sort((a,b)=>b.n-a.n||a.t.name.localeCompare(b.t.name)),teamTotal=teamCounts.reduce((a,x)=>a+x.n,0),palette=['#3b82f6','#14b8a6','#f59e0b','#8b5cf6','#ef4444','#06b6d4','#84cc16','#f97316'],maxTeam=Math.max(1,...teamCounts.map(x=>x.n));const chart=document.getElementById('teamBarChart');if(chart){chart.innerHTML=teamCounts.length?'<div class=\"team-chart-summary\"><strong>'+teamTotal+'</strong><span>flagged findings across '+teamCounts.length+' '+(teamCounts.length===1?'team':'teams')+'</span></div><div class=\"team-chart-list\">'+teamCounts.map((x,i)=>{const pct=teamTotal?x.n/teamTotal*100:0,width=x.n/maxTeam*100,color=palette[i%palette.length];return '<div class=\"team-chart-row\"><div class=\"team-chart-label\" title=\"'+esc(x.t.name)+'\"><i class=\"team-chart-dot\" style=\"background:'+color+'\"></i><span>'+esc(x.t.name)+'</span></div><div class=\"team-chart-track\"><div class=\"team-chart-fill\" style=\"width:'+width.toFixed(1)+'%;background:'+color+'\"></div></div><div class=\"team-chart-value\"><b>'+x.n+'</b><small>'+pct.toFixed(1)+'%</small></div></div>'}).join('')+'</div>':'<div class=\"empty\">No flagged findings for the selected filters.</div>'}";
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
