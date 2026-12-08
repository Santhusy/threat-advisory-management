const SESSION_IDLE_TIMEOUT_MS=5*60*1000,SESSION_ACTIVITY_HEARTBEAT_MS=10*1000,LAST_ACTIVITY_KEY='tas_last_activity';
let token=localStorage.getItem('tas_token')||'',db={},me=null,teams=[],users=[],notifications=[];let authBootstrapInProgress=false,sessionActivityMonitorCleanup=null;let roles=['analyst','viewer'],statuses=['Open','Acknowledged','In Progress','Patch Applied','Validation Pending','Verified Patched','Not Affected','Accepted risk','False positive','N/A'];
function esc(value){return String(value??'').replace(/[&<>\"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#39;'}[ch]));}
async function api(url,body,method,timeoutMs=0){
 const controller=Number(timeoutMs)>0&&typeof AbortController!=='undefined'?new AbortController():null;
 const timer=controller?window.setTimeout(()=>controller.abort(),Number(timeoutMs)):null;
 try{
  const response=await fetch(url,{
   method:method||(body?'POST':'GET'),
   headers:{'content-type':'application/json','authorization':'Bearer '+token},
   body:body?JSON.stringify(body):undefined,
   ...(controller?{signal:controller.signal}:{})
  });
  let result;
  try{
   // Keep the timeout active until the response body has been fully read.
   result=await response.json();
  }catch(error){
   if(controller&&controller.signal.aborted)throw error;
   throw Error('The server returned an invalid response ('+response.status+').');
  }
  if(response.status===401){
   const error=new Error(result.error||'Please sign in again.');
   error.status=401;
   if(!authBootstrapInProgress)logout(false);
   throw error;
  }
  if(!response.ok)throw Error(result.error||response.statusText);
  return result;
 }catch(error){
  if(controller&&controller.signal.aborted){
   throw Error('Request timed out after '+Math.ceil(Number(timeoutMs)/1000)+' seconds. Please retry.');
  }
  throw error;
 }finally{
  if(timer)window.clearTimeout(timer);
 }
}
function showAuth(setup){
 document.getElementById('auth').classList.remove('hidden');document.getElementById('app').classList.add('hidden');
 document.getElementById('authTitle').textContent=setup?'Create first Super Admin':'Sign in';
 document.getElementById('authSub').textContent=setup?'Create the first system owner. Use a strong password of at least 10 characters.':'Sign in using Google Workspace or your local account.';
 const google=!!window.googleSsoEnabled&&!setup;
 document.getElementById('authFields').innerHTML=(setup?field('One-time administrator setup token','setupToken','password'):'')+field('Username','username')+field('Password','password','password')+(google?'<button type="button" class="btn" style="width:100%;margin-top:10px" onclick="window.location.href=\'/auth/google\'">Continue with Google Workspace</button>':'')+(!setup?'<div style="text-align:right;margin-top:10px"><button type="button" class="btn" onclick="forgotPassword()">Forgot password?</button></div>':'');
 document.getElementById('authError').classList.add('hidden');document.getElementById('authGo').textContent=setup?'Create Super Admin':'Sign in';
 const submit=document.getElementById('authGo');
 submit.onclick=async()=>{
  const values=vals(),label=submit.textContent;
  submit.disabled=true;submit.textContent=setup?'Creating account…':'Signing in…';
  const error=document.getElementById('authError');error.classList.add('hidden');error.textContent='';
  try{
   const response=await fetch(setup?'/api/setup':'/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(values)});
   const result=await response.json();
   if(!response.ok)throw Error(result.error||'Sign-in failed.');
   if(!result.token||!result.user?.id)throw Error('The server accepted the request but did not return a valid session and user profile.');
   token=result.token;localStorage.setItem('tas_token',token);localStorage.setItem(LAST_ACTIVITY_KEY,String(Date.now()));sessionStorage.setItem('threaviseWelcomePending','1');
   showAuthenticatedShell(result.user);
   window.dispatchEvent(new Event('threavise:login'));
   authBootstrapInProgress=true;
   try{await boot(result.user)}finally{authBootstrapInProgress=false}
  }catch(e){
   if(token&&document.getElementById('app')&&!document.getElementById('app').classList.contains('hidden')){
    showDashboardBootError(e);
   }else{
    error.textContent=e.message||'Sign-in failed.';error.classList.remove('hidden');
   }
  }finally{
   if(document.getElementById('authGo')){submit.disabled=false;submit.textContent=label}
  }
 };
}
async function forgotPassword(){
 const email=prompt('Enter your registered company email address:');if(!email)return;
 try{const s=await fetch('/api/password/forgot',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:email.trim()})}),j=await s.json();if(!s.ok)throw Error(j.error||'Could not request a recovery code.');
 const otp=prompt('Enter the six-digit OTP sent to your email:');if(!otp)return;const newPassword=prompt('Enter your new password (at least 10 characters):');if(!newPassword)return;
 const r=await fetch('/api/password/reset',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:email.trim(),otp:otp.trim(),newPassword})}),x=await r.json();if(!r.ok)throw Error(x.error||'Password reset failed.');alert(x.message||'Password reset successfully. Please sign in.');
 }catch(e){alert(e.message||'Password recovery failed.')}}
async function checkStorageHealth(){
 const host=document.getElementById('storageHealthStatus');
 const button=document.getElementById('storageHealthButton');
 if(!host||button?.disabled)return;
 const originalLabel=button?.textContent||'Check database connection';
 if(button){button.disabled=true;button.textContent='Checking database…'}
 host.textContent='Testing the database connection used by this application. This check will finish or time out automatically.';
 host.setAttribute('aria-busy','true');
 try{
  const health=await api('/api/admin/storage-health',undefined,'GET',14000);
  if(!health.connected){
   host.innerHTML='<b>PostgreSQL is not active for this application.</b><div>'+esc(health.message||'The application is using local JSON storage.')+'</div>';
   return;
  }
  const target=health.target||{},server=health.server||{};
  host.innerHTML='<b>Database connection successful</b>'+
   '<div>Endpoint: '+esc(target.host||'Not reported')+'</div>'+
   '<div>Database: '+esc(server.database_name||target.database||'Not reported')+'</div>'+
   '<div>Role: '+esc(server.database_role||target.role||'Not reported')+'</div>'+
   '<div>Connection type: '+(target.pooled?'Pooled':'Direct')+'</div>'+
   '<div>Compute started: '+esc(server.compute_started_at||'Not reported')+'</div>'+
   '<div>Connections: '+esc(server.connection_count??'—')+' / '+esc(server.max_connections??'—')+'</div>'+
   '<div>Query latency: '+esc(health.lastQueryDurationMs??'—')+' ms · Reconnect retries: '+esc(health.reconnectCount??0)+'</div>'+
   '<div>Storage mode: '+esc(health.storageMode||health.mode||'PostgreSQL')+'</div>'+
   '<div>Relational migration: '+(health.relational?.migrated?'Applied':'Not yet verified')+'</div>'+
   '<div>Collections: '+esc((health.relational?.collections||[]).join(', ')||'Not reported')+'</div>'+
   '<div>Pending relational save: '+(health.relationalPending?'Yes':'No')+'</div>'+
   '<div>Pending saved documents: '+esc(health.pendingDocuments??0)+'</div>';
 }catch(error){
  host.innerHTML='<b>Database connection check failed.</b><div>'+esc(error.message||error)+'</div><div>The check has stopped. You can retry without refreshing the application. Check the AIC DATABASE_URL secret and application logs; the secret value is never displayed.</div>';
  console.error('Database storage health check failed:',error);
 }finally{
  host.removeAttribute('aria-busy');
  if(button){button.disabled=false;button.textContent=originalLabel}
 }
}
async function loadAuthConfiguration(){if(!me||me.role!=='superadmin')return;const emailStatus=document.getElementById('authConfigStatus'),googleStatus=document.getElementById('googleAuthConfigStatus');try{const c=await api('/api/admin/auth-config');document.getElementById('smtpHostInput').value=c.smtpHost||'';document.getElementById('smtpPortInput').value=c.smtpPort||587;document.getElementById('smtpFromInput').value=c.smtpFrom||'';document.getElementById('smtpUserInput').value=c.smtpUser||'';document.getElementById('smtpSecureInput').value=c.smtpSecure?'true':'false';document.getElementById('smtpPassInput').value='';document.getElementById('smtpPassInput').placeholder=c.smtpPasswordSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleSsoEnabledInput').checked=!!c.googleSsoEnabled;document.getElementById('googleClientIdInput').value=c.googleClientId||'';document.getElementById('googleClientSecretInput').value='';document.getElementById('googleClientSecretInput').placeholder=c.googleClientSecretSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleDomainsInput').value=(c.allowedGoogleDomains||[]).join(', ');document.getElementById('googleRedirectInput').value=c.googleRedirectUri||'';document.getElementById('authSessionTtl').value=(c.sessionTtlDays||14)+' days';document.getElementById('smtpState').textContent=c.smtpConfigured?'Configured':'Not configured';document.getElementById('googleState').textContent=c.googleSsoEnabled?'Enabled and configured':'Disabled or incomplete';document.getElementById('authSecretState').textContent=c.smtpPasswordSet?'Saved':'Not saved';document.getElementById('googleSecretState').textContent=c.googleClientSecretSet?'Saved':'Not saved';document.getElementById('googleCallbackHint').textContent=location.origin+'/auth/google/callback';if(emailStatus)emailStatus.textContent='Email configuration loaded.';if(googleStatus)googleStatus.textContent='Google Workspace authentication settings loaded.'}catch(e){if(emailStatus)emailStatus.textContent='Could not load email configuration: '+e.message;if(googleStatus)googleStatus.textContent='Could not load Google Workspace authentication settings: '+e.message}}
async function saveEmailConfiguration(){const el=document.getElementById('authConfigStatus'),values={SMTP_HOST:document.getElementById('smtpHostInput').value.trim(),SMTP_PORT:document.getElementById('smtpPortInput').value,SMTP_FROM:document.getElementById('smtpFromInput').value.trim(),SMTP_USER:document.getElementById('smtpUserInput').value.trim(),SMTP_SECURE:document.getElementById('smtpSecureInput').value,clearSMTP_PASS:document.getElementById('clearSmtpPass').checked},password=document.getElementById('smtpPassInput').value;if(password)values.SMTP_PASS=password;try{const result=await api('/api/admin/auth-config',values);document.getElementById('smtpPassInput').value='';document.getElementById('clearSmtpPass').checked=false;await loadAuthConfiguration();if(el)el.textContent=result.message||'Email configuration saved securely.'}catch(e){if(el)el.textContent='Could not save email configuration: '+e.message}}
async function saveGoogleSsoConfiguration(){const el=document.getElementById('googleAuthConfigStatus'),values={GOOGLE_SSO_ENABLED:document.getElementById('googleSsoEnabledInput').checked?'true':'false',GOOGLE_CLIENT_ID:document.getElementById('googleClientIdInput').value.trim(),GOOGLE_REDIRECT_URI:document.getElementById('googleRedirectInput').value.trim(),GOOGLE_ALLOWED_DOMAINS:document.getElementById('googleDomainsInput').value.trim(),clearGOOGLE_CLIENT_SECRET:document.getElementById('clearGoogleSecret').checked},secret=document.getElementById('googleClientSecretInput').value;if(secret)values.GOOGLE_CLIENT_SECRET=secret;try{const result=await api('/api/admin/auth-config',values);document.getElementById('googleClientSecretInput').value='';document.getElementById('clearGoogleSecret').checked=false;await loadAuthConfiguration();if(el)el.textContent=result.message||'Google Workspace authentication settings saved securely.'}catch(e){if(el)el.textContent='Could not save Google Workspace authentication settings: '+e.message}}
async function sendAuthTestEmail(){if(!me||me.role!=='superadmin')return;const recipient=prompt('Enter the recipient email address for the SMTP test:');if(!recipient)return;try{const result=await api('/api/admin/email-test',{to:recipient.trim()});alert(result.message||'Test email sent.')}catch(e){alert(e.message||'Test email failed.')}}
function field(label,k,type='text',value=''){return `<div class="field"><label>${label}</label><input data-k="${k}" type="${type}" value="${esc(value)}"></div>`}
function vals(){let o={};document.querySelectorAll('#modalHost [data-k],#authFields [data-k]').forEach(e=>o[e.dataset.k]=e.value.trim());return o}
async function start(){
 const params=new URLSearchParams(location.search),handoff=params.get('sso_code'),ssoError=params.get('sso_error');
 try{
  let profile=null;
  if(handoff){
   const exchange=await fetch('/api/sso/exchange',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code:handoff})});
   const result=await exchange.json();
   if(!exchange.ok)throw Error(result.error||'Google sign-in failed.');
   token=result.token;profile=result.user;
   localStorage.setItem('tas_token',token);localStorage.setItem(LAST_ACTIVITY_KEY,String(Date.now()));sessionStorage.setItem('threaviseWelcomePending','1');
   history.replaceState({},'',location.pathname);
  }
  if(token){
   const lastActivityAt=Number(localStorage.getItem(LAST_ACTIVITY_KEY))||0;
   if(lastActivityAt&&Date.now()-lastActivityAt>=SESSION_IDLE_TIMEOUT_MS){
    await logout(false,'Your session expired after 5 minutes of inactivity. Please sign in again.');
    return;
   }
   if(!lastActivityAt)localStorage.setItem(LAST_ACTIVITY_KEY,String(Date.now()));
  }
  const setupResponse=await fetch('/api/setup-status');
  if(!setupResponse.ok)throw Error('Unable to contact the application server. Please retry.');
  const setupStatus=await setupResponse.json();
  if(setupStatus.needsSetup){showAuth(true);return}
  if(!token){
   const configResponse=await fetch('/api/auth/config');
   const config=configResponse.ok?await configResponse.json():{};
   window.googleSsoEnabled=!!config.googleSsoEnabled;
   showAuth(false);
   if(ssoError){const el=document.getElementById('authError');el.textContent='Google sign-in failed. Use your local account or try again.';el.classList.remove('hidden')}
   return;
  }
  if(!profile){
   const identity=await api('/api/me');
   profile=identity.user;
  }
  if(!profile?.id)throw Error('The session is valid but the server did not return a user profile.');
  showAuthenticatedShell(profile);
  await boot(profile);
 }catch(error){
  console.error('Application startup failed:',error);
  // api() clears the token only when the server explicitly rejects the session
  // with 401. Transient network, PostgreSQL or 5xx failures must not destroy it.
  showAuth(false);
  const el=document.getElementById('authError');
  el.textContent=(token?'Your session is being retained. ':'')+(error.message||'Application startup failed. Please retry.');
  el.classList.remove('hidden');
 }
}
function showDashboardBootError(error){
 const dashboard=document.getElementById('dashboard');if(!dashboard)return;
 let notice=document.getElementById('dashboardBootError');
 if(!notice){notice=document.createElement('div');notice.id='dashboardBootError';notice.className='notice';notice.setAttribute('role','alert');dashboard.prepend(notice)}
 notice.textContent='You are signed in, but part of the dashboard could not finish rendering: '+String(error&&error.message||error||'Unknown rendering error');
}
function startSessionActivityMonitor(){
 if(sessionActivityMonitorCleanup||!token)return;
 let lastActivityAt=Number(localStorage.getItem(LAST_ACTIVITY_KEY))||Date.now(),lastStorageWriteAt=0,lastHeartbeatAt=0,idleTimer=null,logoutStarted=false;
 const latestActivity=()=>{
  const shared=Number(localStorage.getItem(LAST_ACTIVITY_KEY));
  if(Number.isFinite(shared)&&shared>lastActivityAt)lastActivityAt=shared;
  return lastActivityAt;
 };
 const logoutForInactivity=()=>{
  if(logoutStarted)return;
  logoutStarted=true;
  void logout(true,'You were signed out automatically after 5 minutes of inactivity.');
 };
 const scheduleIdleCheck=()=>{
  if(idleTimer!==null)window.clearTimeout(idleTimer);
  const remaining=SESSION_IDLE_TIMEOUT_MS-(Date.now()-latestActivity());
  if(remaining<=0){logoutForInactivity();return}
  idleTimer=window.setTimeout(scheduleIdleCheck,remaining);
 };
 const sendActivityHeartbeat=now=>{
  if(now-lastHeartbeatAt<SESSION_ACTIVITY_HEARTBEAT_MS)return;
  lastHeartbeatAt=now;
  api('/api/session/activity',{},'POST').catch(error=>{
   if(error&&error.status===401)logoutForInactivity();
  });
 };
 const recordUserActivity=()=>{
  if(logoutStarted)return;
  const now=Date.now(),previous=latestActivity();
  if(now-previous>=SESSION_IDLE_TIMEOUT_MS){logoutForInactivity();return}
  lastActivityAt=now;
  if(now-lastStorageWriteAt>=1000){localStorage.setItem(LAST_ACTIVITY_KEY,String(now));lastStorageWriteAt=now}
  scheduleIdleCheck();
  sendActivityHeartbeat(now);
 };
 const handleStorageActivity=event=>{
  if(event.key!==LAST_ACTIVITY_KEY||!event.newValue)return;
  const shared=Number(event.newValue);
  if(!Number.isFinite(shared)||shared<=lastActivityAt)return;
  lastActivityAt=shared;
  scheduleIdleCheck();
 };
 const checkOnReturn=()=>{if(document.visibilityState==='visible')scheduleIdleCheck()};
 const activityEvents=['pointerdown','pointermove','keydown','touchstart','wheel','scroll'];
 for(const eventName of activityEvents)window.addEventListener(eventName,recordUserActivity,{passive:true});
 window.addEventListener('storage',handleStorageActivity);
 window.addEventListener('focus',recordUserActivity);
 document.addEventListener('visibilitychange',checkOnReturn);
 scheduleIdleCheck();
 sessionActivityMonitorCleanup=()=>{
  if(idleTimer!==null)window.clearTimeout(idleTimer);
  for(const eventName of activityEvents)window.removeEventListener(eventName,recordUserActivity,{passive:true});
  window.removeEventListener('storage',handleStorageActivity);
  window.removeEventListener('focus',recordUserActivity);
  document.removeEventListener('visibilitychange',checkOnReturn);
 };
}
function showAuthenticatedShell(user){
 if(user&&user.id)me=user;
 if(!me||!me.id)throw Error('A valid authenticated user profile is required.');
 startSessionActivityMonitor();
 document.getElementById('auth').classList.add('hidden');
 document.getElementById('app').classList.remove('hidden');
 document.getElementById('who').textContent=me.displayName||me.username||'Signed in';
 document.getElementById('notifyCount').textContent=notifications.length;
 document.querySelectorAll('.adminOnly').forEach(el=>el.classList.toggle('hidden',!['admin','superadmin'].includes(me.role)));
 document.querySelectorAll('.superAdminOnly').forEach(el=>el.classList.toggle('hidden',me.role!=='superadmin'));
 document.querySelectorAll('.canEdit').forEach(el=>el.classList.toggle('hidden',!canEdit()));
 roles=me.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer'];
}
async function refreshDashboardData(){
 const data=typeof feedSafeApiRequest==='function'?await feedSafeApiRequest('/api/dashboard-data'):await api('/api/dashboard-data');
 db={
  ...data,
  advisories:Array.isArray(data.advisories)?data.advisories:[],
  inventory:Array.isArray(data.inventory)?data.inventory:[],
  inventoryCount:Number(data.inventoryCount??data.inventory?.length??0),
  results:Array.isArray(data.results)?data.results:[],
  products:Array.isArray(data.products)?data.products:[],
  teams:Array.isArray(data.teams)?data.teams:[]
 };
 teams=db.teams;
 notifications=Array.isArray(data.notifications)?data.notifications:[];
 const count=document.getElementById('notifyCount');
 if(count)count.textContent=notifications.length;
 window.__threaviseKnownWorkspaceRevision=String(db.updatedAt||'');
 render();
 return true;
}

async function boot(profile){
 if(profile?.id)showAuthenticatedShell(profile);
 let d;
 try{
  d=await api('/api/dashboard-data');
 }catch(error){
  if(error&&error.status===401){
   const rejected=new Error('Login was accepted, but the next authenticated request was rejected (401). The session was created, but this application instance did not validate it. Please share the Network status for /api/data and the AIC deployment revision.');
   rejected.status=401;
   throw rejected;
  }
  if(token)showDashboardBootError(error);
  return false;
 }
 db={...d,advisories:Array.isArray(d.advisories)?d.advisories:[],inventory:Array.isArray(d.inventory)?d.inventory:[],inventoryCount:Number(d.inventoryCount??d.inventory?.length??0),results:Array.isArray(d.results)?d.results:[],products:Array.isArray(d.products)?d.products:[],teams:Array.isArray(d.teams)?d.teams:[]};
 if(d.currentUser?.id)showAuthenticatedShell(d.currentUser);
 else if(!me?.id)throw Error('Sign-in succeeded, but the server did not return a valid user profile.');
 teams=db.teams;notifications=Array.isArray(d.notifications)?d.notifications:[];
 document.getElementById('notifyCount').textContent=notifications.length;
 await new Promise(resolve=>window.requestAnimationFrame(()=>resolve()));
 try{render()}catch(error){console.error('Initial dashboard render failed:',error);showDashboardBootError(error)}
 try{users=(await api('/api/assignees')).users||[]}catch(err){console.warn('Could not load assignees:',err.message)}
 try{render()}catch(error){console.error('Dashboard refresh render failed:',error);showDashboardBootError(error)}
 // Keep sign-in lightweight. Admin-only modules load their own data when opened.
 window.__threaviseKnownWorkspaceRevision=String(db.updatedAt||'');
 return true;
}




function canEdit(){return !!me&&['superadmin','admin','analyst'].includes(me.role)}
async function logout(call=true,reason=''){
 if(sessionActivityMonitorCleanup){sessionActivityMonitorCleanup();sessionActivityMonitorCleanup=null}
 if(call&&token){try{await api('/api/logout',{})}catch{}}
 token='';me=null;localStorage.removeItem('tas_token');localStorage.removeItem(LAST_ACTIVITY_KEY);showAuth(false);
 if(reason){const error=document.getElementById('authError');if(error){error.textContent=reason;error.classList.remove('hidden')}}
}
function showModuleTab(parent,tab){const root=document.getElementById(parent);if(!root)return;root.querySelectorAll('[data-module-panel]').forEach(panel=>{panel.hidden=panel.dataset.modulePanel!==tab});root.querySelectorAll('[data-module-tab]').forEach(button=>{const active=button.dataset.moduleTab===tab;button.classList.toggle('active',active);button.setAttribute('aria-selected',String(active))});if(parent==='products'){if(tab==='products')void renderProducts();else if(tab==='inventory')void loadInventoryData()}}
function page(p){
 document.querySelectorAll('.page').forEach(x=>x.classList.toggle('active',x.id===p));
 document.querySelectorAll('.nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===p));
 document.getElementById('title').textContent=({dashboard:'Dashboard',products:'Product Management',inventory:'Product Inventory',results:'Impact Results',feeds:'Threat Feeds',users:'User Management',teams:'Team Management',sources:'Source Catalog',queue:'Notifications & Reminders',priority:'Risk Prioritization',reports:'Reports',configurations:'Configurations'})[p]||p;
 if(p==='products'){
  const canManage=!!(me&&['admin','superadmin'].includes(String(me.role||'').toLowerCase()));
  showModuleTab('products',canManage?'products':'inventory');
 }
 if(p==='teams')showModuleTab('teams','teams');
 if(p==='dashboard'&&typeof render==='function')render();
 else if(p==='results'&&typeof renderImpactResultsTable==='function')renderImpactResultsTable();
 else if(p==='inventory'&&typeof loadInventoryData==='function')void loadInventoryData();
}
document.querySelectorAll('.nav button').forEach(b=>b.addEventListener('click',()=>page(b.dataset.page)));
function pill(v){let c=v==='IMPACTED'?'p-red':v==='LIKELY IMPACTED'?'p-orange':v==='VERIFY MATCH'?'p-yellow':v==='NOT AFFECTED'?'p-green':'p-grey';return `<span class="pill ${c}">${esc(v)}</span>`}
function table(h,rows){return rows.length?`<div class="tablewrap"><table><thead><tr>${h.map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`:'<div class="empty">No records to display.</div>'}
function teamName(id){return teams.find(t=>t.id===id)?.name||'Unassigned'}
const pageState={inventory:1,results:1,queue:1},PAGE_SIZE=50;let selectedPageSize=Number(localStorage.getItem("tas_page_size"))||50;
function setPageSize(v){const n=Number(v);if(![10,25,50,100,200].includes(n))return;selectedPageSize=n;localStorage.setItem("tas_page_size",String(n));pageState.results=1;if(document.getElementById('results')?.classList.contains('active'))void renderImpactResultsTable();else render()}
function paginatedTable(containerId,key,headers,rows,rowRenderer){const size=key==="results"?selectedPageSize:PAGE_SIZE,total=rows.length,pages=Math.max(1,Math.ceil(total/size));pageState[key]=Math.min(Math.max(1,pageState[key]||1),pages);const offset=(pageState[key]-1)*size,shown=rows.slice(offset,offset+size),rendered=typeof rowRenderer==='function'?shown.map(rowRenderer):shown,el=document.getElementById(containerId);if(!el)return;el.innerHTML=table(headers,rendered)+`<div class="pager" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 4px;flex-wrap:wrap"><span class="sub">Showing ${total?offset+1:0}–${Math.min(offset+size,total)} of ${total} records · ${size} per page</span><div style="display:flex;align-items:center;gap:6px"><button class="btn" ${pageState[key]<=1?'disabled':''} onclick="changePage('${key}',${pageState[key]-1})">Previous</button><span class="sub">Page ${pageState[key]} of ${pages}</span><button class="btn" ${pageState[key]>=pages?'disabled':''} onclick="changePage('${key}',${pageState[key]+1})">Next</button></div></div>`;const wrap=el.querySelector('.tablewrap');if(wrap){wrap.scrollLeft=0;wrap.scrollTop=0;}}
async function loadCertInLatest(){const host=document.getElementById('certinLatest');if(!host)return;try{const d=await api('/api/certin-latest');const items=Array.isArray(d.items)?d.items:[];host.innerHTML=items.length?items.map(x=>`<div class="feedrow"><div><b>${esc(x.id||'CERT-In advisory')}</b><div class="sub">${esc(x.title||'')}</div></div><div class="right"><span class="sub">${esc(x.date||'')}</span><a href="${esc(x.url||'https://www.cert-in.org.in/')}" target="_blank" rel="noopener noreferrer">View</a></div></div>`).join(''):`<div class="empty">No CERT-In advisories have been collected yet. Use Threat Feeds to refresh enabled sources.</div>`;if(d.error)host.insertAdjacentHTML('beforeend',`<div class="notice">CERT-In collection issue: ${esc(d.error)}</div>`)}catch(err){host.textContent='CERT-In status unavailable: '+err.message}}
function changePage(key,next){pageState[key]=next;if(key==='results'){void renderImpactResultsTable();return}if(key==='inventory'){void renderInventoryTable();return}render();if(key==='queue')loadQueue()}
function sortImpactRows(rows){const mode=document.getElementById('resultSort')?.value||'';const key=mode.startsWith('epss')?'epss':mode.startsWith('cvss')?'cvss':'';if(!key)return rows;const dir=mode.endsWith('desc')?-1:1;return [...rows].sort((a,b)=>{const av=a[key]===undefined||a[key]===''?-1:Number(a[key]),bv=b[key]===undefined||b[key]===''?-1:Number(b[key]);return (av-bv)*dir})}

start();
