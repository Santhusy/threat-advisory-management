'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const root=process.cwd(),file=path.join(root,'public/index.html');
let html=fs.readFileSync(file,'utf8');
if(html.includes('smtpHostInput')&&html.includes('googleClientSecretInput'))throw Error('Authentication settings form already applied');
const start=html.indexOf('<div class="panel" id="authEmailPanel">');
if(start<0)throw Error('Existing Authentication & Email status panel is missing');
let depth=0,end=-1,re=/<\/?div\b[^>]*>/gi;re.lastIndex=start;let m;
while((m=re.exec(html))){depth+=m[0].startsWith('</')?-1:1;if(depth===0){end=re.lastIndex;break}}
if(end<0)throw Error('Unable to find end of the authentication panel');
const panel=[
'<div class="panel superAdminOnly" id="authEmailPanel">',
'<div class="head"><div><h2>Authentication & Email Configuration</h2><div class="sub">Configure SMTP for password recovery and Google Workspace for employee SSO.</div></div></div>',
'<div class="notice">Only Super Admins can view or change these settings. Passwords and OAuth secrets are encrypted before server-side storage. Leave secret fields blank to keep saved credentials.</div>',
'<h3>SMTP email settings</h3><div class="grid">',
'<div class="field"><label>SMTP host</label><input id="smtpHostInput" placeholder="smtp-relay.gmail.com"></div>',
'<div class="field"><label>SMTP port</label><input id="smtpPortInput" type="number" min="1" max="65535" value="587"></div>',
'<div class="field"><label>SMTP sender email</label><input id="smtpFromInput" type="email" placeholder="security@example.com"></div>',
'<div class="field"><label>SMTP username (optional)</label><input id="smtpUserInput" placeholder="Leave blank if relay does not require login"></div>',
'<div class="field"><label>SMTP password / relay credential</label><input id="smtpPassInput" type="password" autocomplete="new-password" placeholder="Enter to replace saved password"></div>',
'<div class="field"><label>TLS mode</label><select id="smtpSecureInput"><option value="false">STARTTLS (usually 587)</option><option value="true">Implicit TLS (usually 465)</option></select></div></div>',
'<div class="field"><label><input id="clearSmtpPass" type="checkbox"> Clear saved SMTP password</label></div>',
'<div id="smtpState" class="sub">SMTP status: not loaded</div><div class="actions"><button class="btn" onclick="sendAuthTestEmail()">Send test email</button></div><hr>',
'<h3>Google Workspace SSO (OpenID Connect)</h3><div class="field"><label><input id="googleSsoEnabledInput" type="checkbox"> Enable Google Workspace SSO</label></div>',
'<div class="grid"><div class="field"><label>Google OAuth Client ID</label><input id="googleClientIdInput" placeholder="OAuth 2.0 Web Client ID"></div>',
'<div class="field"><label>Google OAuth Client Secret</label><input id="googleClientSecretInput" type="password" autocomplete="new-password" placeholder="Enter to replace saved secret"></div>',
'<div class="field"><label>Allowed Workspace domains (comma-separated)</label><input id="googleDomainsInput" placeholder="example.com, subsidiary.example.com"></div>',
'<div class="field"><label>Authorized redirect URI</label><input id="googleRedirectInput" placeholder="https://your-host/auth/google/callback"></div></div>',
'<div class="field"><label><input id="clearGoogleSecret" type="checkbox"> Clear saved Google Client Secret</label></div>',
'<div class="notice">Register this exact callback URL in Google Cloud Console: <code id="googleCallbackHint">https://YOUR_HOST/auth/google/callback</code></div>',
'<div id="googleState" class="sub">Google SSO status: not loaded</div><hr>',
'<div class="grid"><div class="field"><label>Session lifetime</label><input id="authSessionTtl" value="14 days" disabled></div><div class="field"><label>Configured secrets</label><div id="authSecretState" class="sub">Not loaded</div></div></div>',
'<div class="actions"><button class="btn primary" onclick="saveAuthConfiguration()">Save authentication settings</button><button class="btn" onclick="loadAuthConfiguration()">Reload settings</button></div>',
'<div id="authConfigStatus" class="notice" aria-live="polite">Load authentication settings to begin.</div></div>'
].join('\n');
html=html.slice(0,start)+panel+html.slice(end);

// Show Authentication & Email only to Super Admins.
const gate="document.querySelectorAll('.adminOnly').forEach(el=>el.classList.toggle('hidden',!['admin','superadmin'].includes(me.role)));";
if(!html.includes(gate))throw Error('Admin module visibility anchor not found');
html=html.replace(gate,gate+"document.querySelectorAll('.superAdminOnly').forEach(el=>el.classList.toggle('hidden',me.role!=='superadmin'));");

// Add the role options actually omitted from the form. Admins can choose Analyst/Viewer;
// Super Admins can also create Admin and additional Super Admin accounts.
const hiddenRole=/<div class="field hidden"><label>Role<\/label><select data-k="role">[\s\S]*?<\/select><\/div>/;
if(!hiddenRole.test(html))throw Error('Hidden role dropdown not found');
html=html.replace(hiddenRole,'<div class="field"><label>Role</label><select data-k="role">${roleOptions}</select></div>');
const showAnchor="function showUser(x={}){modal('User account',";
if(!html.includes(showAnchor))throw Error('User editor function anchor not found');
const showReplacement="function showUser(x={}){const roleOptions=(me?.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer']).map(role=>'<option value=\"'+role+'\" '+((x.role||'analyst')===role?'selected':'')+'>'+({superadmin:'Super Admin — full access',admin:'Administrator — full access',analyst:'Analyst — edit and scan',viewer:'Viewer — read only'})[role]+'</option>').join('');modal('User account',";
html=html.replace(showAnchor,showReplacement);

// Editable settings form handlers. Secret values are never fetched back into the browser.
const formStart=html.indexOf('async function loadAuthConfiguration(){'),formEnd=html.indexOf('\nfunction field(label,k,type=',formStart);
if(formStart<0||formEnd<0)throw Error('Existing auth configuration UI functions not found');
const funcs=[
"async function loadAuthConfiguration(){const el=document.getElementById('authConfigStatus');if(!el)return;try{const c=await api('/api/admin/auth-config');document.getElementById('smtpHostInput').value=c.smtpHost||'';document.getElementById('smtpPortInput').value=c.smtpPort||587;document.getElementById('smtpFromInput').value=c.smtpFrom||'';document.getElementById('smtpUserInput').value=c.smtpUser||'';document.getElementById('smtpSecureInput').value=c.smtpSecure?'true':'false';document.getElementById('smtpPassInput').value='';document.getElementById('smtpPassInput').placeholder=c.smtpPasswordSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleSsoEnabledInput').checked=!!c.googleSsoEnabled;document.getElementById('googleClientIdInput').value=c.googleClientId||'';document.getElementById('googleClientSecretInput').value='';document.getElementById('googleClientSecretInput').placeholder=c.googleClientSecretSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleDomainsInput').value=(c.allowedGoogleDomains||[]).join(', ');document.getElementById('googleRedirectInput').value=c.googleRedirectUri||'';document.getElementById('authSessionTtl').value=(c.sessionTtlDays||14)+' days';document.getElementById('smtpState').textContent='SMTP: '+(c.smtpConfigured?'Configured':'Not configured');document.getElementById('googleState').textContent='Google SSO: '+(c.googleSsoEnabled?'Enabled and configured':'Disabled or incomplete');document.getElementById('authSecretState').textContent='SMTP password: '+(c.smtpPasswordSet?'Saved':'Not saved')+'; Google client secret: '+(c.googleClientSecretSet?'Saved':'Not saved');document.getElementById('googleCallbackHint').textContent=location.origin+'/auth/google/callback';el.textContent='Settings loaded. Save changes to apply them.'}catch(e){el.textContent='Could not load authentication settings: '+e.message}}",
"async function saveAuthConfiguration(){const el=document.getElementById('authConfigStatus'),b={SMTP_HOST:document.getElementById('smtpHostInput').value.trim(),SMTP_PORT:document.getElementById('smtpPortInput').value,SMTP_FROM:document.getElementById('smtpFromInput').value.trim(),SMTP_USER:document.getElementById('smtpUserInput').value.trim(),SMTP_SECURE:document.getElementById('smtpSecureInput').value,GOOGLE_SSO_ENABLED:document.getElementById('googleSsoEnabledInput').checked?'true':'false',GOOGLE_CLIENT_ID:document.getElementById('googleClientIdInput').value.trim(),GOOGLE_REDIRECT_URI:document.getElementById('googleRedirectInput').value.trim(),GOOGLE_ALLOWED_DOMAINS:document.getElementById('googleDomainsInput').value.trim(),clearSMTP_PASS:document.getElementById('clearSmtpPass').checked,clearGOOGLE_CLIENT_SECRET:document.getElementById('clearGoogleSecret').checked};const sp=document.getElementById('smtpPassInput').value,gp=document.getElementById('googleClientSecretInput').value;if(sp)b.SMTP_PASS=sp;if(gp)b.GOOGLE_CLIENT_SECRET=gp;try{const r=await api('/api/admin/auth-config',b);el.textContent=r.message||'Authentication settings saved.';document.getElementById('smtpPassInput').value='';document.getElementById('googleClientSecretInput').value='';document.getElementById('clearSmtpPass').checked=false;document.getElementById('clearGoogleSecret').checked=false;await loadAuthConfiguration();el.textContent=r.message||'Authentication settings saved securely.'}catch(e){el.textContent='Could not save authentication settings: '+e.message}}",
"async function sendAuthTestEmail(){const to=prompt('Enter the recipient address for the SMTP test:');if(!to)return;try{const r=await api('/api/admin/email-test',{to:to.trim()});alert(r.message||'Test email sent.')}catch(e){alert(e.message||'Test email failed.')}}"
].join('\n');
html=html.slice(0,formStart)+funcs+html.slice(formEnd);
const scripts=html.split('<script').slice(1).map(p=>{const a=p.indexOf('>'),b=p.indexOf('</script>');return a>=0&&b>a?p.slice(a+1,b):''}).filter(x=>x.trim());
scripts.forEach((code,i)=>new vm.Script(code,{filename:'auth-config-ui-'+i+'.js'}));
fs.writeFileSync(file,html);
{
 const dir=path.join(root,'tests');fs.mkdirSync(dir,{recursive:true});
 const lines=[
 "'use strict';",
 "const {test}=require('node:test');const assert=require('node:assert/strict');const {spawn}=require('node:child_process');const net=require('node:net');const fs=require('node:fs');const os=require('node:os');const path=require('node:path');",
 "const wait=ms=>new Promise(r=>setTimeout(r,ms));",
 "async function freePort(){return new Promise((resolve,reject)=>{const s=net.createServer();s.once('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p))})})}",
 "async function start(port,dir){const child=spawn(process.execPath,['server.js'],{cwd:process.cwd(),env:{...process.env,PORT:String(port),HOST:'127.0.0.1',DATA_DIR:dir,INITIAL_ADMIN_SETUP_TOKEN:'auth-ui-test-token'},stdio:'ignore'});const base='http://127.0.0.1:'+port;for(let i=0;i<100;i++){try{if((await fetch(base+'/api/setup-status')).ok)return {child,base}}catch{}await wait(80)}child.kill();throw Error('Server startup timeout')}",
 "async function stop(c){if(!c||c.exitCode!==null)return;c.kill();await Promise.race([new Promise(r=>c.once('exit',r)),wait(2000)])}",
 "async function post(base,url,body,token){return fetch(base+url,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(body)})}",
 "test('Super Admin auth settings are configurable and encrypted',async()=>{const port=await freePort(),dir=fs.mkdtempSync(path.join(os.tmpdir(),'tam-auth-ui-'));let app;try{app=await start(port,dir);const setup=await post(app.base,'/api/setup',{username:'root',password:'RootPassword123!',setupToken:'auth-ui-test-token'}),sd=await setup.json(),token=sd.token;const saved=await post(app.base,'/api/admin/auth-config',{SMTP_HOST:'smtp-relay.example.com',SMTP_PORT:'587',SMTP_FROM:'security@example.com',SMTP_PASS:'mail-secret-value',SMTP_SECURE:'false',GOOGLE_SSO_ENABLED:'false'},token);assert.equal(saved.status,200);const response=await fetch(app.base+'/api/admin/auth-config',{headers:{authorization:'Bearer '+token}}),cfg=await response.json();assert.equal(cfg.smtpConfigured,true);assert.equal(cfg.smtpPasswordSet,true);assert.equal(cfg.smtpPass,undefined);const raw=fs.readFileSync(path.join(dir,'auth-settings.json'),'utf8');assert.ok(!raw.includes('mail-secret-value'));const created=await post(app.base,'/api/users',{username:'ordinary-admin',password:'AdminPassword123!',role:'admin',teamIds:[]},token);assert.equal(created.status,200);const login=await post(app.base,'/api/login',{username:'ordinary-admin',password:'AdminPassword123!'}),ld=await login.json(),denied=await fetch(app.base+'/api/admin/auth-config',{headers:{authorization:'Bearer '+ld.token}});assert.equal(denied.status,403)}finally{if(app)await stop(app.child);fs.rmSync(dir,{recursive:true,force:true})}});",
 "test('role dropdown is visible with appropriate choices',()=>{const h=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');assert.match(h,/class=\"field\"><label>Role<\\\\/label><select data-k=\"role\">/);assert.match(h,/\\['superadmin','admin','analyst','viewer'\\]/);assert.match(h,/\\['analyst','viewer'\\]/);assert.match(h,/id=\"authEmailPanel\"/);});"
 ];fs.writeFileSync(path.join(dir,'auth-config-ui.test.js'),lines.join('\n'));
}
console.log('Added editable SMTP and Google Workspace settings, encrypted credential storage and role selector.');
