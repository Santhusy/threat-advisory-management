'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const htmlFile=path.join(process.cwd(),'public/index.html');
let html=fs.readFileSync(htmlFile,'utf8');
const __navStart=html.indexOf('<nav class="nav">'),__navEnd=html.indexOf('</nav>',__navStart);
console.log('NAV_DISCOVERY_BEGIN\\n'+(__navStart>=0&&__navEnd>__navStart?html.slice(__navStart,__navEnd+6):'NAV_NOT_FOUND')+'\\nNAV_DISCOVERY_END');
const __usersStart=html.indexOf('<section class="page adminOnly" id="users">');
console.log('USERS_DISCOVERY_BEGIN\\n'+(__usersStart>=0?html.slice(__usersStart,__usersStart+1500):'USERS_NOT_FOUND')+'\\nUSERS_DISCOVERY_END');
if(html.includes('auth-settings-console-ui-v2')){console.log('Authentication settings UI already applied.');process.exit(0);}

const panelStart=html.indexOf('<div class="panel" id="authEmailPanel">');
if(panelStart<0)throw Error('Existing Authentication & Email panel not found');
let depth=0,panelEnd=-1,divTags=/<\/?div\b[^>]*>/gi;
divTags.lastIndex=panelStart;
let tag;
while((tag=divTags.exec(html))){depth+=tag[0].startsWith('</')?-1:1;if(depth===0){panelEnd=divTags.lastIndex;break}}
if(panelEnd<0)throw Error('Could not locate end of Authentication & Email panel');

const panel=[
'<div class="panel superAdminOnly" id="authEmailPanel">',
'<div class="head"><div><h2>Authentication & Email Configuration</h2><div class="sub">Set up SMTP for password recovery and Google Workspace for employee SSO.</div></div></div>',
'<div class="notice">Only Super Admins can view or change these settings. Credentials are encrypted before being saved on the server. Leave secret fields blank to keep existing secrets.</div>',
'<h3>SMTP email settings</h3><div class="grid">',
'<div class="field"><label>SMTP host</label><input id="smtpHostInput" placeholder="smtp-relay.gmail.com"></div>',
'<div class="field"><label>SMTP port</label><input id="smtpPortInput" type="number" min="1" max="65535" value="587"></div>',
'<div class="field"><label>SMTP sender email</label><input id="smtpFromInput" type="email" placeholder="security@example.com"></div>',
'<div class="field"><label>SMTP username (optional)</label><input id="smtpUserInput" placeholder="Leave blank if relay does not require login"></div>',
'<div class="field"><label>SMTP password / relay credential</label><input id="smtpPassInput" type="password" autocomplete="new-password" placeholder="Enter to replace saved password"></div>',
'<div class="field"><label>Encryption</label><select id="smtpSecureInput"><option value="false">STARTTLS (usually port 587)</option><option value="true">Implicit TLS (usually port 465)</option></select></div>',
'</div><div class="field"><label><input id="clearSmtpPass" type="checkbox"> Clear saved SMTP password</label></div>',
'<div id="smtpState" class="sub">SMTP status: not loaded</div><div class="actions"><button class="btn" onclick="sendAuthTestEmail()">Send test email</button></div><hr>',
'<h3>Google Workspace SSO (OpenID Connect)</h3><div class="field"><label><input id="googleSsoEnabledInput" type="checkbox"> Enable Google Workspace SSO</label></div>',
'<div class="grid"><div class="field"><label>Google OAuth Client ID</label><input id="googleClientIdInput" placeholder="OAuth 2.0 Web Client ID"></div>',
'<div class="field"><label>Google OAuth Client Secret</label><input id="googleClientSecretInput" type="password" autocomplete="new-password" placeholder="Enter to replace saved secret"></div>',
'<div class="field"><label>Allowed Workspace domains (comma-separated)</label><input id="googleDomainsInput" placeholder="example.com, subsidiary.example.com"></div>',
'<div class="field"><label>Authorized redirect URI</label><input id="googleRedirectInput" placeholder="https://your-host/auth/google/callback"></div></div>',
'<div class="field"><label><input id="clearGoogleSecret" type="checkbox"> Clear saved Google Client Secret</label></div>',
'<div class="notice">Register this exact callback URL in Google Cloud Console: <code id="googleCallbackHint">https://YOUR_HOST/auth/google/callback</code></div>',
'<div id="googleState" class="sub">Google SSO status: not loaded</div><hr>',
'<div class="grid"><div class="field"><label>Session lifetime</label><input id="authSessionTtl" value="14 days" disabled></div><div class="field"><label>Saved credentials</label><div id="authSecretState" class="sub">Not loaded</div></div></div>',
'<div class="actions"><button class="btn primary" onclick="saveAuthConfiguration()">Save authentication settings</button><button class="btn" onclick="loadAuthConfiguration()">Reload settings</button></div>',
'<div id="authConfigStatus" class="notice" aria-live="polite">Load authentication settings to begin.</div></div>'
].join('\n');
html=html.slice(0,panelStart)+panel+html.slice(panelEnd);

// The credentials panel is Super Admin-only.
const adminGate="document.querySelectorAll('.adminOnly').forEach(el=>el.classList.toggle('hidden',!['admin','superadmin'].includes(me.role)));";
if(!html.includes(adminGate))throw Error('Could not locate Admin role visibility code');
html=html.replace(adminGate,adminGate+"document.querySelectorAll('.superAdminOnly').forEach(el=>el.classList.toggle('hidden',me.role!=='superadmin'));");

// Make the role field visible; regular Admins cannot grant Admin/Super Admin roles.
const hiddenRole=/<div class="field hidden"><label>Role<\/label><select data-k="role">[\s\S]*?<\/select><\/div>/;
if(!hiddenRole.test(html))throw Error('Hidden Role selector not found');
const roleOptionsInterpolation='$'+'{roleOptions}';
html=html.replace(hiddenRole,'<div class="field"><label>Role</label><select data-k="role">'+roleOptionsInterpolation+'</select></div>');
const showUserAnchor="function showUser(x={}){modal('User account',";
if(!html.includes(showUserAnchor))throw Error('User editor function not found');
html=html.replace(showUserAnchor,
"function showUser(x={}){const roleOptions=(me&&me.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer']).map(role=>'<option value=\"'+role+'\" '+((x.role||'analyst')===role?'selected':'')+'>'+({superadmin:'Super Admin — full access',admin:'Administrator — full access',analyst:'Analyst — edit and scan',viewer:'Viewer — read only'})[role]+'</option>').join('');modal('User account',");

// Editable SMTP and Google SSO settings handlers. Password/secret fields are never returned.
const functionStart=html.indexOf('async function loadAuthConfiguration(){');
const functionEnd=html.indexOf('\nfunction field(label,k,type=',functionStart);
if(functionStart<0||functionEnd<0)throw Error('Existing auth status functions not found');
const functions=[
"async function loadAuthConfiguration(){if(!me||me.role!=='superadmin')return;const el=document.getElementById('authConfigStatus');if(!el)return;try{const c=await api('/api/admin/auth-config');document.getElementById('smtpHostInput').value=c.smtpHost||'';document.getElementById('smtpPortInput').value=c.smtpPort||587;document.getElementById('smtpFromInput').value=c.smtpFrom||'';document.getElementById('smtpUserInput').value=c.smtpUser||'';document.getElementById('smtpSecureInput').value=c.smtpSecure?'true':'false';document.getElementById('smtpPassInput').value='';document.getElementById('smtpPassInput').placeholder=c.smtpPasswordSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleSsoEnabledInput').checked=!!c.googleSsoEnabled;document.getElementById('googleClientIdInput').value=c.googleClientId||'';document.getElementById('googleClientSecretInput').value='';document.getElementById('googleClientSecretInput').placeholder=c.googleClientSecretSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleDomainsInput').value=(c.allowedGoogleDomains||[]).join(', ');document.getElementById('googleRedirectInput').value=c.googleRedirectUri||'';document.getElementById('authSessionTtl').value=(c.sessionTtlDays||14)+' days';document.getElementById('smtpState').textContent='SMTP: '+(c.smtpConfigured?'Configured':'Not configured');document.getElementById('googleState').textContent='Google SSO: '+(c.googleSsoEnabled?'Enabled and configured':'Disabled or incomplete');document.getElementById('authSecretState').textContent='SMTP password: '+(c.smtpPasswordSet?'Saved':'Not saved')+'; Google client secret: '+(c.googleClientSecretSet?'Saved':'Not saved');document.getElementById('googleCallbackHint').textContent=location.origin+'/auth/google/callback';el.textContent='Settings loaded. Save changes to apply them.'}catch(e){el.textContent='Could not load authentication settings: '+e.message}}",
"async function saveAuthConfiguration(){const el=document.getElementById('authConfigStatus'),values={SMTP_HOST:document.getElementById('smtpHostInput').value.trim(),SMTP_PORT:document.getElementById('smtpPortInput').value,SMTP_FROM:document.getElementById('smtpFromInput').value.trim(),SMTP_USER:document.getElementById('smtpUserInput').value.trim(),SMTP_SECURE:document.getElementById('smtpSecureInput').value,GOOGLE_SSO_ENABLED:document.getElementById('googleSsoEnabledInput').checked?'true':'false',GOOGLE_CLIENT_ID:document.getElementById('googleClientIdInput').value.trim(),GOOGLE_REDIRECT_URI:document.getElementById('googleRedirectInput').value.trim(),GOOGLE_ALLOWED_DOMAINS:document.getElementById('googleDomainsInput').value.trim(),clearSMTP_PASS:document.getElementById('clearSmtpPass').checked,clearGOOGLE_CLIENT_SECRET:document.getElementById('clearGoogleSecret').checked};const smtpPassword=document.getElementById('smtpPassInput').value,googleSecret=document.getElementById('googleClientSecretInput').value;if(smtpPassword)values.SMTP_PASS=smtpPassword;if(googleSecret)values.GOOGLE_CLIENT_SECRET=googleSecret;try{const result=await api('/api/admin/auth-config',values);document.getElementById('smtpPassInput').value='';document.getElementById('googleClientSecretInput').value='';document.getElementById('clearSmtpPass').checked=false;document.getElementById('clearGoogleSecret').checked=false;await loadAuthConfiguration();el.textContent=result.message||'Authentication settings saved securely.'}catch(e){el.textContent='Could not save authentication settings: '+e.message}}",
"async function sendAuthTestEmail(){if(!me||me.role!=='superadmin')return;const recipient=prompt('Enter the recipient email address for the SMTP test:');if(!recipient)return;try{const result=await api('/api/admin/email-test',{to:recipient.trim()});alert(result.message||'Test email sent.')}catch(e){alert(e.message||'Test email failed.')}}"
].join('\n');
html=html.slice(0,functionStart)+functions+html.slice(functionEnd);

const scripts=html.split('<script').slice(1).map(block=>{const a=block.indexOf('>'),b=block.indexOf('</script>');return a>=0&&b>a?block.slice(a+1,b):''}).filter(Boolean);
scripts.forEach((script,index)=>new vm.Script(script,{filename:'auth-settings-ui-'+index+'.js'}));
html+='\n<!-- auth-settings-console-ui-v2 -->';
fs.writeFileSync(htmlFile,html);
if(!html.includes('smtpHostInput')||!html.includes('saveAuthConfiguration')||!html.includes('roleOptions'))throw Error('Auth settings UI or user role selector missing after build.');
console.log('Added editable SMTP/Google SSO settings panel and visible user role selector.');
