'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const htmlFile=path.join(process.cwd(),'public/index.html');
let html=fs.readFileSync(htmlFile,'utf8');
if(html.includes('auth-settings-modules-ui-v3')){console.log('Separate Configurations and Authentication modules already applied.');process.exit(0);}

// Remove the old combined settings panel from User Management.
const panelStart=html.indexOf('<div class="panel" id="authEmailPanel">');
if(panelStart<0)throw Error('Existing authentication status panel not found');
let depth=0,panelEnd=-1;
const divTags=/<\/?div\b[^>]*>/gi;
divTags.lastIndex=panelStart;
let tag;
while((tag=divTags.exec(html))){
 depth+=tag[0].startsWith('</')?-1:1;
 if(depth===0){panelEnd=divTags.lastIndex;break;}
}
if(panelEnd<0)throw Error('Could not locate end of the old authentication panel');
html=html.slice(0,panelStart)+html.slice(panelEnd);

// Add two independent Super Admin navigation modules.
const userNav='<button data-page="users" class="adminOnly">♙ &nbsp; User Management</button>';
if(!html.includes('data-page="configurations"')){
 if(!html.includes(userNav))throw Error('Could not find the User Management navigation item');
 html=html.replace(userNav,userNav+'<button data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button><button data-page="authentication" class="superAdminOnly">🔐 &nbsp; Authentication</button>');
}

// SMTP and email delivery belong in Configurations.
const pages=[
'<section class="page superAdminOnly" id="configurations">',
'<div class="head"><div><h1>Configurations</h1><div class="sub">Manage application email delivery and configuration settings.</div></div></div>',
'<div class="panel" id="emailConfigurationPanel">',
'<h2>Authentication & Email Configuration</h2>',
'<div class="sub">Configure SMTP for password recovery emails and application email delivery.</div>',
'<div class="notice">Only Super Admins can view or change these settings. Credentials are encrypted before being saved on the server. Leave secret fields blank to keep existing secrets.</div>',
'<h3>SMTP email settings</h3><div class="grid">',
'<div class="field"><label>SMTP host</label><input id="smtpHostInput" placeholder="smtp-relay.gmail.com"></div>',
'<div class="field"><label>SMTP port</label><input id="smtpPortInput" type="number" min="1" max="65535" value="587"></div>',
'<div class="field"><label>SMTP sender email</label><input id="smtpFromInput" type="email" placeholder="security@example.com"></div>',
'<div class="field"><label>SMTP username (optional)</label><input id="smtpUserInput" placeholder="Leave blank if relay does not require login"></div>',
'<div class="field"><label>SMTP password / relay credential</label><input id="smtpPassInput" type="password" autocomplete="new-password" placeholder="Enter to replace saved password"></div>',
'<div class="field"><label>Encryption</label><select id="smtpSecureInput"><option value="false">STARTTLS (usually port 587)</option><option value="true">Implicit TLS (usually port 465)</option></select></div>',
'</div>',
'<div class="field"><label><input id="clearSmtpPass" type="checkbox"> Clear saved SMTP password</label></div>',
'<div class="grid"><div class="field"><label>SMTP status</label><div id="smtpState" class="sub">Not loaded</div></div><div class="field"><label>Saved SMTP credential</label><div id="authSecretState" class="sub">Not loaded</div></div></div>',
'<div class="actions"><button class="btn" onclick="sendAuthTestEmail()">Send test email</button><button class="btn" onclick="loadAuthConfiguration()">Reload settings</button><button class="btn primary" onclick="saveEmailConfiguration()">Save configuration</button></div>',
'<div id="authConfigStatus" class="notice" aria-live="polite">Load email configuration to begin.</div>',
'</div></section>',
'<section class="page superAdminOnly" id="authentication">',
'<div class="head"><div><h1>Authentication</h1><div class="sub">Manage Google Workspace single sign-on using OpenID Connect.</div></div></div>',
'<div class="panel" id="googleSsoConfigurationPanel">',
'<h2>Google Workspace SSO (OpenID Connect)</h2>',
'<div class="sub">Configure Google Workspace sign-in for provisioned application users.</div>',
'<div class="field"><label><input id="googleSsoEnabledInput" type="checkbox"> Enable Google Workspace SSO</label></div>',
'<div class="grid">',
'<div class="field"><label>Google OAuth Client ID</label><input id="googleClientIdInput" placeholder="OAuth 2.0 Web Client ID"></div>',
'<div class="field"><label>Google OAuth Client Secret</label><input id="googleClientSecretInput" type="password" autocomplete="new-password" placeholder="Enter to replace saved secret"></div>',
'<div class="field"><label>Allowed Workspace domains (comma-separated)</label><input id="googleDomainsInput" placeholder="example.com, subsidiary.example.com"></div>',
'<div class="field"><label>Authorized redirect URI</label><input id="googleRedirectInput" placeholder="https://your-host/auth/google/callback"></div>',
'</div>',
'<div class="field"><label><input id="clearGoogleSecret" type="checkbox"> Clear saved Google Client Secret</label></div>',
'<div class="notice">Register this exact callback URL in Google Cloud Console: <code id="googleCallbackHint">https://YOUR_HOST/auth/google/callback</code></div>',
'<div class="grid"><div class="field"><label>Google SSO status</label><div id="googleState" class="sub">Not loaded</div></div><div class="field"><label>Saved Google client secret</label><div id="googleSecretState" class="sub">Not loaded</div></div><div class="field"><label>Session lifetime</label><input id="authSessionTtl" value="14 days" disabled></div></div>',
'<div class="actions"><button class="btn" onclick="loadAuthConfiguration()">Reload settings</button><button class="btn primary" onclick="saveGoogleSsoConfiguration()">Save SSO settings</button></div>',
'<div id="googleAuthConfigStatus" class="notice" aria-live="polite">Load Google Workspace SSO settings to begin.</div>',
'</div></section>'
].join('\n');
const teamsAnchor='<section class="page adminOnly" id="teams">';
if(!html.includes(teamsAnchor))throw Error('Could not find Team Management page insertion point');
if(!html.includes('id="configurations"'))html=html.replace(teamsAnchor,pages+teamsAnchor);

// Settings are Super Admin-only, including their navigation entries.
const adminGate="document.querySelectorAll('.adminOnly').forEach(el=>el.classList.toggle('hidden',!['admin','superadmin'].includes(me.role)));";
const superAdminGate="document.querySelectorAll('.superAdminOnly').forEach(el=>el.classList.toggle('hidden',me.role!=='superadmin'));";
if(!html.includes(adminGate))throw Error('Could not locate Admin role visibility code');
if(!html.includes(superAdminGate))html=html.replace(adminGate,adminGate+superAdminGate);

// Allow Super Admins to manage roles; regular Admins can assign only Analyst or Viewer.
const hiddenRole=/<div class="field hidden"><label>Role<\/label><select data-k="role">[\s\S]*?<\/select><\/div>/;
if(!hiddenRole.test(html))throw Error('Hidden Role selector not found');
const roleOptionsInterpolation='$'+'{roleOptions}';
html=html.replace(hiddenRole,'<div class="field"><label>Role</label><select data-k="role">'+roleOptionsInterpolation+'</select></div>');
const showUserAnchor="function showUser(x={}){modal('User account',";
if(!html.includes(showUserAnchor))throw Error('User editor function not found');
html=html.replace(showUserAnchor,
"function showUser(x={}){const roleOptions=(me&&me.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer']).map(role=>'<option value=\"'+role+'\" '+((x.role||'analyst')===role?'selected':'')+'>'+({superadmin:'Super Admin — full access',admin:'Administrator — full access',analyst:'Analyst — edit and scan',viewer:'Viewer — read only'})[role]+'</option>').join('');modal('User account',");

// Keep one loader for reading the shared settings API, with independent save actions per module.
const functionStart=html.indexOf('async function loadAuthConfiguration(){');
const functionEnd=html.indexOf('\nfunction field(label,k,type=',functionStart);
if(functionStart<0||functionEnd<0)throw Error('Existing authentication settings handlers not found');
const functions=[
"async function loadAuthConfiguration(){if(!me||me.role!=='superadmin')return;const emailStatus=document.getElementById('authConfigStatus'),googleStatus=document.getElementById('googleAuthConfigStatus');try{const c=await api('/api/admin/auth-config');document.getElementById('smtpHostInput').value=c.smtpHost||'';document.getElementById('smtpPortInput').value=c.smtpPort||587;document.getElementById('smtpFromInput').value=c.smtpFrom||'';document.getElementById('smtpUserInput').value=c.smtpUser||'';document.getElementById('smtpSecureInput').value=c.smtpSecure?'true':'false';document.getElementById('smtpPassInput').value='';document.getElementById('smtpPassInput').placeholder=c.smtpPasswordSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleSsoEnabledInput').checked=!!c.googleSsoEnabled;document.getElementById('googleClientIdInput').value=c.googleClientId||'';document.getElementById('googleClientSecretInput').value='';document.getElementById('googleClientSecretInput').placeholder=c.googleClientSecretSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleDomainsInput').value=(c.allowedGoogleDomains||[]).join(', ');document.getElementById('googleRedirectInput').value=c.googleRedirectUri||'';document.getElementById('authSessionTtl').value=(c.sessionTtlDays||14)+' days';document.getElementById('smtpState').textContent=c.smtpConfigured?'Configured':'Not configured';document.getElementById('googleState').textContent=c.googleSsoEnabled?'Enabled and configured':'Disabled or incomplete';document.getElementById('authSecretState').textContent=c.smtpPasswordSet?'Saved':'Not saved';document.getElementById('googleSecretState').textContent=c.googleClientSecretSet?'Saved':'Not saved';document.getElementById('googleCallbackHint').textContent=location.origin+'/auth/google/callback';if(emailStatus)emailStatus.textContent='Email configuration loaded.';if(googleStatus)googleStatus.textContent='Google Workspace SSO settings loaded.'}catch(e){if(emailStatus)emailStatus.textContent='Could not load email configuration: '+e.message;if(googleStatus)googleStatus.textContent='Could not load Google Workspace SSO settings: '+e.message}}",
"async function saveEmailConfiguration(){const el=document.getElementById('authConfigStatus'),values={SMTP_HOST:document.getElementById('smtpHostInput').value.trim(),SMTP_PORT:document.getElementById('smtpPortInput').value,SMTP_FROM:document.getElementById('smtpFromInput').value.trim(),SMTP_USER:document.getElementById('smtpUserInput').value.trim(),SMTP_SECURE:document.getElementById('smtpSecureInput').value,clearSMTP_PASS:document.getElementById('clearSmtpPass').checked},password=document.getElementById('smtpPassInput').value;if(password)values.SMTP_PASS=password;try{const result=await api('/api/admin/auth-config',values);document.getElementById('smtpPassInput').value='';document.getElementById('clearSmtpPass').checked=false;await loadAuthConfiguration();if(el)el.textContent=result.message||'Email configuration saved securely.'}catch(e){if(el)el.textContent='Could not save email configuration: '+e.message}}",
"async function saveGoogleSsoConfiguration(){const el=document.getElementById('googleAuthConfigStatus'),values={GOOGLE_SSO_ENABLED:document.getElementById('googleSsoEnabledInput').checked?'true':'false',GOOGLE_CLIENT_ID:document.getElementById('googleClientIdInput').value.trim(),GOOGLE_REDIRECT_URI:document.getElementById('googleRedirectInput').value.trim(),GOOGLE_ALLOWED_DOMAINS:document.getElementById('googleDomainsInput').value.trim(),clearGOOGLE_CLIENT_SECRET:document.getElementById('clearGoogleSecret').checked},secret=document.getElementById('googleClientSecretInput').value;if(secret)values.GOOGLE_CLIENT_SECRET=secret;try{const result=await api('/api/admin/auth-config',values);document.getElementById('googleClientSecretInput').value='';document.getElementById('clearGoogleSecret').checked=false;await loadAuthConfiguration();if(el)el.textContent=result.message||'Google Workspace SSO settings saved securely.'}catch(e){if(el)el.textContent='Could not save Google Workspace SSO settings: '+e.message}}",
"async function sendAuthTestEmail(){if(!me||me.role!=='superadmin')return;const recipient=prompt('Enter the recipient email address for the SMTP test:');if(!recipient)return;try{const result=await api('/api/admin/email-test',{to:recipient.trim()});alert(result.message||'Test email sent.')}catch(e){alert(e.message||'Test email failed.')}}"
].join('\n');
html=html.slice(0,functionStart)+functions+html.slice(functionEnd);

const scripts=html.split('<script').slice(1).map(block=>{const a=block.indexOf('>'),b=block.indexOf('</script>');return a>=0&&b>a?block.slice(a+1,b):''}).filter(Boolean);
scripts.forEach((script,index)=>new vm.Script(script,{filename:'authentication-modules-ui-'+index+'.js'}));
html+='\n<!-- auth-settings-modules-ui-v3 -->';
fs.writeFileSync(htmlFile,html);
const configSection=html.match(/<section class="page superAdminOnly" id="configurations">([\s\S]*?)<\/section>/);
const authSection=html.match(/<section class="page superAdminOnly" id="authentication">([\s\S]*?)<\/section>/);
if(!configSection||!authSection||!html.includes('data-page="configurations"')||!html.includes('data-page="authentication"'))throw Error('Separate Configurations and Authentication modules were not created');
if(!configSection[1].includes('smtpHostInput')||configSection[1].includes('googleClientIdInput'))throw Error('SMTP configuration is not isolated from the Authentication module');
if(!authSection[1].includes('googleClientIdInput')||authSection[1].includes('smtpHostInput'))throw Error('Google Workspace SSO is not isolated from Configurations');
if(!html.includes('roleOptions')||!html.includes('saveEmailConfiguration')||!html.includes('saveGoogleSsoConfiguration'))throw Error('User role controls or independent settings save actions are missing');
console.log('Moved SMTP email settings to Configurations and Google Workspace SSO to Authentication.');
