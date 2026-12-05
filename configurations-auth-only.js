'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const file=path.join(process.cwd(),'public/index.html');
let html=fs.readFileSync(file,'utf8');
if(html.includes('configurations-auth-only-v1')){console.log('Configurations already contains only authentication and is last in navigation.');process.exit(0);}

function takeSection(source,id,role='superAdminOnly'){
 const opening='<section class="page '+role+'" id="'+id+'">';
 const start=source.indexOf(opening);
 if(start<0)throw Error('Could not find Super Admin page: '+id);
 const end=source.indexOf('</section>',start);
 if(end<0)throw Error('Could not find end of page: '+id);
 return {start,end:end+'</section>'.length,html:source.slice(start,end+'</section>'.length)};
}
function extractDivBlock(source,opening,label){
 const start=source.indexOf(opening);
 if(start<0)throw Error('Could not find '+label);
 let depth=0,end=-1;
 const tags=/<\\/?div\\b[^>]*>/gi;
 tags.lastIndex=start;
 let tag;
 while((tag=tags.exec(source))){
  depth+=tag[0].startsWith('</')?-1:1;
  if(depth===0){end=tags.lastIndex;break;}
 }
 if(end<0)throw Error('Could not find end of '+label);
 return source.slice(start,end);
}
function removeNavButton(nav,id){
 const pattern=new RegExp('<button\\b(?=[^>]*data-page="'+id+'")[^>]*>[\\s\\S]*?<\\/button>');
 return nav.replace(pattern,'');
}

// Keep the existing Google Workspace SSO page and move it into Configurations.
const authPage=takeSection(html,'authentication');
const configPage=takeSection(html,'configurations');
const emailPanel=extractDivBlock(configPage.html,'<div class="panel" id="emailConfigurationPanel">','SMTP email configuration panel');
let googlePage=authPage.html.replace('id="authentication"','id="configurations"').replace('<h1>Authentication</h1>','<h1>Configurations</h1>');
const googlePanelAnchor='<div class="panel" id="googleSsoConfigurationPanel">';
if(!googlePage.includes(googlePanelAnchor))throw Error('Google Workspace SSO panel insertion point not found');
googlePage=googlePage.replace(googlePanelAnchor,emailPanel+'\\n'+googlePanelAnchor);
if(!googlePage.includes('googleClientIdInput')||!googlePage.includes('saveGoogleSsoConfiguration'))throw Error('Google Workspace SSO settings are missing from the existing Authentication page');
if(!googlePage.includes('smtpHostInput')||!googlePage.includes('saveEmailConfiguration')||!googlePage.includes('sendAuthTestEmail'))throw Error('SMTP email configuration settings are missing from Configurations');

// Remove the two old pages before appending the single final Configurations page.
const firstPageStart=Math.min(authPage.start,configPage.start),lastPageEnd=Math.max(authPage.end,configPage.end);
html=html.slice(0,firstPageStart)+html.slice(lastPageEnd);
const navStart=html.indexOf('<nav class="nav">'),navEnd=html.indexOf('</nav>',navStart);
if(navStart<0||navEnd<0)throw Error('Could not locate application navigation');
let nav=html.slice(navStart,navEnd+'</nav>'.length);
nav=removeNavButton(nav,'authentication');
nav=removeNavButton(nav,'configurations');
const teamNav='<button data-page="teams" class="adminOnly">◫ &nbsp; Team Management</button>';
if(!nav.includes(teamNav))throw Error('Could not find Team Management as the final existing navigation item');
nav=nav.replace(teamNav,teamNav+'<button data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button>');
html=html.slice(0,navStart)+nav+html.slice(navEnd+'</nav>'.length);

// Put the new Configurations page after the Team Management page in document order.
const teamsPage=takeSection(html,'teams','adminOnly');
html=html.slice(0,teamsPage.end)+googlePage+html.slice(teamsPage.end);

// Replace the old combined loader/savers with Google Workspace-only settings handlers.
const functionStart=html.indexOf('async function loadAuthConfiguration(){');
const functionEnd=html.indexOf('\nfunction field(label,k,type=',functionStart);
if(functionStart<0||functionEnd<0)throw Error('Could not locate authentication settings handlers');
const functions=[
"async function loadAuthConfiguration(){if(!me||me.role!=='superadmin')return;const emailStatus=document.getElementById('authConfigStatus'),googleStatus=document.getElementById('googleAuthConfigStatus');try{const c=await api('/api/admin/auth-config');document.getElementById('smtpHostInput').value=c.smtpHost||'';document.getElementById('smtpPortInput').value=c.smtpPort||587;document.getElementById('smtpFromInput').value=c.smtpFrom||'';document.getElementById('smtpUserInput').value=c.smtpUser||'';document.getElementById('smtpSecureInput').value=c.smtpSecure?'true':'false';document.getElementById('smtpPassInput').value='';document.getElementById('smtpPassInput').placeholder=c.smtpPasswordSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleSsoEnabledInput').checked=!!c.googleSsoEnabled;document.getElementById('googleClientIdInput').value=c.googleClientId||'';document.getElementById('googleClientSecretInput').value='';document.getElementById('googleClientSecretInput').placeholder=c.googleClientSecretSet?'Saved; leave blank to keep current':'Not configured';document.getElementById('googleDomainsInput').value=(c.allowedGoogleDomains||[]).join(', ');document.getElementById('googleRedirectInput').value=c.googleRedirectUri||'';document.getElementById('authSessionTtl').value=(c.sessionTtlDays||14)+' days';document.getElementById('smtpState').textContent=c.smtpConfigured?'Configured':'Not configured';document.getElementById('googleState').textContent=c.googleSsoEnabled?'Enabled and configured':'Disabled or incomplete';document.getElementById('authSecretState').textContent=c.smtpPasswordSet?'Saved':'Not saved';document.getElementById('googleSecretState').textContent=c.googleClientSecretSet?'Saved':'Not saved';document.getElementById('googleCallbackHint').textContent=location.origin+'/auth/google/callback';if(emailStatus)emailStatus.textContent='Email configuration loaded.';if(googleStatus)googleStatus.textContent='Google Workspace authentication settings loaded.'}catch(e){if(emailStatus)emailStatus.textContent='Could not load email configuration: '+e.message;if(googleStatus)googleStatus.textContent='Could not load Google Workspace authentication settings: '+e.message}}",
"async function saveEmailConfiguration(){const el=document.getElementById('authConfigStatus'),values={SMTP_HOST:document.getElementById('smtpHostInput').value.trim(),SMTP_PORT:document.getElementById('smtpPortInput').value,SMTP_FROM:document.getElementById('smtpFromInput').value.trim(),SMTP_USER:document.getElementById('smtpUserInput').value.trim(),SMTP_SECURE:document.getElementById('smtpSecureInput').value,clearSMTP_PASS:document.getElementById('clearSmtpPass').checked},password=document.getElementById('smtpPassInput').value;if(password)values.SMTP_PASS=password;try{const result=await api('/api/admin/auth-config',values);document.getElementById('smtpPassInput').value='';document.getElementById('clearSmtpPass').checked=false;await loadAuthConfiguration();if(el)el.textContent=result.message||'Email configuration saved securely.'}catch(e){if(el)el.textContent='Could not save email configuration: '+e.message}}",
"async function saveGoogleSsoConfiguration(){const el=document.getElementById('googleAuthConfigStatus'),values={GOOGLE_SSO_ENABLED:document.getElementById('googleSsoEnabledInput').checked?'true':'false',GOOGLE_CLIENT_ID:document.getElementById('googleClientIdInput').value.trim(),GOOGLE_REDIRECT_URI:document.getElementById('googleRedirectInput').value.trim(),GOOGLE_ALLOWED_DOMAINS:document.getElementById('googleDomainsInput').value.trim(),clearGOOGLE_CLIENT_SECRET:document.getElementById('clearGoogleSecret').checked},secret=document.getElementById('googleClientSecretInput').value;if(secret)values.GOOGLE_CLIENT_SECRET=secret;try{const result=await api('/api/admin/auth-config',values);document.getElementById('googleClientSecretInput').value='';document.getElementById('clearGoogleSecret').checked=false;await loadAuthConfiguration();if(el)el.textContent=result.message||'Google Workspace authentication settings saved securely.'}catch(e){if(el)el.textContent='Could not save Google Workspace authentication settings: '+e.message}}",
"async function sendAuthTestEmail(){if(!me||me.role!=='superadmin')return;const recipient=prompt('Enter the recipient email address for the SMTP test:');if(!recipient)return;try{const result=await api('/api/admin/email-test',{to:recipient.trim()});alert(result.message||'Test email sent.')}catch(e){alert(e.message||'Test email failed.')}}"
].join('\n');
html=html.slice(0,functionStart)+functions+html.slice(functionEnd);

// Re-validate the generated inline scripts before writing the final page.
const scripts=html.split('<script').slice(1).map(block=>{const a=block.indexOf('>'),b=block.indexOf('</script>');return a>=0&&b>a?block.slice(a+1,b):''}).filter(Boolean);
scripts.forEach((code,index)=>new vm.Script(code,{filename:'configurations-auth-only-'+index+'.js'}));
html+='\n<!-- configurations-auth-only-v1 -->';
fs.writeFileSync(file,html);

const finalConfig=takeSection(html,'configurations');
const finalNav=html.slice(html.indexOf('<nav class="nav">'),html.indexOf('</nav>')+'</nav>'.length);
if(!finalConfig.html.includes('googleClientIdInput')||!finalConfig.html.includes('Google Workspace SSO (OpenID Connect)'))throw Error('Google Workspace authentication settings missing in Configurations');
if(!finalConfig.html.includes('smtpHostInput')||!finalConfig.html.includes('Authentication & Email Configuration')||!finalConfig.html.includes('saveEmailConfiguration')||!finalConfig.html.includes('sendAuthTestEmail'))throw Error('SMTP email configuration settings missing in Configurations');
if(finalNav.includes('data-page="authentication"'))throw Error('Separate Authentication navigation item remains');
if(!finalNav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'))throw Error('Configurations is not the last navigation item');
if(!html.includes('<section class="page superAdminOnly" id="configurations">')||html.includes('id="authentication"'))throw Error('Page identifiers or Super Admin visibility are incorrect');
console.log('Configurations contains SMTP email settings and Google Workspace authentication, and is the last navigation module.');
