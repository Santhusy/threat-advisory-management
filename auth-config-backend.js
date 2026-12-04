'use strict';
const fs=require('node:fs'),path=require('node:path');
const file=path.join(process.cwd(),'server.js');
let s=fs.readFileSync(file,'utf8');
if(s.includes('auth-settings-console-backend-v1'))throw Error('Auth settings backend already patched');
function patch(a,b,label){if(!s.includes(a))throw Error('Missing backend anchor: '+label);s=s.replace(a,b)}
const insert=[
"const AUTH_SETTINGS_FILE=path.join(DATA,'auth-settings.json');",
"const authSettings=read(AUTH_SETTINGS_FILE,{});",
"function authKey(){return crypto.createHash('sha256').update(appSecret).digest()}",
"function authEncrypt(v){const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',authKey(),iv),data=Buffer.concat([c.update(String(v),'utf8'),c.final()]);return {iv:iv.toString('base64'),tag:c.getAuthTag().toString('base64'),data:data.toString('base64')}}",
"function authDecrypt(k){try{const x=authSettings[k];if(!x)return '';const d=crypto.createDecipheriv('aes-256-gcm',authKey(),Buffer.from(x.iv,'base64'));d.setAuthTag(Buffer.from(x.tag,'base64'));return Buffer.concat([d.update(Buffer.from(x.data,'base64')),d.final()]).toString('utf8')}catch{return ''}}",
"function authValue(k){const v=process.env[k];return v!==undefined&&v!==''?String(v):authDecrypt(k)}",
"function authSaved(k){return !!authValue(k)}",
"function saveAuth(values){const keys=['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'];for(const k of keys){if(values[k]!==undefined&&String(values[k])!=='')authSettings[k]=authEncrypt(values[k]);if(values['clear'+k]===true)delete authSettings[k]}write(AUTH_SETTINGS_FILE,authSettings)}",
"function smtpIsConfigured(){return !!(authValue('SMTP_HOST')&&authValue('SMTP_FROM'))}",
"async function sendApplicationEmail(to,subject,text){if(!smtpIsConfigured())throw Error('SMTP host and sender email must be configured.');const nodemailer=require('nodemailer'),port=Number(authValue('SMTP_PORT'))||587,opts={host:authValue('SMTP_HOST'),port,secure:String(authValue('SMTP_SECURE')||'').toLowerCase()==='true'||port===465};if(authValue('SMTP_USER'))opts.auth={user:authValue('SMTP_USER'),pass:authValue('SMTP_PASS')||''};return nodemailer.createTransport(opts).sendMail({from:authValue('SMTP_FROM'),to,subject,text})}",
"function allowedGoogleDomains(){return String(authValue('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}",
"function googleRedirectUri(){let base=String(process.env.PUBLIC_BASE_URL||'');while(base.endsWith('/'))base=base.slice(0,-1);return String(authValue('GOOGLE_REDIRECT_URI')||(base+'/auth/google/callback')).trim()}",
"function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}"
].join('\n');
patch("function smtpIsConfigured(){return !!(process.env.SMTP_HOST&&process.env.SMTP_FROM)}",insert,'SMTP configuration block');
s=s.replaceAll('process.env.GOOGLE_CLIENT_ID',"authValue('GOOGLE_CLIENT_ID')").replaceAll('process.env.GOOGLE_CLIENT_SECRET',"authValue('GOOGLE_CLIENT_SECRET')");
patch("function allowedGoogleDomains(){return String(process.env.GOOGLE_ALLOWED_DOMAINS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}","function allowedGoogleDomains(){return String(authValue('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}",'Google domains');
patch("function googleRedirectUri(){return String(process.env.GOOGLE_REDIRECT_URI||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","function googleRedirectUri(){return String(authValue('GOOGLE_REDIRECT_URI')||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","Google redirect");
s=s.replace("function googleSsoIsConfigured(){return !!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&googleRedirectUri()&&allowedGoogleDomains().length)}","function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}");
patch("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(!requireRole(a,res,['admin']))return;return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),smtpConfigured:smtpIsConfigured(),smtpHost:process.env.SMTP_HOST||'',smtpPort:Number(process.env.SMTP_PORT)||587,smtpFrom:process.env.SMTP_FROM||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
"if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view these settings.'});return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),googleRedirectUri:googleRedirectUri(),googleClientId:authValue('GOOGLE_CLIENT_ID')||'',googleClientSecretSet:authSaved('GOOGLE_CLIENT_SECRET'),smtpConfigured:smtpIsConfigured(),smtpHost:authValue('SMTP_HOST')||'',smtpPort:Number(authValue('SMTP_PORT'))||587,smtpSecure:String(authValue('SMTP_SECURE')||'').toLowerCase()==='true',smtpUser:authValue('SMTP_USER')||'',smtpPasswordSet:authSaved('SMTP_PASS'),smtpFrom:authValue('SMTP_FROM')||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
'protected auth settings endpoint');
patch("if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(!requireRole(a,res,['admin']))return;const b=await body(req);","if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can send test emails.'});const b=await body(req);",'test email authorization');
const end="catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}";
if(!s.includes(end))throw Error('Email test route end not found');
const route=[
"  if(req.method==='POST'&&u.pathname==='/api/admin/auth-config'){",
"   if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can update these settings.'});const b=await body(req);",
"   if(b.SMTP_PORT!==undefined&&(!Number.isInteger(Number(b.SMTP_PORT))||Number(b.SMTP_PORT)<1||Number(b.SMTP_PORT)>65535))return send(res,400,{error:'SMTP port must be between 1 and 65535.'});",
"   if(b.SMTP_FROM&&!/^[^\\\\s@]+@[^\\\\s@]+\\\\.[^\\\\s@]+$/.test(String(b.SMTP_FROM)))return send(res,400,{error:'Enter a valid sender email.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'&&(!(b.GOOGLE_CLIENT_ID||authValue('GOOGLE_CLIENT_ID'))||!(b.GOOGLE_CLIENT_SECRET||authSaved('GOOGLE_CLIENT_SECRET'))||!(b.GOOGLE_ALLOWED_DOMAINS||authValue('GOOGLE_ALLOWED_DOMAINS'))))return send(res,400,{error:'Client ID, Client Secret and allowed domains are required for Google SSO.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'){try{const u=new URL(String(b.GOOGLE_REDIRECT_URI||authValue('GOOGLE_REDIRECT_URI')||''));if(u.protocol!=='https:'&&!(u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname)))throw Error('bad URL')}catch{return send(res,400,{error:'Google callback must use HTTPS (HTTP only for localhost).'})}}",
"   const v={};for(const k of ['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'])if(b[k]!==undefined)v[k]=b[k];for(const k of ['SMTP_PASS','GOOGLE_CLIENT_SECRET'])if(b['clear'+k]===true)v['clear'+k]=true;saveAuth(v);",
"   return send(res,200,{ok:true,smtpConfigured:smtpIsConfigured(),googleSsoEnabled:googleSsoIsConfigured(),message:'Authentication settings saved securely.'});",
"  }"
].join('\n');
s=s.replace(end,end+'\n'+route);
s+="\n/* auth-settings-console-backend-v1 */\n";
fs.writeFileSync(file,s);
console.log('Patched auth configuration API and encrypted SMTP/OIDC storage.');
),'')+'/auth/google/callback')).trim()}",
"function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}"
].join('\n');
patch("function smtpIsConfigured(){return !!(process.env.SMTP_HOST&&process.env.SMTP_FROM)}",insert,'SMTP configuration block');
s=s.replaceAll('process.env.GOOGLE_CLIENT_ID',"authValue('GOOGLE_CLIENT_ID')").replaceAll('process.env.GOOGLE_CLIENT_SECRET',"authValue('GOOGLE_CLIENT_SECRET')");
patch("function allowedGoogleDomains(){return String(process.env.GOOGLE_ALLOWED_DOMAINS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}","function allowedGoogleDomains(){return String(authValue('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}",'Google domains');
patch("function googleRedirectUri(){return String(process.env.GOOGLE_REDIRECT_URI||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","function googleRedirectUri(){return String(authValue('GOOGLE_REDIRECT_URI')||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","Google redirect");
s=s.replace("function googleSsoIsConfigured(){return !!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&googleRedirectUri()&&allowedGoogleDomains().length)}","function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}");
patch("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(!requireRole(a,res,['admin']))return;return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),smtpConfigured:smtpIsConfigured(),smtpHost:process.env.SMTP_HOST||'',smtpPort:Number(process.env.SMTP_PORT)||587,smtpFrom:process.env.SMTP_FROM||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
"if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view these settings.'});return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),googleRedirectUri:googleRedirectUri(),googleClientId:authValue('GOOGLE_CLIENT_ID')||'',googleClientSecretSet:authSaved('GOOGLE_CLIENT_SECRET'),smtpConfigured:smtpIsConfigured(),smtpHost:authValue('SMTP_HOST')||'',smtpPort:Number(authValue('SMTP_PORT'))||587,smtpSecure:String(authValue('SMTP_SECURE')||'').toLowerCase()==='true',smtpUser:authValue('SMTP_USER')||'',smtpPasswordSet:authSaved('SMTP_PASS'),smtpFrom:authValue('SMTP_FROM')||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
'protected auth settings endpoint');
patch("if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(!requireRole(a,res,['admin']))return;const b=await body(req);","if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can send test emails.'});const b=await body(req);",'test email authorization');
const end="catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}";
if(!s.includes(end))throw Error('Email test route end not found');
const route=[
"  if(req.method==='POST'&&u.pathname==='/api/admin/auth-config'){",
"   if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can update these settings.'});const b=await body(req);",
"   if(b.SMTP_PORT!==undefined&&(!Number.isInteger(Number(b.SMTP_PORT))||Number(b.SMTP_PORT)<1||Number(b.SMTP_PORT)>65535))return send(res,400,{error:'SMTP port must be between 1 and 65535.'});",
"   if(b.SMTP_FROM&&!/^[^\\\\s@]+@[^\\\\s@]+\\\\.[^\\\\s@]+$/.test(String(b.SMTP_FROM)))return send(res,400,{error:'Enter a valid sender email.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'&&(!(b.GOOGLE_CLIENT_ID||authValue('GOOGLE_CLIENT_ID'))||!(b.GOOGLE_CLIENT_SECRET||authSaved('GOOGLE_CLIENT_SECRET'))||!(b.GOOGLE_ALLOWED_DOMAINS||authValue('GOOGLE_ALLOWED_DOMAINS'))))return send(res,400,{error:'Client ID, Client Secret and allowed domains are required for Google SSO.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'){try{const u=new URL(String(b.GOOGLE_REDIRECT_URI||authValue('GOOGLE_REDIRECT_URI')||''));if(u.protocol!=='https:'&&!(u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname)))throw Error('bad URL')}catch{return send(res,400,{error:'Google callback must use HTTPS (HTTP only for localhost).'})}}",
"   const v={};for(const k of ['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'])if(b[k]!==undefined)v[k]=b[k];for(const k of ['SMTP_PASS','GOOGLE_CLIENT_SECRET'])if(b['clear'+k]===true)v['clear'+k]=true;saveAuth(v);",
"   return send(res,200,{ok:true,smtpConfigured:smtpIsConfigured(),googleSsoEnabled:googleSsoIsConfigured(),message:'Authentication settings saved securely.'});",
"  }"
].join('\n');
s=s.replace(end,end+'\n'+route);
s+="\n/* auth-settings-console-backend-v1 */\n";
fs.writeFileSync(file,s);
console.log('Patched auth configuration API and encrypted SMTP/OIDC storage.');
),'');return String(authValue('GOOGLE_REDIRECT_URI')||(base+'/auth/google/callback')).trim()}",
"function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}"
].join('\n');
patch("function smtpIsConfigured(){return !!(process.env.SMTP_HOST&&process.env.SMTP_FROM)}",insert,'SMTP configuration block');
s=s.replaceAll('process.env.GOOGLE_CLIENT_ID',"authValue('GOOGLE_CLIENT_ID')").replaceAll('process.env.GOOGLE_CLIENT_SECRET',"authValue('GOOGLE_CLIENT_SECRET')");
patch("function allowedGoogleDomains(){return String(process.env.GOOGLE_ALLOWED_DOMAINS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}","function allowedGoogleDomains(){return String(authValue('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}",'Google domains');
patch("function googleRedirectUri(){return String(process.env.GOOGLE_REDIRECT_URI||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","function googleRedirectUri(){return String(authValue('GOOGLE_REDIRECT_URI')||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","Google redirect");
s=s.replace("function googleSsoIsConfigured(){return !!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&googleRedirectUri()&&allowedGoogleDomains().length)}","function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}");
patch("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(!requireRole(a,res,['admin']))return;return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),smtpConfigured:smtpIsConfigured(),smtpHost:process.env.SMTP_HOST||'',smtpPort:Number(process.env.SMTP_PORT)||587,smtpFrom:process.env.SMTP_FROM||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
"if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view these settings.'});return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),googleRedirectUri:googleRedirectUri(),googleClientId:authValue('GOOGLE_CLIENT_ID')||'',googleClientSecretSet:authSaved('GOOGLE_CLIENT_SECRET'),smtpConfigured:smtpIsConfigured(),smtpHost:authValue('SMTP_HOST')||'',smtpPort:Number(authValue('SMTP_PORT'))||587,smtpSecure:String(authValue('SMTP_SECURE')||'').toLowerCase()==='true',smtpUser:authValue('SMTP_USER')||'',smtpPasswordSet:authSaved('SMTP_PASS'),smtpFrom:authValue('SMTP_FROM')||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
'protected auth settings endpoint');
patch("if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(!requireRole(a,res,['admin']))return;const b=await body(req);","if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can send test emails.'});const b=await body(req);",'test email authorization');
const end="catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}";
if(!s.includes(end))throw Error('Email test route end not found');
const route=[
"  if(req.method==='POST'&&u.pathname==='/api/admin/auth-config'){",
"   if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can update these settings.'});const b=await body(req);",
"   if(b.SMTP_PORT!==undefined&&(!Number.isInteger(Number(b.SMTP_PORT))||Number(b.SMTP_PORT)<1||Number(b.SMTP_PORT)>65535))return send(res,400,{error:'SMTP port must be between 1 and 65535.'});",
"   if(b.SMTP_FROM&&!/^[^\\\\s@]+@[^\\\\s@]+\\\\.[^\\\\s@]+$/.test(String(b.SMTP_FROM)))return send(res,400,{error:'Enter a valid sender email.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'&&(!(b.GOOGLE_CLIENT_ID||authValue('GOOGLE_CLIENT_ID'))||!(b.GOOGLE_CLIENT_SECRET||authSaved('GOOGLE_CLIENT_SECRET'))||!(b.GOOGLE_ALLOWED_DOMAINS||authValue('GOOGLE_ALLOWED_DOMAINS'))))return send(res,400,{error:'Client ID, Client Secret and allowed domains are required for Google SSO.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'){try{const u=new URL(String(b.GOOGLE_REDIRECT_URI||authValue('GOOGLE_REDIRECT_URI')||''));if(u.protocol!=='https:'&&!(u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname)))throw Error('bad URL')}catch{return send(res,400,{error:'Google callback must use HTTPS (HTTP only for localhost).'})}}",
"   const v={};for(const k of ['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'])if(b[k]!==undefined)v[k]=b[k];for(const k of ['SMTP_PASS','GOOGLE_CLIENT_SECRET'])if(b['clear'+k]===true)v['clear'+k]=true;saveAuth(v);",
"   return send(res,200,{ok:true,smtpConfigured:smtpIsConfigured(),googleSsoEnabled:googleSsoIsConfigured(),message:'Authentication settings saved securely.'});",
"  }"
].join('\n');
s=s.replace(end,end+'\n'+route);
s+="\n/* auth-settings-console-backend-v1 */\n";
fs.writeFileSync(file,s);
console.log('Patched auth configuration API and encrypted SMTP/OIDC storage.');
),'')+'/auth/google/callback')).trim()}",
"function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}"
].join('\n');
patch("function smtpIsConfigured(){return !!(process.env.SMTP_HOST&&process.env.SMTP_FROM)}",insert,'SMTP configuration block');
s=s.replaceAll('process.env.GOOGLE_CLIENT_ID',"authValue('GOOGLE_CLIENT_ID')").replaceAll('process.env.GOOGLE_CLIENT_SECRET',"authValue('GOOGLE_CLIENT_SECRET')");
patch("function allowedGoogleDomains(){return String(process.env.GOOGLE_ALLOWED_DOMAINS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}","function allowedGoogleDomains(){return String(authValue('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}",'Google domains');
patch("function googleRedirectUri(){return String(process.env.GOOGLE_REDIRECT_URI||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","function googleRedirectUri(){return String(authValue('GOOGLE_REDIRECT_URI')||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}","Google redirect");
s=s.replace("function googleSsoIsConfigured(){return !!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&googleRedirectUri()&&allowedGoogleDomains().length)}","function googleSsoIsConfigured(){try{const u=new URL(googleRedirectUri()),local=u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname),enabled=authValue('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authValue('GOOGLE_CLIENT_ID')))&&!!(authValue('GOOGLE_CLIENT_ID')&&authValue('GOOGLE_CLIENT_SECRET')&&(u.protocol==='https:'||local)&&allowedGoogleDomains().length)}catch{return false}}");
patch("if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(!requireRole(a,res,['admin']))return;return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),smtpConfigured:smtpIsConfigured(),smtpHost:process.env.SMTP_HOST||'',smtpPort:Number(process.env.SMTP_PORT)||587,smtpFrom:process.env.SMTP_FROM||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
"if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view these settings.'});return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),googleRedirectUri:googleRedirectUri(),googleClientId:authValue('GOOGLE_CLIENT_ID')||'',googleClientSecretSet:authSaved('GOOGLE_CLIENT_SECRET'),smtpConfigured:smtpIsConfigured(),smtpHost:authValue('SMTP_HOST')||'',smtpPort:Number(authValue('SMTP_PORT'))||587,smtpSecure:String(authValue('SMTP_SECURE')||'').toLowerCase()==='true',smtpUser:authValue('SMTP_USER')||'',smtpPasswordSet:authSaved('SMTP_PASS'),smtpFrom:authValue('SMTP_FROM')||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
'protected auth settings endpoint');
patch("if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(!requireRole(a,res,['admin']))return;const b=await body(req);","if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can send test emails.'});const b=await body(req);",'test email authorization');
const end="catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}";
if(!s.includes(end))throw Error('Email test route end not found');
const route=[
"  if(req.method==='POST'&&u.pathname==='/api/admin/auth-config'){",
"   if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can update these settings.'});const b=await body(req);",
"   if(b.SMTP_PORT!==undefined&&(!Number.isInteger(Number(b.SMTP_PORT))||Number(b.SMTP_PORT)<1||Number(b.SMTP_PORT)>65535))return send(res,400,{error:'SMTP port must be between 1 and 65535.'});",
"   if(b.SMTP_FROM&&!/^[^\\\\s@]+@[^\\\\s@]+\\\\.[^\\\\s@]+$/.test(String(b.SMTP_FROM)))return send(res,400,{error:'Enter a valid sender email.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'&&(!(b.GOOGLE_CLIENT_ID||authValue('GOOGLE_CLIENT_ID'))||!(b.GOOGLE_CLIENT_SECRET||authSaved('GOOGLE_CLIENT_SECRET'))||!(b.GOOGLE_ALLOWED_DOMAINS||authValue('GOOGLE_ALLOWED_DOMAINS'))))return send(res,400,{error:'Client ID, Client Secret and allowed domains are required for Google SSO.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'){try{const u=new URL(String(b.GOOGLE_REDIRECT_URI||authValue('GOOGLE_REDIRECT_URI')||''));if(u.protocol!=='https:'&&!(u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname)))throw Error('bad URL')}catch{return send(res,400,{error:'Google callback must use HTTPS (HTTP only for localhost).'})}}",
"   const v={};for(const k of ['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'])if(b[k]!==undefined)v[k]=b[k];for(const k of ['SMTP_PASS','GOOGLE_CLIENT_SECRET'])if(b['clear'+k]===true)v['clear'+k]=true;saveAuth(v);",
"   return send(res,200,{ok:true,smtpConfigured:smtpIsConfigured(),googleSsoEnabled:googleSsoIsConfigured(),message:'Authentication settings saved securely.'});",
"  }"
].join('\n');
s=s.replace(end,end+'\n'+route);
s+="\n/* auth-settings-console-backend-v1 */\n";
fs.writeFileSync(file,s);
console.log('Patched auth configuration API and encrypted SMTP/OIDC storage.');
