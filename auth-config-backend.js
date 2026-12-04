'use strict';
const fs=require('node:fs'),path=require('node:path');
const serverFile=path.join(process.cwd(),'server.js');
let source=fs.readFileSync(serverFile,'utf8');
if(source.includes('auth-settings-console-backend-v2')){console.log('Authentication settings backend already applied.');process.exit(0);}
const blockStart=source.indexOf('function smtpIsConfigured(){');
const blockEnd=source.indexOf('\nfunction readCookie(req,name)',blockStart);
if(blockStart<0||blockEnd<0)throw Error('Could not locate SMTP and Google provider helpers.');
const runtime=[
"const oauthStates=new Map(),ssoExchangeCodes=new Map();",
"const AUTH_SETTINGS_FILE=path.join(DATA,'auth-settings.json');",
"const authSettings=read(AUTH_SETTINGS_FILE,{});",
"function authSettingsKey(){return crypto.createHash('sha256').update(appSecret).digest()}",
"function encryptAuthSetting(value){const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',authSettingsKey(),iv),data=Buffer.concat([cipher.update(String(value),'utf8'),cipher.final()]);return {iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:data.toString('base64')}}",
"function decryptAuthSetting(key){try{const item=authSettings[key];if(!item)return '';const decipher=crypto.createDecipheriv('aes-256-gcm',authSettingsKey(),Buffer.from(item.iv,'base64'));decipher.setAuthTag(Buffer.from(item.tag,'base64'));return Buffer.concat([decipher.update(Buffer.from(item.data,'base64')),decipher.final()]).toString('utf8')}catch{return ''}}",
"function authSetting(key){if(Object.prototype.hasOwnProperty.call(authSettings,key))return decryptAuthSetting(key);const env=process.env[key];return env===undefined?'':String(env)}",
"function authSettingSaved(key){return !!authSetting(key)}",
"function saveAuthSettings(values){const keys=['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'];for(const key of keys){if(values[key]!==undefined&&String(values[key])!=='')authSettings[key]=encryptAuthSetting(values[key]);if(values['clear'+key]===true)delete authSettings[key]}write(AUTH_SETTINGS_FILE,authSettings)}",
"function smtpIsConfigured(){return !!(authSetting('SMTP_HOST')&&authSetting('SMTP_FROM'))}",
"async function sendApplicationEmail(to,subject,text){if(!smtpIsConfigured())throw Error('SMTP host and sender email must be configured.');const nodemailer=require('nodemailer'),port=Number(authSetting('SMTP_PORT'))||587,options={host:authSetting('SMTP_HOST'),port,secure:String(authSetting('SMTP_SECURE')||'').toLowerCase()==='true'||port===465};if(authSetting('SMTP_USER'))options.auth={user:authSetting('SMTP_USER'),pass:authSetting('SMTP_PASS')||''};return nodemailer.createTransport(options).sendMail({from:authSetting('SMTP_FROM'),to,subject,text})}",
"function allowedGoogleDomains(){return String(authSetting('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(value=>value.trim().toLowerCase()).filter(Boolean)}",
"function googleRedirectUri(){let base=String(process.env.PUBLIC_BASE_URL||'');while(base.endsWith('/'))base=base.slice(0,-1);return String(authSetting('GOOGLE_REDIRECT_URI')||(base+'/auth/google/callback')).trim()}",
"function googleSsoIsConfigured(){try{const target=new URL(googleRedirectUri()),localhost=target.protocol==='http:'&&['localhost','127.0.0.1'].includes(target.hostname),enabled=authSetting('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authSetting('GOOGLE_CLIENT_ID')))&&!!(authSetting('GOOGLE_CLIENT_ID')&&authSetting('GOOGLE_CLIENT_SECRET')&&(target.protocol==='https:'||localhost)&&allowedGoogleDomains().length)}catch{return false}}"
].join('\n');
source=source.slice(0,blockStart)+runtime+source.slice(blockEnd);
source=source.replaceAll('process.env.GOOGLE_CLIENT_ID',"authSetting('GOOGLE_CLIENT_ID')");
source=source.replaceAll('process.env.GOOGLE_CLIENT_SECRET',"authSetting('GOOGLE_CLIENT_SECRET')");

function replaceRoute(path,body,label){
 const at=source.indexOf(path);
 if(at<0)throw Error('Missing route: '+label);
 const lineEnd=source.indexOf('\n',at);
 if(lineEnd<0)throw Error('Unterminated route: '+label);
 source=source.slice(0,at)+body+source.slice(lineEnd);
}
replaceRoute(
 "if(req.method==='GET'&&u.pathname==='/api/admin/auth-config')",
 "if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view authentication settings.'});return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),googleRedirectUri:googleRedirectUri(),googleClientId:authSetting('GOOGLE_CLIENT_ID')||'',googleClientSecretSet:authSettingSaved('GOOGLE_CLIENT_SECRET'),smtpConfigured:smtpIsConfigured(),smtpHost:authSetting('SMTP_HOST')||'',smtpPort:Number(authSetting('SMTP_PORT'))||587,smtpSecure:String(authSetting('SMTP_SECURE')||'').toLowerCase()==='true',smtpUser:authSetting('SMTP_USER')||'',smtpPasswordSet:authSettingSaved('SMTP_PASS'),smtpFrom:authSetting('SMTP_FROM')||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}",
 'auth config GET'
);
replaceRoute(
 "if(req.method==='POST'&&u.pathname==='/api/admin/email-test')",
 "if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can send authentication test emails.'});const b=await body(req);if(!/^[^\\\\s@]+@[^\\\\s@]+\\\\.[^\\\\s@]+$/.test(String(b.to||'')))return send(res,400,{error:'Enter a valid test recipient email.'});try{await sendApplicationEmail(String(b.to).trim(),'Threat Advisory Management email test','The configured application email service is working.');return send(res,200,{ok:true,message:'Test email sent.'})}catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}",
 'email test'
);
const testStart=source.indexOf("if(req.method==='POST'&&u.pathname==='/api/admin/email-test')");
const testLineEnd=source.indexOf('\n',testStart);
if(testStart<0||testLineEnd<0)throw Error('Could not locate end of SMTP test route.');
const saveRoute=[
"  if(req.method==='POST'&&u.pathname==='/api/admin/auth-config'){",
"   if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can update authentication settings.'});",
"   const b=await body(req);",
"   if(b.SMTP_PORT!==undefined&&(!Number.isInteger(Number(b.SMTP_PORT))||Number(b.SMTP_PORT)<1||Number(b.SMTP_PORT)>65535))return send(res,400,{error:'SMTP port must be between 1 and 65535.'});",
"   if(b.SMTP_FROM&&!/^[^\\\\s@]+@[^\\\\s@]+\\\\.[^\\\\s@]+$/.test(String(b.SMTP_FROM)))return send(res,400,{error:'Enter a valid SMTP sender email.'});",
"   if(b.GOOGLE_ALLOWED_DOMAINS!==undefined&&String(b.GOOGLE_ALLOWED_DOMAINS).split(',').some(domain=>!/^([a-z0-9-]+\\\\.)*[a-z0-9-]+$/i.test(domain.trim())))return send(res,400,{error:'Enter valid comma-separated Workspace domains.'});",
"   if(b.GOOGLE_SSO_ENABLED==='true'){if(!(b.GOOGLE_CLIENT_ID||authSetting('GOOGLE_CLIENT_ID'))||!(b.GOOGLE_CLIENT_SECRET||authSettingSaved('GOOGLE_CLIENT_SECRET'))||!(b.GOOGLE_ALLOWED_DOMAINS||authSetting('GOOGLE_ALLOWED_DOMAINS')))return send(res,400,{error:'Client ID, Client Secret and allowed Workspace domains are required to enable SSO.'});try{const target=new URL(String(b.GOOGLE_REDIRECT_URI||authSetting('GOOGLE_REDIRECT_URI')||''));if(target.protocol!=='https:'&&!(target.protocol==='http:'&&['localhost','127.0.0.1'].includes(target.hostname)))throw Error('bad callback')}catch{return send(res,400,{error:'Google callback must use HTTPS (HTTP is allowed only for localhost).'})}}",
"   const values={};for(const key of ['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'])if(b[key]!==undefined)values[key]=b[key];",
"   for(const key of ['SMTP_PASS','GOOGLE_CLIENT_SECRET'])if(b['clear'+key]===true)values['clear'+key]=true;",
"   saveAuthSettings(values);return send(res,200,{ok:true,smtpConfigured:smtpIsConfigured(),googleSsoEnabled:googleSsoIsConfigured(),message:'Authentication settings saved securely.'});",
"  }"
].join('\n');
source=source.slice(0,testLineEnd)+'\n'+saveRoute+source.slice(testLineEnd);
source+='\n/* auth-settings-console-backend-v2 */\n';
fs.writeFileSync(serverFile,source);
console.log('Applied Super Admin-only SMTP and Google SSO settings with encrypted credential storage.');
