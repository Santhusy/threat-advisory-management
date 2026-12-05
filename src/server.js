const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),zlib=require('node:zlib');
const PORT=Number(process.env.PORT||3000),HOST=process.env.HOST||'0.0.0.0',ROOT=__dirname,PUBLIC=path.join(ROOT,'public'),DATA=process.env.DATA_DIR||path.join(ROOT,'data');
fs.mkdirSync(DATA,{recursive:true});
const DB=path.join(DATA,'workspace.json'),USERS=path.join(DATA,'users.json'),TEAMS=path.join(DATA,'teams.json'),SETTINGS=path.join(DATA,'settings.json');
const sessions=new Map();
const loginAttempts=new Map();
function authAttempt(req){const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',')[0].trim();const now=Date.now();let state=loginAttempts.get(ip);if(!state||now-state.startedAt>15*60*1000)state={count:0,startedAt:now};if(state.count>=10)return {allowed:false,retryAfter:Math.max(1,Math.ceil((15*60*1000-(now-state.startedAt))/1000))};return {allowed:true,ip,state}}
function authFailed(attempt){attempt.state.count++;loginAttempts.set(attempt.ip,attempt.state)}
function authSucceeded(attempt){loginAttempts.delete(attempt.ip)}
const read=(f,d)=>{try{return JSON.parse(fs.readFileSync(f,'utf8'))}catch{return d}};
const write=(f,v)=>fs.writeFileSync(f,JSON.stringify(v,null,2));
const SESSION_FILE=path.join(DATA,'sessions.json'),RESET_FILE=path.join(DATA,'password-reset-challenges.json'),APP_SECRET_FILE=path.join(DATA,'app-secret.key');
const SESSION_TTL_MS=Math.max(1,Math.min(90,Number(process.env.SESSION_TTL_DAYS)||14))*86400000;
const sessionExpires=new Map();
for(const rec of read(SESSION_FILE,[])){if(rec&&rec.key&&rec.userId&&Number(rec.expiresAt)>Date.now()){sessions.set(rec.key,rec.userId);sessionExpires.set(rec.key,Number(rec.expiresAt));}}
function sessionKey(token){return crypto.createHash('sha256').update(String(token||'')).digest('hex')}
function persistSessions(){write(SESSION_FILE,[...sessions].map(([key,userId])=>({key,userId,expiresAt:sessionExpires.get(key)||0})))}
function createSession(userId){const token=crypto.randomBytes(32).toString('hex'),key=sessionKey(token);sessions.set(key,userId);sessionExpires.set(key,Date.now()+SESSION_TTL_MS);persistSessions();return token}
let appSecret;try{appSecret=fs.readFileSync(APP_SECRET_FILE)}catch{appSecret=crypto.randomBytes(32);fs.writeFileSync(APP_SECRET_FILE,appSecret,{mode:0o600})}
const passwordResetChallenges=read(RESET_FILE,{});
function persistPasswordResets(){write(RESET_FILE,passwordResetChallenges)}
function otpDigest(email,otp){return crypto.createHmac('sha256',appSecret).update(norm(email)+'|'+String(otp)).digest('hex')}
const oauthStates=new Map(),ssoExchangeCodes=new Map();
const AUTH_SETTINGS_FILE=path.join(DATA,'auth-settings.json');
const authSettings=read(AUTH_SETTINGS_FILE,{});
function authSettingsKey(){return crypto.createHash('sha256').update(appSecret).digest()}
function encryptAuthSetting(value){const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',authSettingsKey(),iv),data=Buffer.concat([cipher.update(String(value),'utf8'),cipher.final()]);return {iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:data.toString('base64')}}
function decryptAuthSetting(key){try{const item=authSettings[key];if(!item)return '';const decipher=crypto.createDecipheriv('aes-256-gcm',authSettingsKey(),Buffer.from(item.iv,'base64'));decipher.setAuthTag(Buffer.from(item.tag,'base64'));return Buffer.concat([decipher.update(Buffer.from(item.data,'base64')),decipher.final()]).toString('utf8')}catch{return ''}}
function authSetting(key){if(Object.prototype.hasOwnProperty.call(authSettings,key))return decryptAuthSetting(key);const env=process.env[key];return env===undefined?'':String(env)}
function authSettingSaved(key){return !!authSetting(key)}
function saveAuthSettings(values){const keys=['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'];for(const key of keys){if(values[key]!==undefined&&String(values[key])!=='')authSettings[key]=encryptAuthSetting(values[key]);if(values['clear'+key]===true)delete authSettings[key]}write(AUTH_SETTINGS_FILE,authSettings)}
function smtpIsConfigured(){return !!(authSetting('SMTP_HOST')&&authSetting('SMTP_FROM'))}
async function sendApplicationEmail(to,subject,text){if(!smtpIsConfigured())throw Error('SMTP host and sender email must be configured.');const nodemailer=require('nodemailer'),port=Number(authSetting('SMTP_PORT'))||587,options={host:authSetting('SMTP_HOST'),port,secure:String(authSetting('SMTP_SECURE')||'').toLowerCase()==='true'||port===465};if(authSetting('SMTP_USER'))options.auth={user:authSetting('SMTP_USER'),pass:authSetting('SMTP_PASS')||''};return nodemailer.createTransport(options).sendMail({from:authSetting('SMTP_FROM'),to,subject,text})}
function allowedGoogleDomains(){return String(authSetting('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(value=>value.trim().toLowerCase()).filter(Boolean)}
function googleRedirectUri(){let base=String(process.env.PUBLIC_BASE_URL||'');while(base.endsWith('/'))base=base.slice(0,-1);return String(authSetting('GOOGLE_REDIRECT_URI')||(base+'/auth/google/callback')).trim()}
function googleSsoIsConfigured(){try{const target=new URL(googleRedirectUri()),localhost=target.protocol==='http:'&&['localhost','127.0.0.1'].includes(target.hostname),enabled=authSetting('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authSetting('GOOGLE_CLIENT_ID')))&&!!(authSetting('GOOGLE_CLIENT_ID')&&authSetting('GOOGLE_CLIENT_SECRET')&&(target.protocol==='https:'||localhost)&&allowedGoogleDomains().length)}catch{return false}}
function readCookie(req,name){const m=String(req.headers.cookie||'').match(new RegExp('(?:^|;\s*)'+name+'=([^;]+)'));return m?decodeURIComponent(m[1]):''}
async function beginGoogleLogin(req,res){if(!googleSsoIsConfigured())return send(res,503,{error:'Google SSO is not configured. Ask a Super Admin to configure it.'});const {OAuth2Client}=require('google-auth-library'),state=crypto.randomBytes(32).toString('hex'),client=new OAuth2Client(authSetting('GOOGLE_CLIENT_ID'),authSetting('GOOGLE_CLIENT_SECRET'),googleRedirectUri());oauthStates.set(state,Date.now()+600000);const url=client.generateAuthUrl({access_type:'online',scope:['openid','email','profile'],state,prompt:'select_account'}),secure=String(req.headers['x-forwarded-proto']||'').split(',')[0].trim()==='https';res.writeHead(302,{location:url,'set-cookie':'tas_oauth_state='+state+'; Path=/; Max-Age=600; HttpOnly; SameSite=Lax'+(secure?'; Secure':'')});res.end()}
async function completeGoogleLogin(req,res,u){const state=String(u.searchParams.get('state')||''),cookie=readCookie(req,'tas_oauth_state'),expires=oauthStates.get(state);oauthStates.delete(state);const clear='tas_oauth_state=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax'+(String(req.headers['x-forwarded-proto']||'').includes('https')?'; Secure':'');if(!state||state!==cookie||!expires||expires<Date.now())return send(res,400,{error:'Google sign-in state is invalid or expired.'},{'set-cookie':clear});if(u.searchParams.get('error'))return send(res,401,{error:'Google sign-in was cancelled.'},{'set-cookie':clear});const code=String(u.searchParams.get('code')||'');if(!code)return send(res,400,{error:'Google did not return an authorization code.'},{'set-cookie':clear});try{const {OAuth2Client}=require('google-auth-library'),client=new OAuth2Client(authSetting('GOOGLE_CLIENT_ID'),authSetting('GOOGLE_CLIENT_SECRET'),googleRedirectUri()),result=await client.getToken(code);if(!result.tokens.id_token)throw Error('No Google identity token returned');const ticket=await client.verifyIdToken({idToken:result.tokens.id_token,audience:authSetting('GOOGLE_CLIENT_ID')}),claims=ticket.getPayload()||{},email=norm(claims.email),domain=email.split('@').pop();if(!email||claims.email_verified!==true||!allowedGoogleDomains().includes(domain)||String(claims.hd||'').toLowerCase()!==domain)throw Error('Google account is not a verified member of an allowed Workspace domain');const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)throw Error('Account is not provisioned');const handoff=crypto.randomBytes(32).toString('hex');ssoExchangeCodes.set(handoff,{userId:user.id,expiresAt:Date.now()+60000});res.writeHead(302,{location:'/?sso_code='+encodeURIComponent(handoff),'set-cookie':clear,'cache-control':'no-store'});res.end()}catch(error){console.error('Google SSO failed:',error.message);return send(res,401,{error:'Google sign-in failed. Verify account access and SSO configuration.'},{'set-cookie':clear})}}
function promoteFirstSuperAdmin(){if(users.some(u=>u.role==='superadmin'))return;const first=users.filter(u=>u.role==='admin').sort((a,b)=>String(a.createdAt||'').localeCompare(String(b.createdAt||'')))[0];if(first){first.role='superadmin';write(USERS,users);console.log('Promoted the earliest existing administrator to Super Admin.')}}
let db=read(DB,{advisories:[],inventory:[],onPremInventory:[],results:[],feedLog:[],auditLog:[],notificationQueue:[],updatedAt:null});
db.auditLog=db.auditLog||[]; db.onPremInventory=db.onPremInventory||[]; db.notificationQueue=db.notificationQueue||[];
db.inventory=db.inventory||[];db.inventoryTabs=db.inventoryTabs||[];db.products=db.products||[];
// v3.9 starts with an empty product inventory. Teams assign ownership when components are imported.

let users=read(USERS,[]),teams=read(TEAMS,[]);
promoteFirstSuperAdmin();
let settings=read(SETTINGS,{minCvss:9,lookbackDays:3,useKev:true,useEuvd:true,includeAllKev:false,autoPromote:true,autoScan:true,autoRefresh:true,refreshMinutes:15,watchMin:8,majorMin:8,newsNeeded:2,majorList:'php, java, openjdk, jdk, jre, nginx, apache http server, tomcat, openssl, openssh, linux kernel, nodejs, python, .net, spring, log4j, mongodb, mysql, postgresql, redis, kubernetes, docker, jenkins, jira, confluence, keycloak, wordpress, glibc, curl, sudo, gitlab, vmware, fortinet, citrix, ivanti, exchange, android',rssFeeds:[{id:'bleepingcomputer',name:'BleepingComputer',url:'https://www.bleepingcomputer.com/feed/',enabled:true},{id:'the-hacker-news',name:'The Hacker News',url:'https://feeds.feedburner.com/TheHackersNews',enabled:true},{id:'cisa-advisories',name:'CISA Cybersecurity Advisories',url:'https://www.cisa.gov/cybersecurity-advisories/all.xml',enabled:true}],customSources:[],nvdApiKey:'',sourceEnabled:{cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true},priorityRules:{critical:{cvss:9},high:{cvss:7},medium:{cvss:4},low:{cvss:0.1},epssThreshold:0.1},notifyPriorities:['Critical','High'],marketingEmail:'',adminReviewRequired:true});
// Workbook-aligned defaults; keep an existing administrator's saved settings unchanged.
settings.minCvss=settings.minCvss??9;settings.lookbackDays=settings.lookbackDays??3;settings.refreshMinutes=settings.refreshMinutes??15;if(!settings.feedRefreshDefaultMigratedV1){if(Number(settings.refreshMinutes)===60)settings.refreshMinutes=15;settings.feedRefreshDefaultMigratedV1=true;}settings.useKev=settings.useKev??true;settings.useEuvd=settings.useEuvd??true;settings.includeAllKev=settings.includeAllKev??false;settings.autoPromote=settings.autoPromote??true;settings.autoScan=settings.autoScan??true;settings.autoRefresh=settings.autoRefresh??true;settings.sourceEnabled={cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true,...(settings.sourceEnabled||{})};
settings.rssFeeds=settings.rssFeeds||[{id:'bleepingcomputer',name:'BleepingComputer',url:'https://www.bleepingcomputer.com/feed/',enabled:true},{id:'the-hacker-news',name:'The Hacker News',url:'https://feeds.feedburner.com/TheHackersNews',enabled:true},{id:'cisa-advisories',name:'CISA Cybersecurity Advisories',url:'https://www.cisa.gov/cybersecurity-advisories/all.xml',enabled:true}];
settings.customSources=settings.customSources||[];
if(!settings.customSources.some(x=>x.id==='certin'))settings.customSources.push({id:'certin',name:'CERT-In',type:'Website Monitoring',url:'https://www.cert-in.org.in/',listingUrl:'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST',parser:'certin',intervalMinutes:30,enabled:true});
 settings.sourceEnabled=settings.sourceEnabled||{cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true};
settings.priorityRules=settings.priorityRules||{critical:{cvss:9},high:{cvss:7},medium:{cvss:4},low:{cvss:0.1},epssThreshold:0.1};settings.priorityRules.epssThreshold=Number.isFinite(Number(settings.priorityRules.epssThreshold))?Number(settings.priorityRules.epssThreshold):0.1;
let feedTimer=null,feedRunBusy=false;
/* bulk-inventory-upload-status-v1 */
let inventoryUploadScanStatus={running:false,queued:false,startedAt:null,lastCompletedAt:null,lastError:'',scanned:0,imported:0,product:''};
let inventoryUploadScanScheduled=false;
function queueInventoryUploadScan(imported,productName){
 inventoryUploadScanStatus={...inventoryUploadScanStatus,queued:true,lastError:'',imported:Number(imported)||0,product:String(productName||'')};
 if(inventoryUploadScanScheduled||inventoryUploadScanStatus.running)return;
 inventoryUploadScanScheduled=true;
 setImmediate(()=>{
  inventoryUploadScanScheduled=false;
  inventoryUploadScanStatus={...inventoryUploadScanStatus,queued:false,running:true,startedAt:new Date().toISOString(),lastError:''};
  try{const results=scan();inventoryUploadScanStatus={...inventoryUploadScanStatus,running:false,queued:false,scanned:results.length,lastCompletedAt:new Date().toISOString(),lastError:''};}
  catch(error){inventoryUploadScanStatus={...inventoryUploadScanStatus,running:false,queued:false,lastCompletedAt:new Date().toISOString(),lastError:String(error&&error.message||error)};console.error('Inventory upload impact scan failed:',error&&error.message||error)}
 });
}
let feedRefreshStatus={running:false,startedAt:null,startedBy:'',phase:'Idle',lastCompletedAt:null,lastError:''};
/* team-scoped-data-access-v1 */
function isCrossTeamUser(user){return ['admin','superadmin'].includes(String(user?.role||'').toLowerCase())}
function userTeamSet(user){return new Set((user?.teamIds||[]).map(x=>String(x)))}
function teamScopedResults(user){if(isCrossTeamUser(user))return db.results||[];const allowed=userTeamSet(user);return (db.results||[]).filter(row=>allowed.has(String(row.teamId||"")))}
function teamScopedDashboardData(user){
 const elevated=isCrossTeamUser(user),allowed=userTeamSet(user),owns=row=>!!row&&allowed.has(String(row.teamId||""));
 const inventory=elevated?(db.inventory||[]):(db.inventory||[]).filter(owns);
 const onPremInventory=elevated?(db.onPremInventory||[]):(db.onPremInventory||[]).filter(owns);
 const results=teamScopedResults(user),resultIds=new Set(results.map(row=>String(row.id)));
 const productIds=new Set(inventory.concat(onPremInventory).flatMap(row=>[row.productId,row.productMasterId].filter(Boolean).map(String)));
 const productNames=new Set(inventory.concat(onPremInventory).map(row=>norm(row.product)).filter(Boolean));
 const products=elevated?(db.products||[]):(db.products||[]).filter(row=>owns(row)||productIds.has(String(row.id||""))||productNames.has(norm(row.name)));
 const cves=new Set(results.map(row=>String(row.cve||row.advisoryId||"").trim().toUpperCase()).filter(Boolean));
 const components=new Set(inventory.concat(onPremInventory).map(row=>norm(row.component)).filter(Boolean));
 const advisories=elevated?(db.advisories||[]):(db.advisories||[]).filter(row=>{const cve=String(row.cve||row.advisoryId||row.id||"").trim().toUpperCase();return (cve&&cves.has(cve))||components.has(norm(row.component))});
 const auditLog=elevated?(db.auditLog||[]):(db.auditLog||[]).filter(event=>owns(event)||resultIds.has(String(event.resultId||"")));
 const notificationQueue=elevated?(db.notificationQueue||[]):(db.notificationQueue||[]).filter(item=>owns(item)||resultIds.has(String(item.resultId||"")));
 const visibleTeams=elevated?teams:(teams||[]).filter(team=>allowed.has(String(team.id||"")));
 const notifications=(assignedNotifications(user)||[]).filter(item=>elevated||owns(item)||resultIds.has(String(item.resultId||"")));
 const remediationSummary={total:results.length,patched:results.filter(x=>x.status==="Verified Patched").length,patchApplied:results.filter(x=>x.status==="Patch Applied").length,validationPending:results.filter(x=>x.status==="Validation Pending").length,open:results.filter(x=>["Open","Acknowledged","In Progress"].includes(x.status||"Open")).length};
 return {...db,inventory,onPremInventory,results,products,advisories,auditLog,notificationQueue,feedLog:elevated?(db.feedLog||[]):[],teams:visibleTeams,currentUser:cleanUser(user),notifications,notificationQueueCount:elevated?(db.notificationQueue||[]).filter(x=>x.status==="Pending review").length:notificationQueue.filter(x=>x.status==="Pending review").length,remediationSummary,priorityRules:settings.priorityRules};
}
function feedRefreshSnapshot(){return {...feedRefreshStatus,running:!!feedRunBusy,phase:feedRunBusy?(feedRefreshStatus.phase||"Refreshing threat feeds"):feedRefreshStatus.phase}}
function beginFeedRefreshStatus(actor,phase){feedRefreshStatus={...feedRefreshStatus,running:true,startedAt:new Date().toISOString(),startedBy:actor?.displayName||actor?.username||String(actor||"System"),phase:phase||"Refreshing threat feeds",lastError:""}}
function setFeedRefreshPhase(phase){feedRefreshStatus={...feedRefreshStatus,phase:String(phase||"Refreshing threat feeds")}}
function finishFeedRefreshStatus(error){feedRefreshStatus={...feedRefreshStatus,running:false,phase:error?"Failed":"Completed",lastCompletedAt:new Date().toISOString(),lastError:error?String(error.message||error):""};if(typeof scheduleImpactScanJob==='function')scheduleImpactScanJob()}
function send(res,status,obj,headers={}){res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});res.end(JSON.stringify(obj));}
function body(req){return new Promise((ok,no)=>{let s='';req.on('data',c=>{s+=c;if(s.length>1e7)no(Error('Request too large'))});req.on('end',()=>{try{ok(JSON.parse(s||'{}'))}catch(e){no(e)}});req.on('error',no)})}
function hash(pass,salt=crypto.randomBytes(16).toString('hex')){return {salt,hash:crypto.scryptSync(pass,salt,64).toString('hex')}}
function verify(pass,u){try{return crypto.timingSafeEqual(Buffer.from(hash(pass,u.salt).hash,'hex'),Buffer.from(u.passwordHash,'hex'))}catch{return false}}
function safeSecretEqual(a,b){const aa=Buffer.from(String(a||'')),bb=Buffer.from(String(b||''));return aa.length===bb.length&&aa.length>0&&crypto.timingSafeEqual(aa,bb)}
function cleanUser(u){return {id:u.id,username:u.username,displayName:u.displayName,role:u.role,teamIds:u.teamIds||[],email:u.email||'',isSpoc:!!u.isSpoc,active:u.active!==false,createdAt:u.createdAt}}
function visibleResults(user){if(user.role==='admin'||user.role==='superadmin')return db.results;const tids=user.teamIds||[];return db.results.filter(r=>(r.assignedTo===user.id)||(r.teamId&&tids.includes(r.teamId)));}
function assignedNotifications(user){return visibleResults(user).filter(r=>r.assignedTo===user.id&&['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(r.verdict)&&!['Verified Patched','Not Affected','False positive','Accepted risk'].includes(r.status)).map(r=>({id:r.id,cve:r.cve||r.advisoryId,component:r.component,product:r.product,severity:r.severity,verdict:r.verdict,status:r.status||'Open',assignedAt:r.assignedAt||r.updatedAt||''}));}
function csvEscape(v){const x=String(v??'');return /[\",\r\n]/.test(x)?'\"'+x.replace(/\"/g,'\"\"')+'\"':x}
function csvBuffer(rows){const keys=[...new Set(rows.flatMap(r=>Object.keys(r)))];return Buffer.from([keys.map(csvEscape).join(','),...rows.map(r=>keys.map(k=>csvEscape(Array.isArray(r[k])?r[k].join('; '):typeof r[k]==='object'&&r[k]!==null?JSON.stringify(r[k]):r[k])).join(','))].join('\r\n'),'utf8')}
function parseCsv(text){const rows=[];let row=[],cell='',q=false;for(let i=0;i<text.length;i++){const c=text[i];if(q){if(c==='\"'&&text[i+1]==='\"'){cell+='\"';i++}else if(c==='\"')q=false;else cell+=c}else if(c==='\"')q=true;else if(c===','){row.push(cell);cell=''}else if(c==='\n'){row.push(cell.replace(/\r$/,''));rows.push(row);row=[];cell=''}else cell+=c}if(cell.length||row.length){row.push(cell.replace(/\r$/,''));rows.push(row)}if(!rows.length)return [];const headers=rows.shift().map(x=>x.trim());return rows.filter(r=>r.some(x=>x.trim())).map(r=>Object.fromEntries(headers.map((h,i)=>[h,r[i]??''])))}
function download(res,name,buf,type='text/csv; charset=utf-8'){res.writeHead(200,{'content-type':type,'content-disposition':`attachment; filename="${name}"`,'content-length':buf.length,'cache-control':'no-store'});res.end(buf);}
function cookieToken(req){const h=req.headers.authorization||'';if(h.startsWith('Bearer '))return h.slice(7);const c=req.headers.cookie||'';const m=c.match(/(?:^|;\s*)tas_session=([^;]+)/);return m?decodeURIComponent(m[1]):''}
function auth(req){const t=cookieToken(req),key=sessionKey(t),sid=sessions.get(key),expires=sessionExpires.get(key)||0;if(!sid)return null;if(expires<=Date.now()){sessions.delete(key);sessionExpires.delete(key);persistSessions();return null}const u=users.find(x=>x.id===sid&&x.active!==false);return u?{user:u,token:t,sessionKey:key}:null}
function requireAuth(req,res){const a=auth(req);if(!a){send(res,401,{error:'Please sign in again.'});return null}return a}
function requireRole(a,res,roles){if(a.user.role==='superadmin'||roles.includes(a.user.role))return true;send(res,403,{error:'You do not have permission to perform this action.'});return false}
function norm(x){return String(x||'').trim().toLowerCase()}
function verCmp(a,b){const aa=String(a||'').replace(/^v/i,'').split(/[.+-]/),bb=String(b||'').replace(/^v/i,'').split(/[.+-]/);for(let i=0;i<Math.max(aa.length,bb.length);i++){let x=aa[i]||'0',y=bb[i]||'0',nx=Number(x),ny=Number(y),c=!Number.isNaN(nx)&&!Number.isNaN(ny)?nx-ny:x.localeCompare(y);if(c)return c>0?1:-1}return 0}
function assess(a,i,match){
 const v=String(i.version||'').trim(),aff=String(a.affected||'').trim(),fix=String(a.fixed||'').trim();
 let verdict='VERIFY MATCH',check='Affected-version details not sufficient';
 if(!aff&&!fix)check='Affected versions / fixed version not provided';
 else if(!v)check='Inventory version missing';
 else if(fix&&verCmp(v,fix)>=0){verdict='NOT AFFECTED';check='Version is at or above fixed version'}
 else if(aff.toLowerCase()==='all'){verdict='IMPACTED';check='All versions are affected'}
 else if(aff){
  const ranges=aff.split(';').map(x=>x.trim()).filter(Boolean);let evaluated=false,hit=false;
  for(const range of ranges){
   if(range.toLowerCase()==='all'){evaluated=true;hit=true;break}
   const tokens=range.match(/(>=|<=|>|<|=)\s*([\w.+*-]+)/g)||[];
   if(!tokens.length)continue;
   let ok=true;
   for(const token of tokens){const m=token.match(/(>=|<=|>|<|=)\s*([\w.+*-]+)/);if(!m)continue;const c=verCmp(v,m[2]);if(m[1]==='>='&&c<0||m[1]==='<='&&c>0||m[1]==='>'&&c<=0||m[1]==='<'&&c>=0||m[1]==='='&&c!==0)ok=false}
   evaluated=true;if(ok){hit=true;break}
  }
  if(evaluated){verdict=hit?'IMPACTED':'NOT AFFECTED';check=hit?'Version matches affected-version range':'Version is outside affected-version ranges'}
  else check='Affected-version statement requires manual verification';
 }
 if(match==='Partial'&&verdict==='IMPACTED')verdict='LIKELY IMPACTED';
 return {verdict,versionCheck:check};
}
function findInventoryOwner(owner){const q=norm(owner);return users.find(u=>u.active!==false&&(norm(u.email)===q||norm(u.username)===q||norm(u.displayName)===q))||null}
function queueDraft(result,scope){
 const priority=priorityFor(result);
 // Every actionable impact finding gets a review draft; priority is shown for triage, not used to suppress drafts.
 if(!['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(result.verdict))return;
 const admins=users.filter(u=>u.active!==false&&['admin','superadmin'].includes(u.role)).map(u=>u.email).filter(Boolean);
 const assignee=users.find(u=>u.id===result.assignedTo);
 const team=teams.find(t=>t.id===result.teamId),spoc=users.find(u=>u.id===result.assignedTo);
 const recipients=[assignee?.email,spoc?.email,...admins,...(scope==='onprem'&&settings.marketingEmail?[settings.marketingEmail]:[])].filter(Boolean);
 const key=result.trackingKey||[String(result.cve||result.advisoryId||'').toUpperCase(),result.product,result.matched,result.environment,scope].join('|');
 if(db.notificationQueue.some(n=>n.dedupeKey===key||(n.resultId===result.id&&n.scope===scope)))return;
 db.notificationQueue.unshift({id:crypto.randomUUID(),dedupeKey:key,resultId:result.id,scope,priority,cve:result.cve,product:result.product,component:result.component,version:result.version,severity:result.severity,cvss:result.cvss,epss:result.epss,teamId:result.teamId,assignedTo:result.assignedTo,recipients:[...new Set(recipients)],subject:`${priority} security advisory impact: ${result.cve||result.advisoryId}`,body:`A ${priority} vulnerability impact requires review.\nAdvisory: ${result.cve||result.advisoryId}\nProduct: ${result.product}\nComponent: ${result.component}\nInventory version: ${result.version||'Not provided'}\nSeverity: ${result.severity||'Not available'}\nCVSS: ${result.cvss??'Not available'}\nEPSS: ${result.epss??'Not available'}\nDescription: ${result.description||'Not available'}\nReference: ${result.url||'Not available'}\nPlease review and take appropriate action.`,status:'Pending review',createdAt:new Date().toISOString(),reviewedBy:'',reviewedAt:''});
}
function exploitationSignal(r){if(r.kev===true||String(r.kev||'').toLowerCase()==='yes')return 'Exploited (CISA KEV)';const e=Number(r.epss),t=Number(settings.priorityRules?.epssThreshold??0.1);if(r.epss!==undefined&&r.epss!==''&&Number.isFinite(e))return e>=t?'Not exploited, EPSS ≥ threshold':'Not exploited, EPSS < threshold';return 'Exploitation data unavailable'}
function priorityFor(r){const p=settings.priorityRules||{},raw=Number(r.cvss),hasCvss=r.cvss!==undefined&&r.cvss!==''&&Number.isFinite(raw),c=hasCvss?raw:null,e=Number(r.epss),hasEpss=r.epss!==undefined&&r.epss!==''&&Number.isFinite(e),t=Number(p.epssThreshold??0.1);if(r.kev===true||String(r.kev||'').toLowerCase()==='yes')return 'Critical';if(hasCvss&&c>=Number(p.critical?.cvss??9))return 'Critical';if(hasCvss&&c>=Number(p.high?.cvss??7))return hasEpss&&e>=t?'Critical':'High';if(hasCvss&&c>=Number(p.medium?.cvss??4))return hasEpss&&e>=t?'High':'Medium';if(hasCvss&&c>=Number(p.low?.cvss??0.1))return hasEpss&&e>=t?'Medium':'Low';if(!hasCvss&&hasEpss&&e>=t)return 'High';return hasCvss?'Low':'Unrated'}
function resultTrackingKey(cve,inventory){
 const cv=String(cve||'').trim().toUpperCase(),master=(db.products||[]).find(p=>norm(p.name)===norm(inventory.product)),product=String(inventory.productId||inventory.productMasterId||master?.id||norm(inventory.product)),component=String(inventory.componentId||norm(inventory.component)),environment=norm(inventory.environment||'unspecified'),scope=norm(inventory.scope||'product');
 return [cv,product,component,environment,scope].join('|');
}
function legacyResultTrackingKey(result){
 return [String(result.cve||result.advisoryId||'').trim().toUpperCase(),norm(result.product),norm(result.matched||result.component),norm(result.environment||'unspecified'),norm(result.scope||'product')].join('|');
}
function dedupeAdvisoryRecords(){
 const records=new Map();
 for(const row of db.advisories||[]){
  const cve=String(row.cve||'').trim().toUpperCase(),identity=cve||String(row.advisoryId||row.id||'').trim().toUpperCase(),key=[identity,norm(row.component)].join('|');
  if(!identity){records.set('unkeyed:'+crypto.randomUUID(),row);continue}
  const old=records.get(key);
  if(!old){records.set(key,row);continue}
  for(const field of ['advisoryId','severity','cvss','epss','epssPercentile','epssDate','kev','description','publishedDate','lastModifiedDate','source','affected','fixed','url','priority','lastEnrichedAt','lastSeenAt'])if(row[field]!==undefined&&row[field]!==null&&row[field]!=='')old[field]=row[field];
  old.references=[...new Map([...(old.references||[]),...(row.references||[])].filter(x=>x&&x.url).map(x=>[x.url,x])).values()];
  old.discoverySources=[...new Set([...(old.discoverySources||[]),...(row.discoverySources||[]),row.source].filter(Boolean))];
  old.newsSources=[...new Set([...(old.newsSources||[]),...(row.newsSources||[])])];
 }
 const values=[...records.values()],hasComponents=new Set(values.filter(x=>x.cve&&norm(x.component)).map(x=>String(x.cve).toUpperCase()));
 db.advisories=values.filter(x=>!(x.cve&&!norm(x.component)&&hasComponents.has(String(x.cve).toUpperCase())));
}
function isActionableVerdict(verdict){return ['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(verdict)}
function logAutomaticRemediationChange(result,previousStatus,status,reason){
 const now=new Date().toISOString();
 db.auditLog=db.auditLog||[];
 db.auditLog.unshift({id:crypto.randomUUID(),resultId:result.id,cve:result.cve||result.advisoryId||'',component:result.component||'',product:result.product||'',teamId:result.teamId||'',teamName:(teams.find(t=>t.id===result.teamId)||{}).name||'Unassigned',assignedTo:(users.find(x=>x.id===result.assignedTo)||{}).displayName||'',status,previousStatus,comment:result.notes||'',reason,changedBy:'System - automated CVE verification',changedAt:now,event:status==='Verified Patched'?'Patch verified':status==='Open'&&previousStatus==='Verified Patched'?'Finding reopened':'Status updated',action:status==='Verified Patched'?'Patch verified':status==='Open'&&previousStatus==='Verified Patched'?'Finding reopened':'Status updated',source:'Automatic inventory rescan'});
 db.auditLog=db.auditLog.slice(0,5000);
 result.updatedAt=now;
}
/* cve-inventory-tracking-remediation-v1 */
/* patch-version-verification-v1 */
/* remediation-rescan-state-v2 */
async function scan(options={}){
 const scanComponents=Array.isArray(options.components)&&options.components.length?new Set(options.components.map(norm).filter(Boolean)):null,previousScanResults=[...(db.results||[])];dedupeAdvisoryRecords();const scanAdvisories=scanComponents?db.advisories.filter(a=>scanComponents.has(norm(a.component))):db.advisories;let __impactScanned=0,__impactMatches=0,__impactTotal=scanAdvisories.length;updateImpactScanProgress(0,__impactTotal,0);
 const previousByTracking=new Map(),previousByLegacy=new Map();
 for(const old of db.results){if(old.trackingKey)previousByTracking.set(old.trackingKey,old);const legacy=legacyResultTrackingKey(old);if(!previousByLegacy.has(legacy))previousByLegacy.set(legacy,old)}
  /* bulk-inventory-indexed-scan-v1 */
  const productByName=new Map();for(const product of db.products||[]){const key=norm(product.name);if(key&&!productByName.has(key))productByName.set(key,product)}
  const usersById=new Map(),ownerByIdentity=new Map(),teamSpocByTeamId=new Map();
  for(const user of users||[]){usersById.set(String(user.id||''),user);if(user.active===false)continue;for(const identity of [user.email,user.username,user.displayName]){const key=norm(identity);if(key&&!ownerByIdentity.has(key))ownerByIdentity.set(key,user)}if(user.isSpoc)for(const teamId of user.teamIds||[])if(!teamSpocByTeamId.has(String(teamId)))teamSpocByTeamId.set(String(teamId),user)}
  const findActiveTeamUser=(id,teamId)=>{const user=usersById.get(String(id||''));return user&&user.active!==false&&(user.teamIds||[]).includes(teamId)?user:null};
  const rawInventory=[...(db.inventory||[]).filter(x=>!scanComponents||scanComponents.has(norm(x.component))).map(x=>({...x,scope:'product'})),...(db.onPremInventory||[]).filter(x=>!scanComponents||scanComponents.has(norm(x.component))).map(x=>({...x,scope:'onprem'}))],inventoryByKey=new Map();
  for(const item of rawInventory){const master=productByName.get(norm(item.product)),productId=String(item.productId||item.productMasterId||master?.id||norm(item.product)),key=[productId,norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');inventoryByKey.set(key,{...item,productId})}
  const out=[],allInventory=[...inventoryByKey.values()],inventoryByComponent=new Map();
  for(const item of allInventory){const key=norm(item.component);if(!key)continue;let list=inventoryByComponent.get(key);if(!list){list=[];inventoryByComponent.set(key,list)}list.push(item)}
 for(const a of scanAdvisories){if(__impactScanned%5===0){updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);await new Promise(resolve=>setImmediate(resolve))}
  const component=norm(a.component),hits=component?(inventoryByComponent.get(component)||[]):[];
  if(!hits.length){
   const trackingKey=[String(a.cve||a.advisoryId||a.id||'').trim().toUpperCase(),'NO_INVENTORY',norm(a.component),'unspecified','product'].join('|');
   const legacy=[String(a.cve||a.advisoryId||a.id||'').trim().toUpperCase(),'—','—','unspecified','product'].join('|');
   const old=previousByTracking.get(trackingKey)||previousByLegacy.get(legacy);
   out.push({id:old?.id||crypto.randomUUID(),trackingKey,advisoryId:a.advisoryId||a.id,cve:a.cve,component:a.component,severity:a.severity,cvss:a.cvss,epss:a.epss,epssPercentile:a.epssPercentile,epssDate:a.epssDate,description:a.description||'',publishedDate:a.publishedDate||a.publishedAt||'',lastModifiedDate:a.lastModifiedDate||'',source:a.source||'',discoverySources:a.discoverySources||[],affected:a.affected||'',fixed:a.fixed||'',url:a.url||'',references:a.references||[],product:'—',matched:'—',version:'',environment:'unspecified',verdict:'NO PRODUCT USES THIS COMPONENT',versionCheck:'No exact inventory match',status:'N/A',notes:old?.notes||'',teamId:'',assignedTo:'',scope:'product',lastSeenAt:new Date().toISOString()});
  }
  for(const i of hits){__impactMatches++;if(__impactMatches%200===0){updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);await new Promise(resolve=>setImmediate(resolve))}
   const v=assess(a,i,'Exact'),trackingKey=resultTrackingKey(a.cve||a.advisoryId||a.id,i),legacy=legacyResultTrackingKey({cve:a.cve||a.advisoryId||a.id,product:i.product,matched:i.component,environment:i.environment,scope:i.scope||'product'}),old=previousByTracking.get(trackingKey)||previousByLegacy.get(legacy),productMaster=productByName.get(norm(i.product)),teamId=i.teamId||productMaster?.teamId||old?.teamId||'',owner=ownerByIdentity.get(norm(i.owner))||null,productSpoc=findActiveTeamUser(i.spocId||productMaster?.spocId,teamId),teamSpoc=teamSpocByTeamId.get(String(teamId)),assignedTo=productSpoc?.id||teamSpoc?.id||owner?.id||old?.assignedTo||'';
   const actionable=isActionableVerdict(v.verdict), fixedVersion=String(a.fixed||old?.fixed||'').trim(), reportedPatchedVersion=String(old?.patchedVersion||'').trim(), simpleVersion=/^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$/, reportedVersionComparable=simpleVersion.test(reportedPatchedVersion), fixedVersionComparable=simpleVersion.test(fixedVersion), inventoryVersionComparable=simpleVersion.test(String(i.version||'').trim()), fixedVersionConfirmed=v.versionCheck==='Version is at or above fixed version', rangeExclusionConfirmed=v.versionCheck==='Version is outside affected-version ranges', inventoryFixedConfirmed=fixedVersionComparable&&inventoryVersionComparable&&fixedVersionConfirmed&&verCmp(i.version,fixedVersion)>=0, reportedVersionReached=!!reportedPatchedVersion&&(reportedVersionComparable&&inventoryVersionComparable?verCmp(i.version,reportedPatchedVersion)>=0:norm(i.version)===norm(reportedPatchedVersion)), reportedPatchConfirmed=reportedVersionReached&&(rangeExclusionConfirmed||inventoryFixedConfirmed), oldStatus=old?.status||'', wasActionable=!!old&&isActionableVerdict(old.verdict), patchStatuses=['Patch Applied','Validation Pending','Patched','Verified Patched'];
   let status=oldStatus==='Patched'?'Patch Applied':(oldStatus||(actionable?'Open':'N/A')),autoReason='';
   if(v.verdict==='IMPACTED'||v.verdict==='LIKELY IMPACTED'){
    if(patchStatuses.includes(oldStatus)){status='Open';autoReason=oldStatus==='Verified Patched'?'The CVE is affected again based on the latest inventory version; the previously verified finding has been reopened for remediation.':'The latest inventory version is still within the affected range. The reported patch has not resolved this CVE.';}
    else if(!status||status==='N/A')status='Open';
   }else if(v.verdict==='VERIFY MATCH'){
    if(patchStatuses.includes(oldStatus)){status='Validation Pending';autoReason='The latest advisory does not contain enough affected-version information to confirm whether this reported version is safe.';}
    else if(!status||status==='N/A')status='Open';
   }else if(v.verdict==='NOT AFFECTED'){
    if(oldStatus==='Verified Patched'&&(reportedPatchConfirmed||(!reportedPatchedVersion&&inventoryFixedConfirmed)))status='Verified Patched';
    else if(reportedPatchConfirmed&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';
    else if(inventoryFixedConfirmed&&!reportedPatchedVersion&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';
    else if(patchStatuses.includes(oldStatus)){status='Validation Pending';autoReason='The inventory is outside the affected range, but the reported version has not been matched to sufficient verification evidence.';}
    else if(wasActionable){status='Not Affected';autoReason='The latest inventory version is outside the affected version range.';}
    else if(!old)status='N/A';
   }
   const result={id:old?.id||crypto.randomUUID(),trackingKey,inventoryItemId:i.id||'',productId:i.productId||productMaster?.id||'',componentId:i.componentId||norm(i.component),advisoryId:a.advisoryId||a.id,cve:a.cve,component:a.component,severity:a.severity,cvss:a.cvss,epss:a.epss,epssPercentile:a.epssPercentile,epssDate:a.epssDate,kev:a.kev,description:a.description||'',publishedDate:a.publishedDate||a.publishedAt||'',lastModifiedDate:a.lastModifiedDate||'',source:a.source||'',discoverySources:a.discoverySources||[],affected:a.affected||'',fixed:a.fixed||'',url:a.url||'',references:a.references||[],product:i.product,matched:i.component,version:i.version,versionCheck:v.versionCheck,verdict:v.verdict,owner:i.owner,usedFor:i.usedFor,environment:i.environment,teamId,assignedTo,scope:i.scope||'product',status,notes:old?.notes||'',patchedVersion:reportedPatchedVersion,patchReportedAt:old?.patchReportedAt||'',patchReportedBy:old?.patchReportedBy||'',patchVerificationStatus:status==='Verified Patched'?'Verified against vendor fixed version and current inventory':(status==='Validation Pending'?autoReason:(reportedPatchedVersion?(actionable?'Awaiting inventory update to reported patched version':'Awaiting inventory confirmation'):'Not submitted')),priority:priorityFor({cvss:a.cvss,epss:a.epss,kev:a.kev}),exploitationSignal:exploitationSignal({cvss:a.cvss,epss:a.epss,kev:a.kev}),lastSeenAt:new Date().toISOString(),verifiedAt:status==='Verified Patched'?(old?.verifiedAt||new Date().toISOString()):'',verifiedVersion:status==='Verified Patched'?i.version:'',reopenedAt:status==='Open'&&oldStatus==='Verified Patched'?new Date().toISOString():(old?.reopenedAt||''),reopenReason:status==='Open'&&oldStatus==='Verified Patched'?'Latest inventory version is affected again.':(old?.reopenReason||'')};
   if(status!==oldStatus&&old){
    logAutomaticRemediationChange(result,oldStatus,status,autoReason||'The latest CVE advisory and inventory version were re-evaluated during the impact scan.');if(['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(status||''))&&!['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(oldStatus||'')))appendRemediationAudit(result,'Finding closed',{previousStatus:oldStatus,status,changedBy:'System - automated CVE verification',reason:status==='Verified Patched'?'The latest inventory/CVE verification confirmed the patch.':'The latest impact scan moved the finding to a terminal status.'});
   }
   queueAutomaticAffectedEmail(result,old);if(!old){appendRemediationAudit(result,'Finding identified',{status:result.status||'Open',changedBy:'System - impact scan'});if(result.assignedTo){result.assignedAt=new Date().toISOString();appendRemediationAudit(result,'Assigned',{newAssignee:(usersById.get(String(result.assignedTo||''))||{}).displayName||result.assignedTo,status:result.status||'Open',changedBy:'System - automatic ownership resolution',reason:'Owner selected using the existing Product SPOC, Team SPOC and inventory-owner rules.'})}}else if(String(old.assignedTo||'')!==String(result.assignedTo||'')||String(old.teamId||'')!==String(result.teamId||'')){result.assignedAt=new Date().toISOString();appendRemediationAudit(result,old.assignedTo||old.teamId?'Reassigned':'Assigned',{previousAssignee:(usersById.get(String(old.assignedTo||''))||{}).displayName||old.assignedTo||'Unassigned',newAssignee:(usersById.get(String(result.assignedTo||''))||{}).displayName||result.assignedTo||'Unassigned',status:result.status||'Open',changedBy:'System - automatic ownership resolution'})}
out.push(result);
  }
  __impactScanned++;a.scanStatus='Scanned';if(__impactScanned%5===0||__impactScanned===__impactTotal)updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);a.lastScanned=new Date().toISOString();
 }
 db.results=scanComponents?[...previousScanResults.filter(row=>!scanComponents.has(norm(row.component))&&!scanComponents.has(norm(row.matched))),...out]:out;saveDb();processImpactEmailOutbox().catch(()=>{});return out;
}
const IMPACT_NOTIFICATION_DEFAULTS={enabled:false};
function getImpactNotificationSettings(){const current=db.impactNotificationSettings&&typeof db.impactNotificationSettings==='object'?db.impactNotificationSettings:{};const enabled=typeof current.enabled==='boolean'?current.enabled:(current.affectedEmailEnabled===true||current.manualReminderEnabled===true);db.impactNotificationSettings={enabled};return db.impactNotificationSettings}
function queueImpactEmailForUser(user,type,subject,text,eventKey){if(!user||user.active===false||!String(user.email||'').trim())return false;db.impactEmailOutbox=Array.isArray(db.impactEmailOutbox)?db.impactEmailOutbox:[];if(eventKey&&db.impactEmailOutbox.some(x=>x.eventKey===eventKey&&['Pending','Sending','Sent'].includes(x.status)))return false;db.impactEmailOutbox.push({id:crypto.randomUUID(),eventKey:eventKey||'',type,resultId:type==='affected'?String(eventKey||'').split(':')[1]||'':'',userId:user.id,email:String(user.email).trim(),subject,text,status:'Pending',attempts:0,createdAt:new Date().toISOString(),nextAttemptAt:new Date().toISOString(),lastError:''});return true}
function queueAutomaticAffectedEmail(result,previous){const affected=['IMPACTED','LIKELY IMPACTED'].includes(result.verdict);if(!affected){result.impactEmailEventKey='';return}const priorKey=previous?.impactEmailEventKey||'';result.impactEmailEventKey=priorKey;const cfg=getImpactNotificationSettings();if(!cfg.enabled||priorKey)return;const user=users.find(x=>x.id===result.assignedTo&&x.active!==false);if(!user||!user.email)return;const cve=result.cve||result.advisoryId||'Vulnerability advisory',eventKey='affected:'+result.id+':'+cve,subject='Affected component detected: '+cve+' - '+(result.product||'Product');const lines=['A vulnerability advisory affects a component recorded in Product Inventory.','', 'Advisory: '+cve,'Product: '+(result.product||'—'),'Component: '+(result.matched||result.component||'—'),'Inventory version: '+(result.version||'Not provided'),'Environment: '+(result.environment||'Not specified'),'Impact: '+result.verdict,'Priority: '+(result.priority||result.severity||'Not available'),'CVSS: '+(result.cvss??'Not available'),'EPSS: '+(result.epss??'Not available'),'Affected versions: '+(result.affected||'Not provided'),'Fixed version: '+(result.fixed||'Not provided'),'Source: '+(result.source||'Not available'),'Reference: '+(result.url||'Not available'),'','Please review the affected component and take appropriate remediation action.'];if(queueImpactEmailForUser(user,'affected',subject,lines.join('\n'),eventKey))result.impactEmailEventKey=eventKey}
let impactEmailWorkerBusy=false;
async function processImpactEmailOutbox(){if(impactEmailWorkerBusy||typeof smtpIsConfigured!=='function'||!smtpIsConfigured()||typeof sendApplicationEmail!=='function')return;impactEmailWorkerBusy=true;try{const cfg=getImpactNotificationSettings(),now=Date.now(),items=(db.impactEmailOutbox||[]).filter(x=>x.status==='Pending'&&Date.parse(x.nextAttemptAt||0)<=now).slice(0,10);for(const item of items){if(!cfg.enabled)continue;const recipient=users.find(x=>x.id===item.userId&&x.active!==false);if(!recipient||!recipient.email){item.status='Failed';item.lastError='The recipient account is inactive or has no email address.';item.updatedAt=new Date().toISOString();saveDb();continue}item.status='Sending';item.attempts=Number(item.attempts||0)+1;item.updatedAt=new Date().toISOString();try{await sendApplicationEmail(recipient.email,item.subject,item.text);item.status='Sent';item.sentAt=new Date().toISOString();item.lastError=''}catch(error){item.lastError=String(error.message||error).slice(0,500);if(item.attempts>=3)item.status='Failed';else{item.status='Pending';item.nextAttemptAt=new Date(Date.now()+Math.pow(2,item.attempts)*60000).toISOString()}}item.updatedAt=new Date().toISOString();saveDb()}}catch(error){console.error('Impact email delivery failed:',error.message)}finally{impactEmailWorkerBusy=false}}
getImpactNotificationSettings();
setInterval(()=>processImpactEmailOutbox().catch(()=>{}),15000).unref?.();
function saveDb(){db.updatedAt=new Date().toISOString();write(DB,db)}
/* reports-data-and-daily-snapshots-v1 */
function reportsMetricSnapshot(){
 const includeFinding=row=>{const status=String(row.status||'').trim().toLowerCase(),verdict=String(row.verdict||'').trim().toLowerCase();if(status==='verified patched')return true;if(['not affected','accepted risk','false positive','n/a','closed'].includes(status))return false;return verdict==='impacted'||['open','acknowledged','in progress','patch applied','validation pending'].includes(status)};
 const advisories=Array.isArray(db.advisories)?db.advisories:[],results=(Array.isArray(db.results)?db.results:[]).filter(includeFinding),inventory=(Array.isArray(db.inventory)?db.inventory:[]).concat(Array.isArray(db.onPremInventory)?db.onPremInventory:[]);
 const text=value=>String(value===undefined||value===null?'':value).trim(),key=value=>text(value).toLowerCase(),truth=value=>value===true||['true','yes','1','known exploited'].includes(key(value));
 const advisoryFor=row=>advisories.find(a=>key(a.cve||a.advisoryId)===key(row.cve||row.advisoryId))||{};
 const severityFor=row=>{const advisory=advisoryFor(row),severity=key(row.severity||advisory.severity),raw=row.cvss??advisory.cvss,cvss=raw===''||raw===null||raw===undefined?NaN:Number(raw);if(severity.includes('critical')||cvss>=9)return 'Critical';if(severity.includes('high')||(cvss>=7&&cvss<9))return 'High';if(severity.includes('medium')||(cvss>=4&&cvss<7))return 'Medium';if(severity.includes('low')||(Number.isFinite(cvss)&&cvss<4))return 'Low';return 'Unrated'};
 const statuses=results.map(x=>key(x.status)),active=new Set(['open','acknowledged','in progress','patch applied','validation pending']),patchedCount=statuses.filter(s=>s==='verified patched').length,identifiedCount=results.length-patchedCount,openCount=statuses.filter(s=>active.has(s)).length;
 const critical=results.filter(x=>severityFor(x)==='Critical').length,high=results.filter(x=>severityFor(x)==='High').length,kev=results.filter(x=>{const a=advisoryFor(x);return truth(x.kev)||truth(a.kev)||truth(x.cisaKev)||truth(a.cisaKev)}).length,highEpss=results.filter(x=>{const a=advisoryFor(x),raw=x.epss??a.epss;return raw!==undefined&&raw!==null&&raw!==''&&Number.isFinite(Number(raw))&&Number(raw)>=0.1}).length;
 const required={product:x=>x.product||x.productId,component:x=>x.component,version:x=>x.version,environment:x=>x.environment,team:x=>x.teamId};
 const missing={product:0,component:0,version:0,environment:0,team:0};let complete=0;
 inventory.forEach(row=>{let valid=true;for(const [field,get] of Object.entries(required)){if(!text(get(row))){missing[field]++;valid=false}}if(valid)complete++});
 const duplicateCounts=new Map();inventory.forEach(row=>{const fields=[row.productId||row.product,row.component,row.version,row.environment,row.teamId];if(fields.some(value=>!text(value)))return;const identity=fields.map(key).join('|');duplicateCounts.set(identity,(duplicateCounts.get(identity)||0)+1)});
 const duplicateRecords=[...duplicateCounts.values()].reduce((sum,count)=>sum+Math.max(0,count-1),0),now=Date.now(),stale=inventory.filter(row=>{const stamp=Date.parse(row.versionUpdatedAt||row.updatedAt||row.createdAt||'');return Number.isFinite(stamp)&&now-stamp>90*86400000}).length,noUpdateDate=inventory.filter(row=>!Number.isFinite(Date.parse(row.versionUpdatedAt||row.updatedAt||row.createdAt||''))).length;
 return {findingScope:'affected-and-verified-patched',totalFindings:results.length,identifiedAffectedFindings:identifiedCount,criticalFindings:critical,highFindings:high,openFindings:openCount,verifiedPatched:patchedCount,kevFindings:kev,highEpssFindings:highEpss,totalInventory:inventory.length,cloudInventory:(db.inventory||[]).length,onPremInventory:(db.onPremInventory||[]).length,completeInventory:complete,incompleteInventory:inventory.length-complete,completenessPercent:inventory.length?Math.round(complete/inventory.length*100):0,duplicateRecords,staleInventory:stale,inventoryWithoutUpdateDate:noUpdateDate,missingInventoryFields:missing};
}
function recordReportSnapshot(){
 db.reportSnapshots=Array.isArray(db.reportSnapshots)?db.reportSnapshots:[];
 const now=new Date(),date=now.toISOString().slice(0,10),metrics=reportsMetricSnapshot(),existing=db.reportSnapshots.find(x=>x.date===date),snapshot={date,capturedAt:now.toISOString(),metrics};
 if(existing){if(JSON.stringify(existing.metrics)!==JSON.stringify(metrics)){existing.capturedAt=snapshot.capturedAt;existing.metrics=metrics;saveDb()}return existing}
 db.reportSnapshots.push(snapshot);db.reportSnapshots.sort((a,b)=>String(a.date).localeCompare(String(b.date)));db.reportSnapshots=db.reportSnapshots.slice(-730);saveDb();return snapshot;
}
function configureDailyReportSnapshots(){
 try{recordReportSnapshot()}catch(error){console.error('Initial report snapshot failed:',error.message)}
 const timer=setInterval(()=>{try{recordReportSnapshot()}catch(error){console.error('Daily report snapshot failed:',error.message)}},60*60*1000);if(timer.unref)timer.unref();
}
/* remediation-audit-trail-v1 */
function appendRemediationAudit(result,event,details={}){db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];const team=(teams||[]).find(t=>t.id===(result.teamId||''));const owner=(users||[]).find(x=>x.id===result.assignedTo);db.auditLog.unshift({id:crypto.randomUUID(),event,action:event,resultId:result.id,cve:result.cve||result.advisoryId||'',product:result.product||'',component:result.matched||result.component||'',environment:result.environment||'',teamId:result.teamId||'',teamName:team?.name||'Unassigned',assignedTo:owner?.displayName||owner?.username||result.assignedTo||'Unassigned',previousAssignee:details.previousAssignee,newAssignee:details.newAssignee,previousStatus:details.previousStatus,status:details.status??result.status??'',previousVersion:details.previousVersion,newVersion:details.newVersion,patchedVersion:details.patchedVersion??result.patchedVersion??'',changedBy:details.changedBy||'System',changedById:details.changedById||'',changedAt:details.changedAt||new Date().toISOString(),comment:details.comment||'',reason:details.reason||'',source:details.source||'Remediation workflow'});db.auditLog=db.auditLog.slice(0,5000)}
db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];
if(db.remediationAuditVersion!==1){for(const item of db.results||[])if(item.assignedTo&&!db.auditLog.some(x=>x.resultId===item.id&&['Assigned','Reassigned','Assignment tracking started'].includes(x.event)))appendRemediationAudit(item,'Assignment tracking started',{newAssignee:item.assignedTo,changedBy:'System - audit migration',reason:'Existing assignment found. Its original assignment date was not available.'});db.remediationAuditVersion=1;saveDb()}
async function fetchJson(url){const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.0','accept':'application/json'},signal:AbortSignal.timeout(30000)});if(!r.ok)throw Error('Upstream HTTP '+r.status);return r.json()}
function teamValid(id){return !id||teams.some(t=>t.id===id)}
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json'};

const URLS={
 cveDelta:'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json',
 cveDeltaLog:'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json',
 cveRaw:'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/',
 cveApi:'https://cveawg.mitre.org/api/cve/',
 kev:'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
 epss:'https://api.first.org/data/v1/epss',
 nvd:'https://services.nvd.nist.gov/rest/json/cves/2.0',
 euvd:'https://euvdservices.enisa.europa.eu/api/'
};
const EPSS_CSV='https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
/* epss-local-batch-lookup-v1 */
async function syncEpssScores(force=true){
 if(settings.sourceEnabled?.epss===false)throw Error('FIRST EPSS is disabled in Source Catalog. Enable it before refreshing.');
 const last=Date.parse(settings.epssLastSync||'');
 if(!force&&last&&Date.now()-last<20*60*60*1000)return {skipped:true,reason:'A successful EPSS synchronization was completed within the last 20 hours.',updated:0,scoreDate:settings.epssScoreDate||null};
 const cves=Array.from(new Set([...(db.advisories||[]),...(db.results||[])].map(x=>String(x.cve||'').trim().toUpperCase()).filter(x=>/^CVE-\d{4}-\d{4,7}$/.test(x))));
 if(!cves.length)return {skipped:true,reason:'No tracked CVEs are available for EPSS lookup.',updated:0,scoreDate:settings.epssScoreDate||null};
 const scoreMap=new Map();let scoreDate='';
 for(let offset=0;offset<cves.length;offset+=70){
  const batch=cves.slice(offset,offset+70),url=URLS.epss+'?cve='+encodeURIComponent(batch.join(','));
  const response=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryManagement/5.0','accept':'application/json'},signal:AbortSignal.timeout(30000)});
  if(!response.ok)throw Error('FIRST EPSS API returned HTTP '+response.status);
  const payload=await response.json();
  if(payload.status&&String(payload.status).toLowerCase()!=='ok')throw Error('FIRST EPSS API returned status '+payload.status);
  const rows=Array.isArray(payload.data)?payload.data:(Array.isArray(payload.results)?payload.results:[]);
  for(const row of rows){
   const cve=String(row.cve||'').trim().toUpperCase(),epss=Number(row.epss),percentile=Number(row.percentile);
   if(!batch.includes(cve)||row.epss===undefined||row.epss===null||row.epss===''||row.percentile===undefined||row.percentile===null||row.percentile===''||!Number.isFinite(epss)||epss<0||epss>1||!Number.isFinite(percentile)||percentile<0||percentile>1)continue;
   scoreMap.set(cve,{epss,percentile});if(!scoreDate&&row.date)scoreDate=String(row.date).slice(0,10);
  }
  if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('FIRST EPSS: '+Math.min(offset+batch.length,cves.length)+' / '+cves.length+' tracked CVEs checked');
 }
 let updatedAdvisories=0,updatedResults=0;const localCves=new Set();
 for(const a of db.advisories||[]){const id=String(a.cve||'').toUpperCase(),score=scoreMap.get(id);if(!score)continue;localCves.add(id);Object.assign(a,{epss:score.epss,epssPercentile:score.percentile,epssDate:scoreDate||new Date().toISOString().slice(0,10),epssSource:'FIRST EPSS',epssUpdatedAt:new Date().toISOString()});updatedAdvisories++;}
 for(const r of db.results||[]){const id=String(r.cve||'').toUpperCase(),score=scoreMap.get(id);if(!score)continue;Object.assign(r,{epss:score.epss,epssPercentile:score.percentile,epssDate:scoreDate||new Date().toISOString().slice(0,10)});r.priority=priorityFor(r);updatedResults++;}
 const completedAt=new Date().toISOString();settings.epssLastSync=completedAt;settings.epssNextSync=new Date(Date.now()+24*60*60*1000).toISOString();settings.epssScoreDate=scoreDate||completedAt.slice(0,10);settings.epssLastStatus='Successful';settings.epssLastError='';settings.epssScoresDownloaded=scoreMap.size;settings.epssAdvisoriesUpdated=updatedAdvisories;settings.epssResultsUpdated=updatedResults;
 saveSettings();saveDb();
 return {ok:true,scoreDate:settings.epssScoreDate,totalScores:scoreMap.size,matchedCves:localCves.size,updatedAdvisories,updatedResults};
}
function saveSettings(){write(SETTINGS,settings)}
function markSource(id,status,error='',records=0){settings.sourceMeta=settings.sourceMeta||{};settings.sourceMeta[id]={lastChecked:new Date().toISOString(),lastStatus:status,lastError:error||'',lastRecords:Number(records)||0};}
function cleanXml(x){return String(x||'').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g,'$1').replace(/<[^>]+>/g,' ').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'").replace(/&amp;/g,'&').replace(/\s+/g,' ').trim()}
function feedItems(xml){const out=[];const re=/<(item|entry)\b[\s\S]*?<\/\1>/gi;let m;while((m=re.exec(xml))){const b=m[0],tag=n=>{const z=b.match(new RegExp('<'+n+'(?:\\s[^>]*)?>([\\s\\S]*?)</'+n+'>','i'));return z?z[1]:''};let link=cleanXml(tag('link'));if(!link){const z=b.match(/<link[^>]*href=["']([^"']+)["']/i);link=z?z[1]:''}const d=Date.parse(cleanXml(tag('pubDate')||tag('published')||tag('updated')));out.push({title:cleanXml(tag('title')),text:cleanXml(tag('description')||tag('summary')||tag('content')||tag('content:encoded')),link,date:Number.isNaN(d)?0:d})}return out}
function cvesIn(t){return [...new Set((String(t||'').match(/CVE-\d{4}-\d{4,7}/gi)||[]).map(x=>x.toUpperCase()))]}
function severity(score){const n=Number(score);return !Number.isFinite(n)?'':n>=9?'Critical':n>=7?'High':n>=4?'Medium':'Low'}
function rangesV5(versions,defaultStatus){const ranges=[],fixed=[];for(const v of versions||[]){if(String(v.status).toLowerCase()!=='affected'||String(v.versionType||'').toLowerCase()==='git')continue;const st=String(v.version??'').trim(),valid=/\d/.test(st)&&st!=='0'&&!/^unspecified$/i.test(st);let r='';if(v.lessThan){r=(valid?'>='+st+' ':'')+'<'+v.lessThan;if(!fixed.includes(String(v.lessThan)))fixed.push(String(v.lessThan))}else if(v.lessThanOrEqual)r=(valid?'>='+st+' ':'')+'<='+v.lessThanOrEqual;else if(valid)r='='+st.replace(/\*/g,'x');else r='all';if(!ranges.includes(r))ranges.push(r)}if(!ranges.length&&String(defaultStatus||'').toLowerCase()==='affected')ranges.push('all');return {affected:ranges.includes('all')?'all':ranges.join('; '),fixed:fixed.length===1?fixed[0]:''}}
function parseCve5(rec,id){if(!rec?.cveMetadata||String(rec.cveMetadata.state||'PUBLISHED').toUpperCase()!=='PUBLISHED')return null;const md=rec.cveMetadata,cna=rec.containers?.cna||{},adp=rec.containers?.adp||[];let scores=[];for(const block of [cna,...adp])for(const m of block.metrics||[])for(const k of ['cvssV4_0','cvssV3_1','cvssV3_0'])if(m[k]?.baseScore!==undefined)scores.push(Number(m[k].baseScore));const cvss=scores.length?Math.max(...scores):'';const desc=(cna.descriptions||[]).find(x=>/^en/i.test(x.lang||''))?.value||cna.title||'';let aff=cna.affected?.length?cna.affected:[];if(!aff.length)for(const a of adp)if(a.affected?.length){aff=a.affected;break}const comps=[],seen=new Set();for(const a of aff){const product=String(a.product||a.packageName||'').trim();if(!product||/^(n\/a|unknown|unspecified)$/i.test(product))continue;const key=String(a.vendor||'')+'/'+product;if(seen.has(key))continue;seen.add(key);const rg=rangesV5(a.versions,a.defaultStatus);comps.push({vendor:String(a.vendor||'').trim(),product,name:product,affected:rg.affected,fixed:rg.fixed})}const cve=String(md.cveId||id||'').toUpperCase();const references=(cna.references||[]).map(x=>({url:String(x.url||''),name:String(x.name||''),tags:x.tags||[]})).filter(x=>/^https?:\/\//i.test(x.url));return {cve,published:md.datePublished||'',cvss,severity:severity(cvss),description:desc,components:comps.slice(0,30),references,url:'https://www.cve.org/CVERecord?id='+cve,source:'CVE Program',lastModified:md.dateUpdated||''}}
function cveRawUrl(id){const m=String(id).match(/^CVE-(\d{4})-(\d+)$/i);return m?URLS.cveRaw+m[1]+'/'+Math.floor(Number(m[2])/1000)+'xxx/'+id.toUpperCase()+'.json':URLS.cveApi+id}
async function getCveRecord(id){try{return parseCve5(await fetchJson(cveRawUrl(id)),id)}catch{try{return parseCve5(await fetchJson(URLS.cveApi+id),id)}catch{return null}}}
function parseNvdItem(item){const c=item?.cve;if(!c?.id||String(c.vulnStatus||'').toLowerCase()==='rejected')return null;const metrics=c.metrics||{};let pick=null;for(const k of ['cvssMetricV31','cvssMetricV30','cvssMetricV40']){if(metrics[k]?.length){pick=metrics[k].find(x=>x.type==='Primary')||metrics[k][0];break}}const score=pick?.cvssData?.baseScore??'';let comps=[];const by=new Map();function walk(nodes){for(const n of nodes||[]){for(const mt of n.cpeMatch||[]){if(mt.vulnerable===false)continue;const p=String(mt.criteria||'').split(':');if(!p[4]||!['a','o'].includes(p[2]))continue;const key=p[3]+'/'+p[4];let x=by.get(key);if(!x){x={vendor:p[3],product:p[4],name:p[4].replace(/_/g,'-'),ranges:[],fixed:[]};by.set(key,x)}let r=[];if(mt.versionStartIncluding)r.push('>='+mt.versionStartIncluding);if(mt.versionStartExcluding)r.push('>'+mt.versionStartExcluding);if(mt.versionEndIncluding)r.push('<='+mt.versionEndIncluding);if(mt.versionEndExcluding){r.push('<'+mt.versionEndExcluding);if(!x.fixed.includes(mt.versionEndExcluding))x.fixed.push(mt.versionEndExcluding)}const range=r.join(' ')||((p[5]&&p[5]!=='*'&&p[5]!=='-')?'='+p[5]:'all');if(!x.ranges.includes(range))x.ranges.push(range)}walk(n.children)}}for(const configuration of c.configurations||[])walk(configuration.nodes);comps=[...by.values()].map(x=>({vendor:x.vendor,product:x.product,name:x.name,affected:x.ranges.includes('all')?'all':x.ranges.join('; '),fixed:x.fixed.length===1?x.fixed[0]:''})).slice(0,30);const references=(c.references||[]).map(x=>({url:String(x.url||''),name:String(x.source||''),tags:x.tags||[]})).filter(x=>/^https?:\/\//i.test(x.url));return {cve:c.id,published:c.published||'',lastModified:c.lastModified||'',cvss:score,severity:pick?.cvssData?.baseSeverity||severity(score),description:(c.descriptions||[]).find(d=>d.lang==='en')?.value||'',components:comps,references,url:'https://nvd.nist.gov/vuln/detail/'+c.id,source:'NVD'}}
async function enrichFromNvd(ids){
 const out=new Map(),headers=settings.nvdApiKey?{'apiKey':settings.nvdApiKey}:{};
 for(let i=0;i<ids.length;i++){
  const id=ids[i];
  try{const data=await fetchJsonWithHeaders(URLS.nvd+'?cveId='+encodeURIComponent(id),headers);const item=(data.vulnerabilities||[])[0];const r=item?parseNvdItem(item):null;if(r)out.set(r.cve,r)}catch{}
  if(!settings.nvdApiKey&&i+1<ids.length)await new Promise(resolve=>setTimeout(resolve,6000));
 }
 return out;
}
async function fetchNvdPublishedCandidates(since,log){
 const records=new Map(),now=Date.now(),maxDays=Math.max(1,Number(settings.lookbackDays)||30),start=Math.max(0,now-maxDays*86400000),windowMs=119*86400000;
 const headers=settings.nvdApiKey?{'apiKey':settings.nvdApiKey}:{};
 for(let chunkStart=start;chunkStart<now;chunkStart+=windowMs){
  const chunkEnd=Math.min(now,chunkStart+windowMs),from=new Date(chunkStart).toISOString(),to=new Date(chunkEnd).toISOString();
  let startIndex=0,total=0,page=0;
  do{
   const url=URLS.nvd+'?pubStartDate='+encodeURIComponent(from)+'&pubEndDate='+encodeURIComponent(to)+'&resultsPerPage=2000&startIndex='+startIndex;
   const data=await fetchJsonWithHeaders(url,headers),items=data.vulnerabilities||[];
   total=Number(data.totalResults)||items.length;
   for(const item of items){if(!item.cve?.id)continue;const parsed=parseNvdItem(item);if(parsed?.cve)records.set(parsed.cve.toUpperCase(),parsed)}
   startIndex+=items.length;page++;if(typeof setFeedRefreshPhase==='function')setFeedRefreshPhase('NVD: '+Math.min(startIndex,total)+' / '+total+' records');setFeedRefreshPhase('NVD: '+Math.min(startIndex,total)+' / '+total+' records');
   if(!items.length||startIndex>=total)break;
   if(!settings.nvdApiKey)await new Promise(resolve=>setTimeout(resolve,6500));
  }while(page<1000);
  log.push(`NVD ${from.slice(0,10)} to ${to.slice(0,10)}: ${Math.min(startIndex,total)} / ${total} records paged`);
 }
 return records;
}
async function fetchJsonWithHeaders(url,headers={}){
 const host=new URL(url).host;let lastError;
 for(let attempt=0;attempt<4;attempt++){
  try{
   const r=await fetch(url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/3.5','accept':'application/json',...headers},signal:AbortSignal.timeout(30000)});
   if(r.ok)return await r.json();
   if(r.status!==429&&r.status<500)throw Error('HTTP '+r.status+' from '+host);
   const retryAfter=Number(r.headers.get('retry-after'))||0;
   const wait=Math.max(retryAfter*1000,[7000,14000,28000,45000][attempt]);
   lastError=Error('HTTP '+r.status+' from '+host+(attempt<3?`; retry ${attempt+1}/3 in ${Math.ceil(wait/1000)}s`:''));
   if(attempt<3)await new Promise(resolve=>setTimeout(resolve,wait));
  }catch(e){lastError=e;if(attempt<3&&/fetch failed|ECONNRESET|ETIMEDOUT|socket/i.test(e.message))await new Promise(resolve=>setTimeout(resolve,[2000,5000,10000][attempt]));else if(attempt===3)break;else if(!/retry \d/.test(e.message))throw e}
 }
 throw lastError||Error('Request failed: '+host);
}
function parseEuvdIds(data){const arr=Array.isArray(data)?data:(data.items||data.content||data.vulnerabilities||data.results||[]),out=[];for(const x of arr)for(const id of cvesIn([x.aliases,x.id,x.cve,x.cveId,x.alternativeIds,x.alternativeId].flat().join(' ')))if(!out.includes(id))out.push(id);return out}
function normalizeRecord(r){return {...r,components:r.components||[],cvss:r.cvss===''?'':Number(r.cvss),severity:r.severity||severity(r.cvss),affectedText:(r.components||[]).map(c=>c.name+': '+(c.affected||'n/a')).join(' | '),fixed:(r.components||[]).map(c=>c.fixed).filter(Boolean).join('; ')}}
function isMajorComponent(comps){const hay=' '+String(comps||'').toLowerCase().replace(/[^a-z0-9.+#]+/g,' ').replace(/\s+/g,' ').trim()+' ';return String(settings.majorList||'').split(/[,;\n]+/).some(x=>{const n=' '+x.toLowerCase().trim()+' ';return n.trim()&&hay.includes(n)})}
function trackRecord(r,kev,euvd){const score=Number(r.cvss),has=Number.isFinite(score),critical=has&&score>=Number(settings.minCvss??9);return {passes:true,watch:!critical,why:critical?'CVSS threshold':euvd?'ENISA EUVD critical list':kev?'CISA KEV':'Below configured CVSS threshold; retained for tracking'}}
function upsertAdvisory(r,epss,kev,news,feedSource){
 const cve=r.cve,refs=[...(r.references||[]),{url:r.url||('https://www.cve.org/CVERecord?id='+cve),name:'Primary vulnerability record',tags:[]}].filter((x,i,a)=>x.url&&a.findIndex(y=>y.url===x.url)===i),comps=(r.components&&r.components.length)?r.components:(kev?.product?[{vendor:kev.vendorProject||'',product:kev.product,name:kev.product,affected:'',fixed:''}]:[]);
 if(!comps.length){let prior=db.advisories.find(a=>String(a.cve||'').toUpperCase()===cve&&!a.component);if(!prior){prior={id:'FEED-'+cve,component:'',aliases:'',cve,scanStatus:'Pending',needsComponent:true,feedComponents:[]};db.advisories.push(prior)}Object.assign(prior,{severity:r.severity||prior.severity,cvss:r.cvss!==''&&r.cvss!==undefined?r.cvss:prior.cvss,epss:epss??prior.epss,kev:kev?'Yes':prior.kev||'No',affected:prior.affected||'',fixed:prior.fixed||'',url:r.url||prior.url,source:feedSource||r.source||prior.source,description:r.description||prior.description,publishedDate:r.published||r.publishedDate||prior.publishedDate||'',lastModifiedDate:r.lastModified||r.lastModifiedDate||prior.lastModifiedDate||'',references:refs.length?refs:prior.references,feedComponents:r.components||prior.feedComponents||[],discoverySources:r.discoverySources||prior.discoverySources||[],lastEnrichedAt:new Date().toISOString()});return}
 for(const cp of comps){
  const component=String(cp.name||cp.product||'').trim();if(!component)continue;
  let existing=db.advisories.find(a=>String(a.cve||'').toUpperCase()===cve&&norm(a.component)===norm(component));
  const aliases=[cp.vendor?cp.vendor+' '+String(cp.product||component).replace(/_/g,' '):'',String(cp.product||'').replace(/_/g,' ')].filter(Boolean).filter((x,i,a)=>a.indexOf(x)===i&&norm(x)!==norm(component)).join(', ');
  if(!existing){existing={id:'FEED-'+cve+'-'+crypto.randomUUID().slice(0,8),component,aliases,cve,severity:r.severity,cvss:r.cvss,epss:epss??'',kev:kev?'Yes':'No',affected:cp.affected||'',fixed:cp.fixed||'',url:r.url,source:feedSource||r.source,description:r.description,publishedDate:r.published||r.publishedDate||'',lastModifiedDate:r.lastModified||r.lastModifiedDate||'',references:refs,scanStatus:'Pending',needsComponent:false,discoverySources:r.discoverySources||[feedSource||r.source].filter(Boolean)};db.advisories.push(existing)}
  else{if(r.cvss!==''&&r.cvss!==undefined)existing.cvss=r.cvss;if(r.severity)existing.severity=r.severity;if(epss!==undefined)existing.epss=epss;if(kev)existing.kev='Yes';if(cp.affected!==undefined&&cp.affected!=='')existing.affected=cp.affected;if(cp.fixed!==undefined&&cp.fixed!=='')existing.fixed=cp.fixed;if(aliases)existing.aliases=[...new Set([...(existing.aliases||'').split(',').map(x=>x.trim()).filter(Boolean),...aliases.split(',').filter(Boolean)])].join(', ');existing.description=r.description||existing.description;if(r.published||r.publishedDate)existing.publishedDate=r.published||r.publishedDate;if(r.lastModified||r.lastModifiedDate)existing.lastModifiedDate=r.lastModified||r.lastModifiedDate;existing.references=refs.length?refs:existing.references;existing.url=r.url||existing.url;existing.source=[...new Set([...(existing.source||'').split(', '),feedSource||r.source].filter(Boolean))].join(', ');existing.discoverySources=[...new Set([...(existing.discoverySources||[]),...(r.discoverySources||[]),feedSource||r.source].filter(Boolean))]}
  existing.newsSources=[...new Set([...(existing.newsSources||[]),...(news||[]).map(x=>x.source)])];existing.lastSeenAt=new Date().toISOString();existing.lastUpdatedAt=new Date().toISOString();
 }
}
function promoteAndScan(){if(settings.autoPromote===false)return 0;const before=db.advisories.filter(a=>String(a.id||'').startsWith('FEED-')&&a.scanStatus!=='Scanned'&&!a.needsComponent).length;if(settings.autoScan!==false){const rows=scan();return rows.length}return before}

function certInAdvisoryRows(html,base,kind='CIVN'){
 const out=[],seen=new Set(),re=/<a\b([^>]*?)href=["']([^"']+)["']([^>]*)>([\s\S]*?)<\/a>/gi;let m;
 while((m=re.exec(html))){
  const href=(m[2]||'').replace(/&amp;/g,'&'),anchorText=cleanXml(m[4]),near=html.slice(Math.max(0,m.index-900),Math.min(html.length,m.index+1800));
  const all=anchorText+' '+href+' '+near;
  const idMatch=all.match(/\b(CIVN|CIAD)-\d{4}-\d{4,6}\b/i);if(!idMatch)continue;
  const id=idMatch[0].toUpperCase();if(seen.has(id))continue;seen.add(id);
  let url;try{url=new URL(href,base).href}catch{continue}
  if(!/VLCODE=/i.test(url)){const code=id;url=new URL(`?VLCODE=${code}&pageid=${code.startsWith('CIVN')?'PUBVLNOTES01':'PUBVLNOTES02'}`,base).href}
  const nextAnchor=html.indexOf('<a',m.index+m[0].length),afterEnd=nextAnchor>m.index?nextAnchor:Math.min(html.length,m.index+m[0].length+900);
  const date=(cleanXml(html.slice(m.index,afterEnd)).match(/\b(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+\d{4}\b|\b\d{1,2}\s+(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}\b|\b\d{1,2}[\/.-]\d{1,2}[\/.-]\d{4}\b/i)||[])[0]||'';
  const after=cleanXml(html.slice(m.index+m[0].length,afterEnd));
  let title=anchorText.replace(/CERT-In\s+(?:Vulnerability Note|Advisory)\s*/i,'').replace(id,'').trim();
  if(!title||title.length<8||/^(?:CIVN|CIAD)/i.test(title)){
   title=after.replace(/^\s*\(?\s*(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+\d{4}\s*\)?\s*/i,'').replace(/CERT-In\s+(?:Vulnerability Note|Advisory)\s*/ig,'').replace(/\b(?:CIVN|CIAD)-\d{4}-\d{4,6}\b/ig,'').trim().slice(0,240);
  }
  out.push({id,title:title||id,url,publishedAt:date,source:'CERT-In'});
 }
 return out;
}

function certInPlainText(html){
 return String(html||'')
  .replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi,' ')
  .replace(/<(br|\/p|\/div|\/li|\/tr|\/h[1-6]|\/td|\/th)\b[^>]*>/gi,'\n')
  .replace(/<[^>]+>/g,' ')
  .replace(/&nbsp;|&#160;/gi,' ').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'")
  .replace(/[ \t]+/g,' ').replace(/\n\s*/g,'\n').trim();
}
function parseCertInDetail(html,row){
 const text=certInPlainText(html);
 const section=(start,end)=>{const re=new RegExp(start+'\\s*:?\\s*([\\s\\S]*?)'+(end?'(?='+end+'|$)':'$'),'i');return (text.match(re)||[])[1]?.trim()||''};
 const published=(text.match(/Original Issue Date\s*:\s*([^\n]+)/i)||[])[1]?.trim()||row.publishedAt||'';
 const severityText=(text.match(/Severity Rating\s*:\s*([^\n]+)/i)||[])[1]?.trim()||'';
 let software=section('Software Affected','Overview|Target Audience|Risk Assessment|Impact Assessment|Description|Solution|References');
 let lines=software.split(/\n|•/).map(x=>x.replace(/^[\s\-*]+/,'').trim()).filter(x=>x.length>4);
 if(!lines.length&&software)lines=[software];
 const components=lines.map(line=>{
  const m=line.match(/^(.+?)\s+(?:versions?\s+)?(?:prior to|before|up to and including|up to|through|from)\s+(.+)$/i);
  let name=(m?m[1]:line).replace(/\s+versions?$/i,'').replace(/[.;,]+$/,'').trim();
  return {name,product:name,vendor:'',affected:m?line.slice(name.length).trim():line,fixed:''};
 }).filter(x=>x.name&&x.name.length>2);
 const overview=section('Overview','Target Audience|Risk Assessment|Impact Assessment|Description|Solution|References');
 const description=section('Description','Solution|Workaround|References|Disclaimer|For Further Information');
 const solution=section('Solution','References|Disclaimer|For Further Information');
 const references=[...html.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)].map(m=>{try{return {url:new URL(m[1].replace(/&amp;/g,'&'),row.url).href,name:cleanXml(m[2]),tags:[]}}catch{return null}}).filter(x=>x&&/^https?:/i.test(x.url));
 return {published,severity:severityText,components,overview,description,solution,references,text};
}

function certInPlainText(html){
 return String(html||'').replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi,' ')
 .replace(/<(br|\/p|\/div|\/li|\/tr|\/h[1-6]|\/td|\/th)\b[^>]*>/gi,'\n').replace(/<[^>]+>/g,' ')
 .replace(/&nbsp;|&#160;/gi,' ').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;|&apos;/g,"'")
 .replace(/[ \t]+/g,' ').replace(/\n\s*/g,'\n').trim();
}
function parseCertInDetail(html,row){
 const text=certInPlainText(html);
 const section=(start,end)=>{const re=new RegExp(start+'\\s*:?\\s*([\\s\\S]*?)'+(end?'(?='+end+'|$)':'$'),'i');return (text.match(re)||[])[1]?.trim()||''};
 const published=(text.match(/Original Issue Date\s*:\s*([^\n]+)/i)||[])[1]?.trim()||row.publishedAt||'';
 const severityText=(text.match(/Severity Rating\s*:\s*([^\n]+)/i)||[])[1]?.trim()||'';
 let software=section('Software Affected','Overview|Target Audience|Risk Assessment|Impact Assessment|Description|Solution|References');
 let lines=software.split(/\n|•/).map(x=>x.replace(/^[\s\-*]+/,'').trim()).filter(x=>x.length>4);
 if(!lines.length&&software)lines=[software];
 const components=lines.map(line=>{
  const m=line.match(/^(.+?)\s+(?:versions?\s+)?(?:prior to|before|up to and including|up to|through|from)\s+(.+)$/i);
  const name=(m?m[1]:line).replace(/\s+versions?$/i,'').replace(/[.;,]+$/,'').trim();
  let affected=line;
  const range=line.match(/\b(prior to|before|up to and including|up to|through|from)\s+v?([0-9][0-9A-Za-z.+_-]*)/i);
  if(range){const op=/prior to|before/i.test(range[1])?'<':/from/i.test(range[1])?'>=':'<=';affected=op+range[2]}
  const parts=name.split(/\s+/),vendor=parts.length>1?parts[0]:'',product=parts.length>1?parts.slice(1).join(' '):name;
  return {name,product,vendor,affected,fixed:'',affectedText:line};
 }).filter(x=>x.name&&x.name.length>2);
 const overview=section('Overview','Target Audience|Risk Assessment|Impact Assessment|Description|Solution|References');
 const description=section('Description','Solution|Workaround|References|Disclaimer|For Further Information');
 const solution=section('Solution','References|Disclaimer|For Further Information');
 const references=[...html.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)].map(m=>{try{return {url:new URL(m[1].replace(/&amp;/g,'&'),row.url).href,name:cleanXml(m[2]),tags:[]}}catch{return null}}).filter(x=>x&&/^https?:/i.test(x.url));
 return {published,severity:severityText,components,overview,description,solution,references,text};
}
async function runWebsiteParser(source,log){
 const headers={'user-agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36','accept':'text/html,application/xhtml+xml'};
 const currentYear=new Date().getFullYear(),years=[currentYear,currentYear-1];
 const endpoints=source.parser?.toLowerCase().includes('cert')
  ?[...years.map(y=>({kind:'CIVN',url:`https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02&year=${y}`})),...years.map(y=>({kind:'CIAD',url:`https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST02&year=${y}`})),{kind:'CIVN',url:'https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST'},{kind:'CIAD',url:'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST'}]
  :[{kind:'CIVN',url:source.listingUrl||source.url}];
 const rows=[],errors=[];
 for(const ep of endpoints){try{const r=await fetch(ep.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)});if(!r.ok)throw Error(`HTTP ${r.status}`);const page=await r.text(),found=certInAdvisoryRows(page,ep.url,ep.kind);rows.push(...found);log.push(`${source.name} ${ep.kind}: ${found.length} listings (${ep.url})`)}catch(e){errors.push(`${ep.kind}: ${e.message}`)}}
 const dedup=new Map();for(const row of rows)if(!dedup.has(row.id))dedup.set(row.id,row);
 let count=0,updated=0,componentCount=0,failedDetails=0;
 for(const row of dedup.values()){
  let detail='';try{const d=await fetch(row.url,{headers,redirect:'follow',signal:AbortSignal.timeout(30000)});if(!d.ok)throw Error(`HTTP ${d.status}`);detail=await d.text()}catch(e){failedDetails++;log.push(`${row.id} detail page ERROR: ${e.message}`)}
  if(!detail){let old=db.advisories.find(a=>(a.advisoryId||a.id)===row.id);if(!old){old={id:row.id,advisoryId:row.id,cve:'',component:'',severity:'',cvss:'',description:row.title,publishedDate:row.publishedAt||'',affected:'',fixed:'',url:row.url,references:[{url:row.url,name:'CERT-In detail page',tags:[]}],source:source.name,needsComponent:true,scanStatus:'Pending'};db.advisories.push(old);count++}else{old.source=source.name;old.url=row.url;old.publishedDate=row.publishedAt||old.publishedDate;updated++}continue}
  const parsed=parseCertInDetail(detail,row),cves=cvesIn(row.title+' '+parsed.text),pdfs=[...detail.matchAll(/href=["']([^"']+\.pdf(?:\?[^"']*)?)["']/gi)].map(m=>{try{return {url:new URL(m[1],row.url).href,name:'CERT-In PDF advisory',tags:['PDF']}}catch{return null}}).filter(Boolean);
  const refs=[{url:row.url,name:'CERT-In detail page',tags:[]},...pdfs,...parsed.references].filter((x,i,a)=>x.url&&a.findIndex(y=>y.url===x.url)===i);
  const comps=parsed.components.length?parsed.components:[{name:'',product:'',vendor:'',affected:''}];
  if(parsed.components.length)db.advisories=db.advisories.filter(a=>!((a.advisoryId||a.id)===row.id&&!a.component));
  for(const cp of comps){
   const component=cp.name||'',old=db.advisories.find(a=>(a.advisoryId||a.id)===row.id&&norm(a.component||'')===norm(component));
   const rec={id:old?.id||(component?`${row.id}::${norm(component).replace(/\s+/g,'-')}`:row.id),advisoryId:row.id,cve:cves[0]||old?.cve||'',component,aliases:cp.product&&norm(cp.product)!==norm(component)?cp.product:'',severity:parsed.severity||old?.severity||'',cvss:old?.cvss??'',description:[row.title,parsed.overview,parsed.description,parsed.solution].filter(Boolean).join('\n\n'),publishedDate:parsed.published||row.publishedAt||'',affected:cp.affected||'',fixed:cp.fixed||'',url:row.url,references:refs,source:source.name,needsComponent:!component,scanStatus:old?.scanStatus||'Pending',sourceDetails:{listingUrl:source.url,pdfUrl:pdfs[0]?.url||'',softwareAffected:parsed.components.map(x=>x.name),affectedText:cp.affectedText||''}};
   if(old){Object.assign(old,rec);updated++}else{db.advisories.push(rec);count++}if(component)componentCount++;
  }
 }
 if(!rows.length&&errors.length)throw Error(errors.join(' | '));
 log.push(`${source.name}: ${dedup.size} unique entries; ${count} new; ${updated} enriched/updated; ${componentCount} components; ${failedDetails} detail failures`);
 markSource(source.id||'certin','Successful','',dedup.size);
 return count;
}
async function runAllFeeds(forceSources=false){const log=[],since=Date.now()-Math.max(1,Number(settings.lookbackDays)||30)*86400000,candidates=new Set(),candidateSources=new Map(),kevMap=new Map(),newsMap=new Map();let nvdRecords=new Map();const addCandidate=(id,source)=>{if(!id)return;candidates.add(id);const a=candidateSources.get(id)||[];if(source&&!a.includes(source))a.push(source);candidateSources.set(id,a)};let added=0,updated=0;
 setFeedRefreshPhase('Fetching CISA KEV');if(settings.useKev!==false && settings.sourceEnabled?.cisaKev!==false){try{const j=await fetchJson(URLS.kev);for(const v of j.vulnerabilities||[]){const id=String(v.cveID||'').toUpperCase(),addedAt=Date.parse(v.dateAdded||'');if(id&&(!addedAt||addedAt>=since)){kevMap.set(id,v);addCandidate(id,'CISA KEV')}}log.push('CISA KEV: '+kevMap.size+' CVEs');markSource('cisaKev','Successful','',kevMap.size)}catch(e){log.push('CISA KEV ERROR: '+e.message);markSource('cisaKev','Failed',e.message,0)}}
 setFeedRefreshPhase('Fetching CVE Program updates');if(settings.sourceEnabled?.cveProgram!==false)try{let cveProgramCount=0;const d=await fetchJson(URLS.cveDelta);for(const x of d.new||[])if(x.cveId){addCandidate(x.cveId.toUpperCase(),'CVE Program');cveProgramCount++}let last=read(path.join(DATA,'feed-state.json'),{}).lastDelta||0;const dt=Date.parse(d.fetchTime||'');if(!last||!dt||dt-last>75*60000){const dl=await fetchJson(URLS.cveDeltaLog);for(const batch of dl||[]){const t=Date.parse(batch.fetchTime||'');if(t>=Math.max(since,last-60000))for(const x of batch.new||[])if(x.cveId){addCandidate(x.cveId.toUpperCase(),'CVE Program');cveProgramCount++}}}if(dt)write(path.join(DATA,'feed-state.json'),{lastDelta:dt});log.push('CVE Program delta: '+cveProgramCount+' new/updated CVE IDs');markSource('cveProgram','Successful','',cveProgramCount)}catch(e){log.push('CVE Program ERROR: '+e.message);markSource('cveProgram','Failed',e.message,0)}
 // NVD discovery uses all result pages in the configured lookback period.
 setFeedRefreshPhase('Fetching NVD published vulnerabilities');if(settings.sourceEnabled?.nvd!==false){try{nvdRecords=await fetchNvdPublishedCandidates(since,log);for(const id of nvdRecords.keys())addCandidate(id,'NIST NVD');log.push(`NVD discovery complete: ${nvdRecords.size} CVEs with full NVD records added to candidate set`);markSource('nvd','Successful','',nvdRecords.size)}catch(e){log.push('NVD discovery ERROR: '+e.message);markSource('nvd','Failed',e.message,0)}}
 setFeedRefreshPhase('Fetching ENISA EUVD vulnerabilities');let euvdSet=new Set();if(settings.useEuvd!==false && settings.sourceEnabled?.euvd!==false){try{const data=await fetchJson(URLS.euvd+'criticalvulnerabilities');for(const id of parseEuvdIds(data)){euvdSet.add(id);addCandidate(id,'ENISA EUVD')}log.push('ENISA EUVD critical vulnerabilities: '+euvdSet.size+' CVE IDs');markSource('euvd','Successful','',euvdSet.size)}catch(e){log.push('ENISA EUVD ERROR: '+e.message);markSource('euvd','Failed',e.message,0)}}
 setFeedRefreshPhase('Fetching configured RSS feeds');for(const feed of settings.rssFeeds||[]){if(!feed.enabled)continue;try{const resp=await fetch(feed.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1','accept':'application/rss+xml, application/atom+xml, application/xml, text/xml'},signal:AbortSignal.timeout(30000)});if(!resp.ok)throw Error('HTTP '+resp.status);const xml=await resp.text(),items=feedItems(xml);let count=0;for(const it of items){if(it.date&&it.date<since)continue;const ids=cvesIn(it.title+' '+it.text);for(const id of ids){addCandidate(id,feed.name||new URL(feed.url).hostname);let a=newsMap.get(id)||[];a.push({source:feed.name||new URL(feed.url).hostname,title:it.title,url:it.link});newsMap.set(id,a);count++}}feed.lastChecked=new Date().toISOString();feed.lastStatus='Successful';feed.lastError='';feed.lastRecords=count;log.push((feed.name||feed.url)+': '+count+' CVE mentions')}catch(e){feed.lastChecked=new Date().toISOString();feed.lastStatus='Failed';feed.lastError=e.message;log.push((feed.name||feed.url)+' ERROR: '+e.message)}}

 setFeedRefreshPhase('Fetching configured custom sources');for(const source of settings.customSources||[]){if(source.enabled===false)continue;const last=Date.parse(source.lastChecked||'');if(!forceSources&&last&&Date.now()-last<(Number(source.intervalMinutes)||30)*60000)continue;try{
  if(source.type==='Website Monitoring'){const n=await runWebsiteParser(source,log);added+=n}
  else if(source.type==='API / JSON'){const data=await fetchJson(source.url);const arr=Array.isArray(data)?data:(data.advisories||data.items||data.vulnerabilities||[]);let n=0;for(const x of arr){const id=String(x.id||x.advisoryId||x.cve||'').toUpperCase();if(!id||db.advisories.some(a=>String(a.id||a.cve||'').toUpperCase()===id))continue;db.advisories.push({id,cve:cvesIn(id)[0]||'',component:x.component||'',severity:x.severity||'',cvss:x.cvss||x.cvssScore||'',description:x.title||x.description||'',affected:x.affected||x.affectedVersions||'',fixed:x.fixed||x.fixedVersion||'',url:x.url||x.link||source.url,references:x.references||[x.url||x.link||source.url],source:source.name,needsComponent:!x.component,scanStatus:'Pending'});n++}added+=n;log.push(`${source.name}: ${arr.length} records, ${n} new advisories`)}
  else if(source.type==='RSS / Atom'){const rr=await fetch(source.url,{headers:{'user-agent':'ThreatAdvisoryManagement/3.0'}});if(!rr.ok)throw Error('HTTP '+rr.status);const its=feedItems(await rr.text());let n=0;for(const it of its){if(it.date&&it.date<since)continue;const idsIn=cvesIn(it.title+' '+it.text);for(const cv of idsIn){addCandidate(cv,source.name);let ar=newsMap.get(cv)||[];ar.push({source:source.name,title:it.title,url:it.link});newsMap.set(cv,ar)} }log.push(`${source.name}: ${its.length} feed entries`)}
 source.lastChecked=new Date().toISOString();source.lastStatus='Successful';source.lastError='';
 }catch(e){source.lastChecked=new Date().toISOString();source.lastStatus='Failed';source.lastError=e.message;log.push(`${source.name} ERROR: ${e.message}`)}}

 saveSettings();
 const ids=[...candidates].filter(id=>/^CVE-\d{4}-\d{4,7}$/.test(id));let cveRecords=new Map(),fetchCveIds=[];
 for(const id of ids){
  const rows=db.advisories.filter(a=>String(a.cve||'').toUpperCase()===id);
  const changedInCveProgram=(candidateSources.get(id)||[]).includes('CVE Program');
  if(!rows.length||changedInCveProgram){fetchCveIds.push(id);continue}
  const componentRows=rows.filter(a=>a.component).map(a=>({vendor:'',product:a.component,name:a.component,affected:a.affected||'',fixed:a.fixed||''}));
  const cachedComponents=componentRows.length?componentRows:(rows.find(a=>Array.isArray(a.feedComponents)&&a.feedComponents.length)?.feedComponents||[]);
  const placeholder=rows.find(a=>!a.component);
  const lastEnriched=Date.parse(placeholder?.lastEnrichedAt||'');
  if(!cachedComponents.length&&(!lastEnriched||Date.now()-lastEnriched>7*86400000)){fetchCveIds.push(id);continue}
  const first=rows[0];
  cveRecords.set(id,{cve:id,components:cachedComponents,cvss:first.cvss??'',severity:first.severity||'',url:first.url||`https://www.cve.org/CVERecord?id=${id}`,description:first.description||'',published:first.publishedDate||'',lastModified:first.lastModifiedDate||'',references:first.references||[],source:first.source||'CVE Program'});
 }
 log.push(`CVE Program detail retrieval: ${fetchCveIds.length} new or stale records; ${ids.length-fetchCveIds.length} reused from local cache`);
 if(settings.sourceEnabled?.cveProgram!==false){for(let i=0;i<fetchCveIds.length;i+=30){const chunk=fetchCveIds.slice(i,i+30);const records=await Promise.all(chunk.map(async id=>[id,await getCveRecord(id)]));for(const [id,r] of records)if(r)cveRecords.set(id,r)}}else log.push('CVE Program detail enrichment skipped: disabled in source configuration');
 // NVD enrichment supplements missing CVE Program metrics/configurations; batches capped at 100.
 const missing=ids.filter(id=>!cveRecords.get(id)&&!nvdRecords.has(id));if(settings.sourceEnabled?.nvd!==false)log.push(`NVD enrichment: ${nvdRecords.size} full records available from paginated discovery; ${missing.length} CVE Program records have no NVD record in the selected publication window`);else log.push('NVD discovery/enrichment skipped: disabled in workbook-aligned configuration');
 let epssMap=new Map();if(settings.sourceEnabled?.epss!==false){for(const a of db.advisories){if(a.cve&&a.epss!==''&&a.epss!==undefined)epssMap.set(String(a.cve).toUpperCase(),Number(a.epss))}if(!ids.length)markSource('epss','Successful','No newly discovered CVEs; existing scores retained',epssMap.size);else{for(let i=0;i<ids.length;i+=100){try{const j=await fetchJson(URLS.epss+'?cve='+encodeURIComponent(ids.slice(i,i+100).join(',')));for(const x of j.data||[])epssMap.set(String(x.cve).toUpperCase(),Number(x.epss));markSource('epss','Successful','API lookup for newly discovered CVEs; use Refresh EPSS for full database synchronization',epssMap.size)}catch(e){log.push('EPSS LOOKUP ERROR: '+e.message);markSource('epss','Failed',e.message,0);break}}}}else markSource('epss','Disabled','Disabled in source configuration',0);
 for(const id of ids){const kev=kevMap.get(id),news=newsMap.get(id)||[],euvd=euvdSet.has(id);let r=cveRecords.get(id)||nvdRecords.get(id);const nr=nvdRecords.get(id);if(r&&nr){if((r.cvss===''||r.cvss===undefined)&&nr.cvss!=='')r.cvss=nr.cvss;if(!r.components.length&&nr.components.length)r.components=nr.components;if(!r.description)r.description=nr.description}if(!r){const existing=db.advisories.find(a=>String(a.cve||'').toUpperCase()===id);if(existing)r={cve:id,components:existing.feedComponents||[],cvss:existing.cvss,severity:existing.severity,url:existing.url,description:existing.description,published:existing.publishedDate};else if(kev)r={cve:id,components:kev.product?[{vendor:kev.vendorProject||'',product:kev.product,name:kev.product,affected:'',fixed:''}]:[],cvss:'',severity:'',url:kev.notes||('https://www.cisa.gov/known-exploited-vulnerabilities-catalog'),description:kev.shortDescription||kev.notes||'Known exploited vulnerability',published:kev.dateAdded||'',references:[{url:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',name:'CISA KEV',tags:[]}]};else continue}
 const dec=trackRecord(r,!!kev,euvd);const rec=normalizeRecord(r);rec.priority=priorityFor({...rec,kev:kev?'Yes':'No',epss:epssMap.get(id)??''});rec.exploitationSignal=exploitationSignal({...rec,kev:kev?'Yes':'No',epss:epssMap.get(id)??''});rec.priorityReason=dec.why;rec.priorityWatch=dec.watch;rec.kev=kev?'Yes':'No';rec.euvd=euvd?'Yes':'No';rec.discoverySources=[...new Set([...(candidateSources.get(id)||[]),rec.source,...news.map(x=>x.source),...(kev?['CISA KEV']:[]),...(euvd?['ENISA EUVD']:[])].filter(Boolean))];const old=db.advisories.find(a=>String(a.cve||'').toUpperCase()===id);if(old)updated++;else added++;upsertAdvisory(rec,epssMap.get(id),kev,news,rec.source)}
 db.feedLog.unshift({source:'Integrated feed refresh',time:new Date().toISOString(),added,updated,candidates:ids.length,log});db.feedLog=db.feedLog.slice(0,100);saveSettings();saveDb();let scanned=0;if(settings.autoScan!==false&&settings.autoPromote!==false)scanned=promoteAndScan();return {ok:true,candidates:ids.length,added,updated,scanned,log,completedAt:db.updatedAt}}

const server=http.createServer(async(req,res)=>{const u=new URL(req.url,`http://${req.headers.host||'localhost'}`);try{
 if(req.method==='OPTIONS'){res.writeHead(204,{'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'content-type,authorization'});return res.end()}
 if(req.method==='GET'&&u.pathname==='/auth/google')return beginGoogleLogin(req,res);
 if(req.method==='GET'&&u.pathname==='/auth/google/callback')return await completeGoogleLogin(req,res,u);
 if(u.pathname.startsWith('/api/')){
  if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0,setupTokenRequired:true});
  if(req.method==='POST'&&u.pathname==='/api/setup'){const attempt=authAttempt(req);if(!attempt.allowed)return send(res,429,{error:'Too many setup attempts. Try again later.'},{'retry-after':String(attempt.retryAfter)});const expected=String(process.env.INITIAL_ADMIN_SETUP_TOKEN||'');if(!expected)return send(res,503,{error:'Initial administrator setup is locked. Configure INITIAL_ADMIN_SETUP_TOKEN in the hosting environment first.'});const b=await body(req);if(!safeSecretEqual(b.setupToken,expected)){authFailed(attempt);return send(res,403,{error:'Invalid one-time setup token.'})}if(users.length)return send(res,409,{error:'Initial admin already exists.'});if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Enter a username and a password of at least 10 characters.'});authSucceeded(attempt);const h=hash(b.password),user={id:crypto.randomUUID(),username:String(b.username).trim(),displayName:b.displayName||'Administrator',role:'superadmin',teamIds:[],active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash};users=[user];write(USERS,users);const token=createSession(user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}
  if(req.method==='POST'&&u.pathname==='/api/login'){const attempt=authAttempt(req);if(!attempt.allowed)return send(res,429,{error:'Too many sign-in attempts. Try again later.'},{'retry-after':String(attempt.retryAfter)});const b=await body(req),user=users.find(x=>norm(x.username)===norm(b.username));if(!user||user.active===false||!verify(String(b.password||''),user)){authFailed(attempt);return send(res,401,{error:'Invalid username or password, or account disabled.'})}authSucceeded(attempt);const token=createSession(user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}
  if(req.method==='POST'&&u.pathname==='/api/sso/exchange'){const b=await body(req),code=String(b.code||''),entry=ssoExchangeCodes.get(code);ssoExchangeCodes.delete(code);if(!entry||entry.expiresAt<Date.now())return send(res,400,{error:'Google sign-in code is invalid or expired. Please try again.'});const user=users.find(x=>x.id===entry.userId&&x.active!==false);if(!user)return send(res,403,{error:'This account is no longer active.'});const token=createSession(user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}
  if(req.method==='POST'&&u.pathname==='/api/password/forgot'){if(!smtpIsConfigured())return send(res,503,{error:'Password recovery email is not configured. Contact a Super Admin.'});const b=await body(req),email=norm(b.email);if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:'Enter a valid registered email address.'});const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)return send(res,200,{ok:true,message:'If the account exists, a recovery code will be sent.'});const old=passwordResetChallenges[email];if(old&&Date.now()-Number(old.lastSentAt||0)<60000)return send(res,429,{error:'Please wait one minute before requesting another OTP.'});const otp=String(crypto.randomInt(0,1000000)).padStart(6,'0');passwordResetChallenges[email]={digest:otpDigest(email,otp),expiresAt:Date.now()+600000,attempts:0,lastSentAt:Date.now()};persistPasswordResets();try{await sendApplicationEmail(email,'Threavise password reset','Your password reset code is '+otp+'. It expires in 10 minutes. If you did not request this, ignore this email.');return send(res,200,{ok:true,message:'If the account exists, a recovery code will be sent.'})}catch(error){delete passwordResetChallenges[email];persistPasswordResets();console.error('Password reset email delivery failed:',error.message);return send(res,502,{error:'Unable to send the recovery email. Contact a Super Admin.'})}}
  if(req.method==='POST'&&u.pathname==='/api/password/reset'){const b=await body(req),email=norm(b.email),entry=passwordResetChallenges[email],otp=String(b.otp||'').trim(),password=String(b.newPassword||'');if(!entry||Number(entry.expiresAt)<Date.now())return send(res,400,{error:'Recovery code is invalid or expired. Request a new code.'});if(Number(entry.attempts)>=5){delete passwordResetChallenges[email];persistPasswordResets();return send(res,429,{error:'Too many incorrect OTP attempts. Request a new code.'})}if(!/^[0-9]{6}$/.test(otp)||!crypto.timingSafeEqual(Buffer.from(entry.digest,'hex'),Buffer.from(otpDigest(email,otp),'hex'))){entry.attempts=Number(entry.attempts||0)+1;persistPasswordResets();return send(res,400,{error:'Incorrect recovery code.'})}if(password.length<10)return send(res,400,{error:'New password must be at least 10 characters.'});const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)return send(res,400,{error:'Account is not available.'});Object.assign(user,hash(password));write(USERS,users);delete passwordResetChallenges[email];persistPasswordResets();for(const [key,uid] of sessions)if(uid===user.id){sessions.delete(key);sessionExpires.delete(key)}persistSessions();return send(res,200,{ok:true,message:'Password reset successfully. Sign in with your new password.'})}
  if(req.method==='GET'&&u.pathname==='/api/auth/config')return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),emailRecoveryEnabled:smtpIsConfigured(),sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)});
  const a=requireAuth(req,res);if(!a)return;
  if(req.method==='GET'&&u.pathname==='/api/reports/data'){
   if(!requireRole(a,res,['admin']))return;
   let snapshotWarning='';try{recordReportSnapshot()}catch(error){snapshotWarning=String(error.message||error);console.error('Reports snapshot warning:',snapshotWarning)}
   return send(res,200,{generatedAt:new Date().toISOString(),snapshotWarning,snapshots:(db.reportSnapshots||[]).slice().sort((x,y)=>String(x.date).localeCompare(String(y.date))),results:(db.results||[]).filter(row=>{const status=String(row.status||'').trim().toLowerCase(),verdict=String(row.verdict||'').trim().toLowerCase();if(status==='verified patched')return true;if(['not affected','accepted risk','false positive','n/a','closed'].includes(status))return false;return verdict==='impacted'||['open','acknowledged','in progress','patch applied','validation pending'].includes(status)}),advisories:db.advisories||[],inventory:db.inventory||[],onPremInventory:db.onPremInventory||[],products:db.products||[],teams:db.teams||[],auditLog:db.auditLog||[]});
  }
  if(req.method==='POST'&&u.pathname==='/api/logout'){sessions.delete(a.sessionKey);sessionExpires.delete(a.sessionKey);persistSessions();return send(res,200,{ok:true})}
  if(req.method==='GET'&&u.pathname==='/api/me')return send(res,200,{user:cleanUser(a.user),teams:isCrossTeamUser(a.user)?teams:teams.filter(t=>userTeamSet(a.user).has(String(t.id||'')))});
  if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view authentication settings.'});return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),googleRedirectUri:googleRedirectUri(),googleClientId:authSetting('GOOGLE_CLIENT_ID')||'',googleClientSecretSet:authSettingSaved('GOOGLE_CLIENT_SECRET'),smtpConfigured:smtpIsConfigured(),smtpHost:authSetting('SMTP_HOST')||'',smtpPort:Number(authSetting('SMTP_PORT'))||587,smtpSecure:String(authSetting('SMTP_SECURE')||'').toLowerCase()==='true',smtpUser:authSetting('SMTP_USER')||'',smtpPasswordSet:authSettingSaved('SMTP_PASS'),smtpFrom:authSetting('SMTP_FROM')||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}
  if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can send authentication test emails.'});const b=await body(req);if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(String(b.to||'')))return send(res,400,{error:'Enter a valid test recipient email.'});try{await sendApplicationEmail(String(b.to).trim(),'Threavise email test','The configured application email service is working.');return send(res,200,{ok:true,message:'Test email sent.'})}catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}
  if(req.method==='POST'&&u.pathname==='/api/admin/auth-config'){
   if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can update authentication settings.'});
   const b=await body(req);
   if(b.SMTP_PORT!==undefined&&(!Number.isInteger(Number(b.SMTP_PORT))||Number(b.SMTP_PORT)<1||Number(b.SMTP_PORT)>65535))return send(res,400,{error:'SMTP port must be between 1 and 65535.'});
   if(b.SMTP_FROM&&!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(String(b.SMTP_FROM)))return send(res,400,{error:'Enter a valid SMTP sender email.'});
   if(b.GOOGLE_ALLOWED_DOMAINS!==undefined&&String(b.GOOGLE_ALLOWED_DOMAINS).split(',').some(domain=>!/^([a-z0-9-]+\\.)*[a-z0-9-]+$/i.test(domain.trim())))return send(res,400,{error:'Enter valid comma-separated Workspace domains.'});
   if(b.GOOGLE_SSO_ENABLED==='true'){if(!(b.GOOGLE_CLIENT_ID||authSetting('GOOGLE_CLIENT_ID'))||!(b.GOOGLE_CLIENT_SECRET||authSettingSaved('GOOGLE_CLIENT_SECRET'))||!(b.GOOGLE_ALLOWED_DOMAINS||authSetting('GOOGLE_ALLOWED_DOMAINS')))return send(res,400,{error:'Client ID, Client Secret and allowed Workspace domains are required to enable SSO.'});try{const target=new URL(String(b.GOOGLE_REDIRECT_URI||authSetting('GOOGLE_REDIRECT_URI')||''));if(target.protocol!=='https:'&&!(target.protocol==='http:'&&['localhost','127.0.0.1'].includes(target.hostname)))throw Error('bad callback')}catch{return send(res,400,{error:'Google callback must use HTTPS (HTTP is allowed only for localhost).'})}}
   const values={};for(const key of ['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'])if(b[key]!==undefined)values[key]=b[key];
   for(const key of ['SMTP_PASS','GOOGLE_CLIENT_SECRET'])if(b['clear'+key]===true)values['clear'+key]=true;
   saveAuthSettings(values);return send(res,200,{ok:true,smtpConfigured:smtpIsConfigured(),googleSsoEnabled:googleSsoIsConfigured(),message:'Authentication settings saved securely.'});
  }

  /* feed-refresh-15m-default-v1 */
if(req.method==='GET'&&u.pathname==='/api/schedule'){
   if(!requireRole(a,res,['admin']))return;
   return send(res,200,{autoRefresh:!!settings.autoRefresh,refreshMinutes:Number(settings.refreshMinutes)||10,lastRun:settings.lastFeedRun||null,nextRun:settings.nextFeedRun||null});
  }
  if(req.method==='POST'&&u.pathname==='/api/schedule'){
   if(!requireRole(a,res,['admin']))return;
   const b=await body(req),mins=Number(b.refreshMinutes);
   if(!Number.isInteger(mins)||mins<15||mins>1440)return send(res,400,{error:'Refresh interval must be a whole number between 15 and 1440 minutes.'});
   settings.refreshMinutes=mins;settings.autoRefresh=!!b.autoRefresh;
function configureDailyEpssSync(){
 const dayMs=24*60*60*1000;
 const runIfDue=async()=>{
  if(settings.sourceEnabled?.epss===false)return;
  const last=Date.parse(settings.epssLastSync||'');
  const next=Date.parse(settings.epssNextSync||'');
  if((Number.isFinite(last)&&Date.now()-last<dayMs)||(Number.isFinite(next)&&Date.now()<next))return;
  if(feedRunBusy)return;
  feedRunBusy=true;
  beginFeedRefreshStatus('Automatic scheduler','Refreshing FIRST EPSS dataset');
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
  }finally{feedRunBusy=false;finishFeedRefreshStatus()}
 };
 const last=Date.parse(settings.epssLastSync||'');
 const scheduled=Date.parse(settings.epssNextSync||'');
 settings.epssNextSync=Number.isFinite(scheduled)&&scheduled>Date.now()?new Date(scheduled).toISOString():(last&&Date.now()-last<dayMs?new Date(last+dayMs).toISOString():new Date().toISOString());
 saveSettings();
 runIfDue().catch(e=>console.error('Initial daily EPSS check:',e.message));
 const timer=setInterval(()=>runIfDue().catch(e=>console.error('Daily EPSS check:',e.message)),60*1000);
 if(timer.unref)timer.unref();
}

configureDailyEpssSync();
configureAutoRefresh();
   return send(res,200,{ok:true,autoRefresh:settings.autoRefresh,refreshMinutes:settings.refreshMinutes,nextRun:settings.nextFeedRun||null});
  }
  if(req.method==='GET'&&u.pathname==='/api/certin-latest'){
   const items=db.advisories.filter(x=>String(x.source||'').toLowerCase().includes('cert-in')||String(x.source||'').toLowerCase().includes('certin')).sort((a,b)=>Date.parse(b.publishedDate||0)-Date.parse(a.publishedDate||0)).slice(0,6).map(x=>({id:x.advisoryId||x.id||x.cve,title:x.description||x.component||x.cve,date:x.publishedDate||'',url:x.url||'https://www.cert-in.org.in/'}));
   const meta=settings.sourceMeta?.certin||{};
   return send(res,200,{items,lastChecked:meta.lastChecked||null,status:meta.lastStatus||'Not run',error:meta.lastError||''});
  }
  if(req.method==='GET'&&u.pathname==='/api/config'){if(!requireRole(a,res,['admin']))return;const safe={...settings,nvdApiKey:settings.nvdApiKey?'********':''};return send(res,200,{settings:safe})}
  if(req.method==='POST'&&u.pathname==='/api/config'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(b.refreshMinutes!==undefined&&(!Number.isInteger(Number(b.refreshMinutes))||Number(b.refreshMinutes)<15||Number(b.refreshMinutes)>1440))return send(res,400,{error:'Refresh interval must be a whole number between 15 and 1440 minutes.'});for(const k of ['minCvss','lookbackDays','useKev','useEuvd','includeAllKev','autoPromote','autoScan','autoRefresh','refreshMinutes','watchMin','majorMin','newsNeeded','majorList','rssFeeds','sourceEnabled','priorityRules','notifyPriorities'])if(b[k]!==undefined)settings[k]=b[k];if(b.nvdApiKey!==undefined&&b.nvdApiKey!=='********')settings.nvdApiKey=b.nvdApiKey;settings.refreshMinutes=Number(settings.refreshMinutes)||10;settings.rssFeeds=(settings.rssFeeds||[]).filter(x=>x&&/^https?:\/\//i.test(x.url||'')).map(x=>({name:String(x.name||new URL(x.url).hostname).slice(0,80),url:x.url,enabled:x.enabled!==false}));saveSettings();configureAutoRefresh();return send(res,200,{ok:true,settings:{...settings,nvdApiKey:settings.nvdApiKey?'********':''}})}
  if(req.method==='GET'&&u.pathname==='/api/epss/status'){if(!requireRole(a,res,['admin']))return;return send(res,200,{enabled:settings.sourceEnabled?.epss!==false,autoDaily:true,intervalHours:24,nextSync:settings.epssNextSync||null,lastSync:settings.epssLastSync||null,scoreDate:settings.epssScoreDate||null,lastStatus:settings.epssLastStatus||'Not run',lastError:settings.epssLastError||'',scoresDownloaded:settings.epssScoresDownloaded||0,advisoriesUpdated:settings.epssAdvisoriesUpdated||0,resultsUpdated:settings.epssResultsUpdated||0})}
  if(req.method==='POST'&&u.pathname==='/api/epss/refresh'){ if(!requireRole(a,res,['admin','superadmin']))return; if(feedRunBusy){if(!feedRefreshStatus.running)beginFeedRefreshStatus('Another user','Refreshing EPSS dataset');return send(res,200,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.',feedStatus:feedRefreshSnapshot()})} feedRunBusy=true;beginFeedRefreshStatus(a.user,'Downloading FIRST EPSS dataset');settings.epssLastStatus='Running';settings.epssLastError='';saveSettings(); try{const result=await syncEpssScores(true);settings.epssLastStatus='Successful';settings.epssLastError='';saveSettings();feedRunBusy=false;finishFeedRefreshStatus();return send(res,200,{...result,running:false,feedStatus:feedRefreshSnapshot()})} catch(e){settings.epssLastStatus='Failed';settings.epssLastError=e.message;saveSettings();feedRunBusy=false;finishFeedRefreshStatus(e);return send(res,502,{error:e.message,lastSync:settings.epssLastSync||null,feedStatus:feedRefreshSnapshot()})} finally{if(feedRunBusy){feedRunBusy=false;finishFeedRefreshStatus()}}}
  if(req.method==='GET'&&u.pathname==='/api/feeds/status'){return send(res,200,feedRefreshSnapshot());}
  if(req.method==='POST'&&u.pathname==='/api/feeds/refresh'){ if(!requireRole(a,res,['admin','analyst','superadmin']))return;
 if(impactScanActive)return send(res,409,{error:'An impact scan is running. Retry feed refresh after it completes.'}); if(impactScanJobStatus.running)return send(res,409,{error:'An impact scan is running. Wait for it to finish before refreshing threat feeds.'});if(feedRunBusy)return send(res,202,{ok:true,running:true,alreadyRunning:true,message:'A feed refresh is already running.',feedStatus:feedRefreshSnapshot()}); feedRunBusy=true;beginFeedRefreshStatus(a.user,'Starting threat feed refresh'); setImmediate(()=>{void (async()=>{  let failure=null,result=null;  try{   setFeedRefreshPhase('Fetching CISA KEV, CVE Program, NVD, EUVD and configured feeds');   result=await runAllFeeds(true);   setFeedRefreshPhase('Updating EPSS scores');   try{result.epss=await syncEpssScores(false)}catch(e){settings.epssLastStatus='Failed';settings.epssLastError=e.message||'EPSS synchronization failed';if(!Array.isArray(result.log))result.log=[];result.log.push('EPSS synchronization warning: '+settings.epssLastError)}   settings.lastFeedRun=new Date().toISOString();   settings.nextFeedRun=settings.autoRefresh?new Date(Date.now()+Math.max(15,Number(settings.refreshMinutes)||60)*60000).toISOString():null;   feedRefreshStatus={...feedRefreshStatus,lastResult:{candidates:Number(result.candidates)||0,added:Number(result.added)||0,updated:Number(result.updated)||0,log:Array.isArray(result.log)?result.log.slice(-100):[]}};   console.log('Manual threat-feed refresh completed:',JSON.stringify(feedRefreshStatus.lastResult));  }catch(e){failure=e;console.error('Manual threat-feed refresh failed:',e.message||e)}  finally{feedRunBusy=false;finishFeedRefreshStatus(failure);try{saveSettings()}catch(saveError){console.error('Could not save feed-refresh completion state:',saveError.message)}} })()}); return send(res,202,{ok:true,running:true,started:true,message:'Threat feed refresh started in the background.',feedStatus:feedRefreshSnapshot()});}
  if(req.method==='POST'&&u.pathname==='/api/feeds/test-rss'){if(!requireRole(a,res,['admin']))return;const b=await body(req);const r=await fetch(b.url,{headers:{'user-agent':'ThreatAdvisoryImpactScanner/2.1'}});if(!r.ok)throw Error('HTTP '+r.status);const items=feedItems(await r.text());return send(res,200,{ok:true,items:items.length,examples:items.slice(0,3).map(x=>({title:x.title,link:x.link}))})}

  if(req.method==='POST'&&u.pathname==='/api/onprem-inventory'){if(!requireRole(a,res,['admin','analyst']))return;const b=await body(req);if(!b.product?.trim()||!b.component?.trim())return send(res,400,{error:'Product and component are required.'});const t=teams.find(x=>x.id===b.teamId);if(b.teamId&&!t)return send(res,400,{error:'Invalid team.'});const item={id:crypto.randomUUID(),product:String(b.product).trim(),component:String(b.component).trim(),version:String(b.version||'').trim(),usedFor:String(b.usedFor||'').trim(),environment:String(b.environment||'On-premises').trim(),owner:String(b.owner||'').trim(),teamId:b.teamId||'',scope:'onprem'};db.onPremInventory.push(item);saveDb();scan();return send(res,200,{ok:true,item})}
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/onprem-inventory/')){if(!requireRole(a,res,['admin','analyst']))return;const id=u.pathname.split('/').pop();db.onPremInventory=db.onPremInventory.filter(x=>x.id!==id);saveDb();scan();return send(res,200,{ok:true})}
  if(req.method==='POST'&&u.pathname==='/api/notification-queue/generate'){if(!requireRole(a,res,['admin','analyst']))return;const results=scan();const pending=(db.notificationQueue||[]).filter(x=>x.status==='Pending review').length;saveDb();return send(res,200,{ok:true,scanned:results.length,pending,created:(db.notificationQueue||[]).filter(x=>x.createdAt&&Date.now()-new Date(x.createdAt).getTime()<5000).length})}
  if(req.method==='GET'&&u.pathname==='/api/notification-queue'){if(!requireRole(a,res,['admin']))return;return send(res,200,{items:db.notificationQueue||[]})}
  if(req.method==='POST'&&u.pathname.startsWith('/api/notification-queue/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),item=(db.notificationQueue||[]).find(x=>x.id===id);if(!item)return send(res,404,{error:'Notification draft not found'});if(!['approve','hold','reject'].includes(b.action))return send(res,400,{error:'Invalid review action'});item.status=b.action==='approve'?'Approved - awaiting email setup':b.action==='hold'?'On hold':'Rejected';item.reviewedBy=a.user.displayName||a.user.username;item.reviewedAt=new Date().toISOString();if(b.subject!==undefined)item.subject=String(b.subject).slice(0,250);if(b.body!==undefined)item.body=String(b.body).slice(0,12000);if(b.recipients!==undefined)item.recipients=Array.isArray(b.recipients)?b.recipients.filter(x=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x)):item.recipients;saveDb();return send(res,200,{ok:true,item})}
  if(req.method==='POST'&&u.pathname==='/api/source-test'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(!b.url)return send(res,400,{error:'Source URL is required'});const rr=await fetch(b.url,{headers:{'user-agent':'Mozilla/5.0 ThreatAdvisoryManagement/3.0','accept':'application/rss+xml,application/atom+xml,application/json,text/html,*/*'}});if(!rr.ok)throw Error('HTTP '+rr.status);const ct=rr.headers.get('content-type')||'',txt=await rr.text();let found=0;if(b.type==='RSS / Atom')found=feedItems(txt).length;else if(b.type==='Website Monitoring')found=(b.parser==='certin'?certInAdvisoryRows(txt,b.listingUrl||b.url):certInAdvisoryRows(txt,b.url)).length;else{try{const j=JSON.parse(txt);found=Array.isArray(j)?j.length:(j.advisories||j.items||j.vulnerabilities||[]).length}catch{found=0}}return send(res,200,{ok:true,status:rr.status,contentType:ct,recordsFound:found})}
  if(req.method==='GET'&&u.pathname==='/api/source-catalog'){if(!requireRole(a,res,['admin']))return;return send(res,200,{sources:[{id:'certin',name:'CERT-In',type:'Website Monitoring',url:'https://www.cert-in.org.in/',listingUrl:'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST',parser:'certin',enabled:(settings.customSources||[]).some(x=>x.id==='certin')?(settings.customSources||[]).find(x=>x.id==='certin').enabled:true,intervalMinutes:30,...(settings.sourceMeta?.certin||{}),builtIn:true},{id:'cisaKev',name:'CISA Known Exploited Vulnerabilities',type:'JSON feed',url:URLS.kev,enabled:settings.sourceEnabled?.cisaKev!==false,...(settings.sourceMeta?.cisaKev||{}),builtIn:true},{id:'cveProgram',name:'CVE Program',type:'JSON API',url:'https://github.com/CVEProject/cvelistV5',enabled:settings.sourceEnabled?.cveProgram!==false,...(settings.sourceMeta?.cveProgram||{}),builtIn:true},{id:'nvd',name:'NIST NVD',type:'REST API',url:URLS.nvd,enabled:settings.sourceEnabled?.nvd!==false,...(settings.sourceMeta?.nvd||{}),builtIn:true},{id:'euvd',name:'ENISA EUVD',type:'REST API',url:URLS.euvd,enabled:settings.sourceEnabled?.euvd!==false,...(settings.sourceMeta?.euvd||{}),builtIn:true},{id:'epss',name:'FIRST EPSS',type:'REST API',url:URLS.epss,enabled:settings.sourceEnabled?.epss!==false,...(settings.sourceMeta?.epss||{}),builtIn:true},...(settings.rssFeeds||[]).map((x,i)=>({...x,id:x.id||'custom-'+i,type:'RSS / Atom',builtIn:false})),...(settings.customSources||[]).filter(x=>x.id!=='certin').map((x,i)=>({...x,id:x.id||'custom-source-'+i,builtIn:false}))]})}
  if(req.method==='POST'&&u.pathname==='/api/source-catalog'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(b.sourceEnabled){settings.sourceEnabled={...settings.sourceEnabled,...Object.fromEntries(Object.entries(b.sourceEnabled).filter(([k,v])=>['cisaKev','cveProgram','nvd','euvd','epss'].includes(k)).map(([k,v])=>[k,!!v]))};}if(b.customSources){const legacy=(settings.rssFeeds||[]).map(x=>({...x,type:'RSS / Atom',parser:'generic-rss',intervalMinutes:settings.refreshMinutes||60}));settings.customSources=[...b.customSources.filter(x=>x&&x.name&&x.url),...legacy.filter(x=>!b.customSources.some(y=>y.url===x.url))].map(x=>({...x,enabled:x.enabled!==false}));settings.rssFeeds=[];}if(b.rssFeeds)settings.rssFeeds=b.rssFeeds.filter(x=>x&&/^https?:\/\//i.test(x.url||'')).map(x=>({id:x.id||crypto.randomUUID(),name:String(x.name||new URL(x.url).hostname).slice(0,80),url:x.url,enabled:x.enabled!==false}));saveSettings();return send(res,200,{ok:true,sourceEnabled:settings.sourceEnabled})}
  if(req.method==='GET'&&u.pathname==='/api/priority-rules'){if(!requireRole(a,res,['admin']))return;return send(res,200,{priorityRules:settings.priorityRules,notifyPriorities:settings.notifyPriorities||['Critical','High']})}
  if(req.method==='POST'&&u.pathname==='/api/priority-rules'){if(!requireRole(a,res,['admin']))return;const b=await body(req),rules=b.priorityRules||settings.priorityRules||{};const threshold=Number(rules.epssThreshold??0.1);if(!Number.isFinite(threshold)||threshold<0||threshold>1)return send(res,400,{error:'EPSS threshold must be between 0 and 1 (0% to 100%).'});for(const [key,fallback] of [['critical',9],['high',7],['medium',4],['low',0.1]]){const value=Number(rules[key]?.cvss??fallback);if(!Number.isFinite(value)||value<0||value>10)return send(res,400,{error:'CVSS thresholds must be between 0 and 10.'});rules[key]={cvss:value};}rules.epssThreshold=threshold;settings.priorityRules=rules;settings.notifyPriorities=b.notifyPriorities||settings.notifyPriorities;for(const r of db.advisories){r.priority=priorityFor(r);r.exploitationSignal=exploitationSignal(r)}for(const r of db.results){r.priority=priorityFor(r);r.exploitationSignal=exploitationSignal(r)}for(const q of (db.notificationQueue||[])){const linked=db.results.find(r=>r.id===q.resultId);if(linked)q.priority=linked.priority;}saveSettings();saveDb();return send(res,200,{ok:true,updatedAdvisories:db.advisories.length,updatedResults:db.results.length})}

  if(req.method==='GET'&&u.pathname==='/api/products'){
   if(!requireAuth(req,res))return;
   return send(res,200,{products:db.products||[],teams,users:users.filter(x=>x.active!==false).map(cleanUser)});
  }
  if(req.method==='POST'&&u.pathname==='/api/products'){
   if(!requireRole(a,res,['admin']))return;
   const b=await body(req),name=String(b.name||'').trim(),team=teams.find(t=>t.id===b.teamId);
   if(!name)return send(res,400,{error:'Product name is required.'});
   if((db.products||[]).some(p=>norm(p.name)===norm(name)))return send(res,409,{error:'A product with this name already exists.'});
   if(!team)return send(res,400,{error:'Select a valid owning team.'});
   const spoc=users.find(x=>x.id===b.spocId&&x.active!==false&&(x.teamIds||[]).includes(team.id));
   if(!spoc)return send(res,400,{error:'Select an active SPOC belonging to the owning team.'});
   const product={id:crypto.randomUUID(),name,code:String(b.code||'').trim(),description:String(b.description||'').trim(),teamId:team.id,spocId:spoc.id,status:b.status||'Active',createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()};
   db.products.push(product);saveDb();return send(res,201,{ok:true,product});
  }
  if(req.method==='PUT'&&u.pathname.startsWith('/api/products/')){
   if(!requireRole(a,res,['admin']))return;
   const id=u.pathname.split('/').pop(),b=await body(req),p=(db.products||[]).find(x=>x.id===id);
   if(!p)return send(res,404,{error:'Product not found.'});
   const name=String(b.name??p.name).trim(),team=teams.find(t=>t.id===(b.teamId??p.teamId));
   if(!name||!team)return send(res,400,{error:'Product name and valid team are required.'});
   const spoc=users.find(x=>x.id===(b.spocId??p.spocId)&&x.active!==false&&(x.teamIds||[]).includes(team.id));
   if(!spoc)return send(res,400,{error:'Product SPOC must be an active member of the owning team.'});
   const previousName=p.name;
   Object.assign(p,{name,code:String((b.code??p.code)||'').trim(),description:String((b.description??p.description)||'').trim(),teamId:team.id,spocId:spoc.id,status:b.status||p.status||'Active',updatedAt:new Date().toISOString()});
   // Keep linked inventory ownership synchronized with the product master.
   for(const i of db.inventory.filter(x=>norm(x.product)===norm(previousName)))Object.assign(i,{product:p.name,teamId:p.teamId,spocId:p.spocId});
   saveDb();scan();return send(res,200,{ok:true,product:p});
  }
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/products/')){
   if(!requireRole(a,res,['admin']))return;
   const id=u.pathname.split('/').pop(),p=(db.products||[]).find(x=>x.id===id);
   if(!p)return send(res,404,{error:'Product not found.'});
   if(db.inventory.some(x=>norm(x.product)===norm(p.name)))return send(res,409,{error:'This product has inventory components. Reassign or remove those components before deleting the product.'});
   db.products=db.products.filter(x=>x.id!==id);saveDb();return send(res,200,{ok:true});
  }

  if(req.method==='POST'&&u.pathname==='/api/inventory-items'){
   if(!requireRole(a,res,['admin','analyst']))return;
   const b=await body(req),items=Array.isArray(b.items)?b.items:[b.item].filter(Boolean);
   if(!items.length||items.length>500)return send(res,400,{error:'Submit between 1 and 500 inventory components per request.'});
   const product=(db.products||[]).find(p=>p.id===b.productId&&p.status!=='Inactive');
   if(!product)return send(res,400,{error:'Select a valid active product.'});
   const team=teams.find(t=>t.id===product.teamId);
   if(!team)return send(res,400,{error:'The selected product has no valid owning team.'});
   const spoc=users.find(u=>u.id===product.spocId&&u.active!==false&&(u.teamIds||[]).includes(team.id));
   if(!spoc)return send(res,400,{error:'The product must have an active SPOC belonging to its owning team.'});
   const existing=new Set(db.inventory.filter(i=>norm(i.product)===norm(product.name)).map(i=>norm(i.component)));
   const batch=new Set();
   for(const x of items){const component=String(x.component||'').trim();if(!component)return send(res,400,{error:'Every component must have a name.'});const k=norm(component);if(existing.has(k)||batch.has(k))return send(res,409,{error:`Duplicate component "${component}" for ${product.name}.`});batch.add(k);}
   const added=items.map(x=>({id:crypto.randomUUID(),productId:product.id,product:product.name,component:String(x.component).trim(),version:String(x.version||'').trim(),usedFor:String(x.usedFor||'').trim(),environment:String(x.environment||'').trim(),teamId:team.id,spocId:spoc.id}));
   db.inventory.push(...added);const results=scan();return send(res,201,{ok:true,imported:added.length,scanned:results.length,items:added});
  }
  if(req.method==='PUT'&&u.pathname.startsWith('/api/inventory-items/')){
   if(!requireRole(a,res,['admin','analyst']))return;
   const id=u.pathname.split('/').pop(),b=await body(req),item=db.inventory.find(x=>x.id===id);
   if(!item)return send(res,404,{error:'Inventory component not found.'});
   const product=(db.products||[]).find(p=>p.id===b.productId&&p.status!=='Inactive');
   if(!product)return send(res,400,{error:'Select a valid active product.'});
   const team=teams.find(t=>t.id===product.teamId),spoc=users.find(u=>u.id===product.spocId&&u.active!==false&&(u.teamIds||[]).includes(product.teamId));
   if(!team||!spoc)return send(res,400,{error:'The product must have a valid owning team and active SPOC.'});
   const component=String(b.component||'').trim();if(!component)return send(res,400,{error:'Component name is required.'});
   if(db.inventory.some(x=>x.id!==id&&norm(x.product)===norm(product.name)&&norm(x.component)===norm(component)))return send(res,409,{error:`Duplicate component "${component}" for ${product.name}.`});
   Object.assign(item,{productId:product.id,product:product.name,component,version:String(b.version||'').trim(),usedFor:String(b.usedFor||'').trim(),environment:String(b.environment||'').trim(),teamId:team.id,spocId:spoc.id});
   const results=scan();return send(res,200,{ok:true,item,scanned:results.length});
  }
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/inventory-items/')){
   if(!requireRole(a,res,['admin','analyst']))return;
   const id=u.pathname.split('/').pop(),before=db.inventory.length;db.inventory=db.inventory.filter(x=>x.id!==id);
   if(db.inventory.length===before)return send(res,404,{error:'Inventory component not found.'});
   const results=scan();return send(res,200,{ok:true,scanned:results.length});
  }
  if(req.method==='GET'&&u.pathname==='/api/data'){return send(res,200,teamScopedDashboardData(a.user));}
  if(req.method==='GET'&&u.pathname==='/api/notifications')return send(res,200,{notifications:assignedNotifications(a.user)});
    if(req.method==='GET'&&u.pathname==='/api/admin/impact-email-settings'){if(!requireRole(a,res,['admin']))return;return send(res,200,{settings:getImpactNotificationSettings(),smtpConfigured:typeof smtpIsConfigured==='function'&&smtpIsConfigured()})}
  if(req.method==='POST'&&u.pathname==='/api/admin/impact-email-settings'){if(!requireRole(a,res,['admin']))return;const b=await body(req),cfg=getImpactNotificationSettings();if(typeof b.enabled!=='boolean')return send(res,400,{error:'Specify whether email notifications should be enabled.'});const wasEnabled=cfg.enabled;cfg.enabled=b.enabled;if(wasEnabled&&!cfg.enabled){for(const item of db.impactEmailOutbox||[])if(item.status==='Pending'){item.status='Blocked';item.lastError='Blocked because the Admin disabled email notifications.';item.updatedAt=new Date().toISOString();if(item.type==='affected'){const result=(db.results||[]).find(x=>x.id===item.resultId);if(result&&result.impactEmailEventKey===item.eventKey)result.impactEmailEventKey=''}}}db.impactNotificationSettings=cfg;saveDb();processImpactEmailOutbox().catch(()=>{});return send(res,200,{ok:true,settings:cfg,smtpConfigured:typeof smtpIsConfigured==='function'&&smtpIsConfigured()})}
  if(req.method==='POST'&&u.pathname==='/api/admin/impact-reminder'){if(!requireRole(a,res,['admin']))return;const b=await body(req),cfg=getImpactNotificationSettings(),message=String(b.message||'').trim().slice(0,2000);if(!cfg.enabled)return send(res,409,{error:'Email notifications are disabled. Enable them under Notifications & Reminders before sending a manual reminder.'});if(!message)return send(res,400,{error:'Enter a reminder message.'});if(b.userId&&b.teamId)return send(res,400,{error:'Select either one user or one team, not both.'});if(!b.userId&&!b.teamId)return send(res,400,{error:'Select a user or a team to receive the reminder.'});let targets=[];if(b.userId){const target=users.find(x=>x.id===b.userId&&x.active!==false);if(target)targets=[target]}else{if(!teams.some(x=>x.id===b.teamId))return send(res,400,{error:'Select a valid team.'});targets=users.filter(x=>x.active!==false&&(x.teamIds||[]).includes(b.teamId))}targets=targets.filter(x=>String(x.email||'').trim());if(!targets.length)return send(res,400,{error:'No active users with email addresses were found for the selected recipient.'});const subject=String(b.subject||'Reminder from Threavise').trim().slice(0,160);let queued=0;for(const target of targets)if(queueImpactEmailForUser(target,'reminder',subject,message,'reminder:'+crypto.randomUUID()+':'+target.id))queued++;saveDb();processImpactEmailOutbox().catch(()=>{});return send(res,200,{ok:true,queued,recipients:targets.length})}
  if(req.method==='GET'&&u.pathname==='/api/assignees')return send(res,200,{users:users.filter(x=>x.active!==false&&(isCrossTeamUser(a.user)||(x.teamIds||[]).some(id=>userTeamSet(a.user).has(String(id))))).map(cleanUser)});
  if(req.method==='GET'&&u.pathname==='/api/inventory-template'){const rows=[{Component:'nginx',Version:'1.24.0',UsedFor:'Web server',Environment:'Production'}];return download(res,'product-inventory-template.csv',csvBuffer(rows), 'text/csv; charset=utf-8');}
  if(req.method==='GET'&&u.pathname==='/api/export-results'){const rows=teamScopedResults(a.user).map(r=>({...r,teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',assignedUser:(users.find(x=>x.id===r.assignedTo)||{}).displayName||'',vulnerabilityDescription:r.description||'',affectedVersions:r.affected||'',fixedVersion:r.fixed||'',primaryReference:r.url||'',referenceLinks:(r.references||[]).map(x=>x.url).filter(Boolean).join('\n')}));return download(res,'threat-advisory-impact-report.csv',csvBuffer(rows), 'text/csv; charset=utf-8');}
    if(req.method==='GET'&&u.pathname==='/api/scan/status')return send(res,200,impactScanStatusSnapshot());
  if(req.method==='GET'&&u.pathname==='/api/inventory-upload/status')return send(res,200,impactScanStatusSnapshot());
  if(req.method==='POST'&&u.pathname==='/api/inventory-upload'){
   if(!requireRole(a,res,['admin','analyst']))return;
   const b=await body(req);
   const team=teams.find(t=>t.id===b.teamId);if(!team)return send(res,400,{error:'Select a valid team before uploading.'});
   if(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(team.id)))return send(res,403,{error:'You can only upload inventory for your assigned team.'});
   const productMaster=(db.products||[]).find(p=>p.id===b.productId&&p.teamId===team.id&&p.status!=='Inactive');if(!productMaster)return send(res,400,{error:'Select a valid active product belonging to the selected team.'});
   const spoc=users.find(u=>u.id===b.spocId&&u.active!==false&&(u.teamIds||[]).includes(team.id));if(!spoc)return send(res,400,{error:'Select an active SPOC who belongs to the selected team.'});
   let csvText='';try{csvText=typeof b.csv==='string'?b.csv:(b.file?Buffer.from(String(b.file),'base64').toString('utf8'):'')}catch{return send(res,400,{error:'Unable to read CSV file.'})}
   if(!csvText.trim())return send(res,400,{error:'Select a CSV file containing inventory rows.'});
   if(Buffer.byteLength(csvText,'utf8')>10*1024*1024)return send(res,413,{error:'The inventory CSV is larger than the 10 MB upload limit. Split it into smaller files.'});
   let rows;try{rows=parseCsv(csvText.replace(/^\uFEFF/,''))}catch{return send(res,400,{error:'Unable to read CSV file.'})}
   if(!rows.length)return send(res,400,{error:'The CSV does not contain any inventory rows.'});
   if(rows.length>10000)return send(res,400,{error:'The CSV contains more than 10,000 inventory rows. Split it into smaller files.'});
   const existing=new Set((db.inventory||[]).filter(item=>norm(item.product)===norm(productMaster.name)).map(item=>norm(item.component))),seen=new Set(),added=[],errors=[];
   rows.forEach((row,index)=>{const values=new Map(Object.entries(row||{}).map(([key,value])=>[String(key).trim().toLowerCase(),String(value||'').trim()]));const read=(...keys)=>{for(const key of keys){const value=values.get(key.toLowerCase());if(value!==undefined)return value}return ''};const component=read('component','component name');
    if(!component){errors.push({row:index+2,error:'Component is required'});return}
    const key=norm(component);if(existing.has(key)||seen.has(key)){errors.push({row:index+2,error:'Duplicate component for '+productMaster.name+': '+component});return}seen.add(key);
    added.push({id:crypto.randomUUID(),productId:productMaster.id,product:productMaster.name,component,version:read('version'),usedFor:read('usedfor','used for'),environment:read('environment'),owner:read('owner'),teamId:team.id,spocId:spoc.id,scope:'product'});
   });
   if(errors.length)return send(res,400,{error:'Inventory file validation failed. Correct the listed rows and upload again.',errors,validRows:added.length});
   db.inventory.push(...added);saveDb();const scanJob=queueInventoryUploadScan(added.length,productMaster.name,added.map(x=>x.component));
   return send(res,202,{ok:true,imported:added.length,scanQueued:true,jobId:scanJob.jobId,scanStatus:scanJob.status,product:productMaster.name,team:team.name,spoc:spoc.displayName});
  }
  /* bulk-inventory-async-scan-v1 */
  if(req.method==='POST'&&u.pathname==='/api/data'){if(!requireRole(a,res,['admin','analyst']))return;const b=await body(req);if(Array.isArray(b.advisories)&&isCrossTeamUser(a.user))db.advisories=b.advisories;if(Array.isArray(b.inventory)){for(const x of b.inventory){if(!x.product||!x.component||!teamValid(x.teamId))return send(res,400,{error:'Every inventory row must include Product, Component and a valid Team.'});if(x.spocId&&!users.some(u=>u.id===x.spocId&&u.active!==false&&(u.teamIds||[]).includes(x.teamId)))return send(res,400,{error:'Inventory SPOC must be an active member of the selected team.'})}if(!isCrossTeamUser(a.user)&&b.inventory.some(x=>!userTeamSet(a.user).has(String(x.teamId||''))))return send(res,403,{error:'You can only update inventory for your assigned team.'});db.inventory=isCrossTeamUser(a.user)?b.inventory:[...(db.inventory||[]).filter(x=>!userTeamSet(a.user).has(String(x.teamId||''))),...b.inventory]}if(Array.isArray(b.onPremInventory)){for(const x of b.onPremInventory){if(!x.product||!x.component||!teamValid(x.teamId))return send(res,400,{error:'Every on-premises inventory row must include Product, Component and a valid Team.'})}if(!isCrossTeamUser(a.user)&&b.onPremInventory.some(x=>!userTeamSet(a.user).has(String(x.teamId||''))))return send(res,403,{error:'You can only update on-premises inventory for your assigned team.'});db.onPremInventory=isCrossTeamUser(a.user)?b.onPremInventory:[...(db.onPremInventory||[]).filter(x=>!userTeamSet(a.user).has(String(x.teamId||''))),...b.onPremInventory]}saveDb();return send(res,200,{ok:true})}
  if(req.method==='POST'&&u.pathname==='/api/scan'){ if(!requireRole(a,res,['admin','analyst','superadmin']))return; const job=queueImpactScanJob({source:'manual'}); const completed=await waitForImpactScanJob(job.jobId); if(completed.status!=='Completed')return send(res,500,{error:completed.lastError||'Impact scan failed.',jobId:job.jobId,scanStatus:impactScanStatusSnapshot()}); return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt,jobId:job.jobId});}
  if(req.method==='POST'&&u.pathname==='/api/result'){if(!requireRole(a,res,['admin','analyst']))return;const b=await body(req),r=db.results.find(x=>x.id===b.id);if(!r||(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(r.teamId||''))))return send(res,404,{error:'Finding not found'});if(b.teamId!==undefined&&!teamValid(b.teamId))return send(res,400,{error:'Selected team does not exist'});if(b.teamId!==undefined&&!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(b.teamId)))return send(res,403,{error:'You can only update findings for your assigned team.'});if(b.status==='Verified Patched')return send(res,400,{error:'Verified Patched is assigned automatically only after inventory confirms the reported patch version.'});if(['Patch Applied','Patched','Validation Pending'].includes(b.status)){const pv=String(b.patchedVersion||'').trim();if(!pv)return send(res,400,{error:'Enter the patched version before submitting this remediation status.'});const fixed=String(r.fixed||'').trim(),simple=/^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$/;if(fixed&&simple.test(fixed)&&simple.test(pv)&&verCmp(pv,fixed)<0)return send(res,400,{error:'The reported patched version '+pv+' is below the vendor fixed version '+fixed+'.'});b.patchedVersion=pv;r.patchReportedAt=new Date().toISOString();r.patchReportedBy=a.user.username||a.user.displayName||'';r.patchVerificationStatus=fixed&&simple.test(fixed)?'Awaiting inventory confirmation':(fixed?'Manual validation required: fixed version is not directly comparable':'Vendor fixed version unavailable; manual validation required');}else if(b.patchedVersion!==undefined)b.patchedVersion=String(b.patchedVersion||'').trim();const before={status:r.status||'Open',notes:r.notes||'',patchedVersion:r.patchedVersion||'',teamId:r.teamId||'',assignedTo:r.assignedTo||''};for(const k of ['status','notes','patchedVersion','teamId','reason'])if(b[k]!==undefined)r[k]=b[k];r.updatedAt=new Date().toISOString();const changed=before.status!==(r.status||'Open')||before.notes!==(r.notes||'')||before.patchedVersion!==(r.patchedVersion||'')||before.teamId!==(r.teamId||'')||before.assignedTo!==(r.assignedTo||'')||Boolean(b.reason);if(changed){const actor=cleanUser(a.user);const event={id:crypto.randomUUID(),resultId:r.id,cve:r.cve||r.advisoryId||'',component:r.component||'',product:r.product||'',teamId:r.teamId||'',teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',assignedTo:(users.find(x=>x.id===r.assignedTo)||{}).displayName||'',status:r.status||'Open',previousStatus:before.status,comment:r.notes||'',patchedVersion:r.patchedVersion||'',inventoryVersion:r.version||'',vendorFixedVersion:r.fixed||'',patchVerificationStatus:r.patchVerificationStatus||'',reason:r.reason||'',changedBy:actor.displayName||actor.username,changedAt:r.updatedAt};db.auditLog.unshift(event);db.auditLog=db.auditLog.slice(0,5000)}/* inventory-version-auto-update-v1 */
const inventoryReportVersion=String(r.patchedVersion||'').trim();
if(['Patch Applied','Patched','Validation Pending'].includes(r.status)&&inventoryReportVersion){
 const inventoryRows=r.scope==='onprem'?(db.onPremInventory||[]):(db.inventory||[]);
 const expectedProductId=String(r.productId||'');
 const expectedComponent=norm(r.matched||r.component);
 const expectedEnvironment=norm(r.environment||'unspecified');
 const matchesInventoryIdentity=(item)=>{
  const master=(db.products||[]).find(p=>String(p.id||'')===String(item.productId||item.productMasterId||'')||norm(p.name)===norm(item.product));
  const itemProductId=String(item.productId||item.productMasterId||master?.id||'');
  const productMatches=expectedProductId?itemProductId===expectedProductId:norm(item.product)===norm(r.product);
  const componentMatches=(!!r.componentId&&String(item.componentId||'')===String(r.componentId))||norm(item.component)===expectedComponent;
  return productMatches&&componentMatches&&norm(item.environment||'unspecified')===expectedEnvironment;
 };
 let inventoryTarget=inventoryRows.find(item=>String(item.id||'')===String(r.inventoryItemId||'')&&matchesInventoryIdentity(item));
 if(!inventoryTarget){
  const inventoryCandidates=inventoryRows.filter(matchesInventoryIdentity);
  if(inventoryCandidates.length!==1)return send(res,409,{error:inventoryCandidates.length?'Multiple Product Inventory records match this product, component and environment. Please correct the inventory mapping before reporting the patch.':'The matching Product Inventory record could not be found. Refresh the Impact Results scan and try again.'});
  inventoryTarget=inventoryCandidates[0];
 }
 const previousInventoryVersion=String(inventoryTarget.version||'').trim();
 const inventoryVersionUpdateAt=new Date().toISOString();
 if(previousInventoryVersion!==inventoryReportVersion){
  inventoryTarget.versionHistory=Array.isArray(inventoryTarget.versionHistory)?inventoryTarget.versionHistory:[];
  inventoryTarget.versionHistory.push({previousVersion:previousInventoryVersion,newVersion:inventoryReportVersion,updatedAt:inventoryVersionUpdateAt,reportedBy:r.patchReportedBy||'',teamId:r.teamId||'',resultId:r.id,source:'Impact Results patch report'});
  inventoryTarget.versionHistory=inventoryTarget.versionHistory.slice(-50);
  inventoryTarget.previousVersion=previousInventoryVersion;
  inventoryTarget.version=inventoryReportVersion;
  inventoryTarget.versionUpdatedAt=inventoryVersionUpdateAt;
  inventoryTarget.versionUpdatedBy=r.patchReportedBy||'Assigned owning team';
  inventoryTarget.versionUpdatedByTeamId=r.teamId||'';
  inventoryTarget.versionUpdateSource='Impact Results patch report';
  db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];
  db.auditLog.unshift({id:crypto.randomUUID(),event:'Product Inventory version updated',action:'Version Updated',resultId:r.id,cve:r.cve||r.advisoryId||'',product:inventoryTarget.product||r.product||'',component:inventoryTarget.component||r.matched||r.component||'',environment:inventoryTarget.environment||r.environment||'unspecified',teamId:r.teamId||'',teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',previousVersion:previousInventoryVersion,newVersion:inventoryReportVersion,changedBy:r.patchReportedBy||'Assigned owning team',changedAt:inventoryVersionUpdateAt,source:'Impact Results patch report'});
  db.auditLog=db.auditLog.slice(0,5000);
 }
 r.inventoryPreviousVersion=previousInventoryVersion;
 r.inventoryVersion=inventoryReportVersion;
 r.inventoryVersionUpdatedAt=inventoryTarget.versionUpdatedAt||inventoryVersionUpdateAt;
}
r.remediationUpdatedBy=String((typeof a!=='undefined'&&a&&a.user&&(a.user.displayName||a.user.username||a.user.email||a.user.id))||'Authenticated application user');r.remediationUpdatedById=String((typeof a!=='undefined'&&a&&a.user&&a.user.id)||'');r.remediationUpdatedAt=new Date().toISOString();r.patchReportedBy=r.patchReportedBy||r.remediationUpdatedBy;for(const event of db.auditLog||[])if(event.resultId===r.id&&event.event==='Product Inventory version updated'&&event.changedBy==='Assigned owning team')event.changedBy=r.remediationUpdatedBy;const remediationLastStatusEvent=(db.auditLog||[]).filter(x=>x.resultId===r.id&&x.status).sort((x,y)=>Date.parse(y.changedAt||0)-Date.parse(x.changedAt||0))[0],remediationPriorStatus=remediationLastStatusEvent?.status||'Open';if(remediationPriorStatus!==String(r.status||'')){const remediationEventName=r.status==='Acknowledged'?'Acknowledged':r.status==='Verified Patched'?'Patch verified':remediationPriorStatus==='Verified Patched'&&r.status==='Open'?'Finding reopened':'Status updated';appendRemediationAudit(r,remediationEventName,{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:r.status==='Acknowledged'?'The assigned owner acknowledged the finding.':''});if(r.status==='Acknowledged')r.acknowledgedAt=r.remediationUpdatedAt;if(['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(r.status||''))&&!['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(remediationPriorStatus||'')))appendRemediationAudit(r,'Finding closed',{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:r.status==='Verified Patched'?'The latest inventory/CVE verification confirmed the patch.':'The finding moved to a terminal remediation status.'});if(['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(remediationPriorStatus||''))&&!['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(r.status||''))&&!(remediationPriorStatus==='Verified Patched'&&r.status==='Open'))appendRemediationAudit(r,'Finding reopened',{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:'The finding was moved from a terminal state back into active remediation.'});}const remediationLastPatchEvent=(db.auditLog||[]).filter(x=>x.resultId===r.id&&x.event==='Patch details submitted').sort((x,y)=>Date.parse(y.changedAt||0)-Date.parse(x.changedAt||0))[0];if((r.patchedVersion&&String(remediationLastPatchEvent?.patchedVersion||'')!==String(r.patchedVersion))||(r.status==='Patch Applied'&&remediationPriorStatus!=='Patch Applied'))appendRemediationAudit(r,'Patch details submitted',{patchedVersion:r.patchedVersion||'',previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:'The owning team submitted remediation details.'});const remediationLastNoteEvent=(db.auditLog||[]).find(x=>x.resultId===r.id&&x.event==='Remediation update saved');if(r.notes&&remediationLastNoteEvent?.comment!==r.notes)appendRemediationAudit(r,'Remediation update saved',{status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes});saveDb();const persisted=read(DB,null);if(!persisted||!Array.isArray(persisted.results)||!persisted.results.some(x=>x.id===r.id&&x.status===r.status&&x.notes===r.notes&&x.patchedVersion===r.patchedVersion))return send(res,500,{error:'Remediation update could not be confirmed on disk. Please retry.'});return send(res,200,{ok:true,updatedAt:db.updatedAt,result:{...r}})}
  if(req.method==='GET'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const visible=a.user.role==='superadmin'?users:users.filter(x=>!['admin','superadmin'].includes(x.role)||x.id===a.user.id);return send(res,200,{users:visible.map(cleanUser),teams})}
  if(req.method==='POST'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const b=await body(req),allowed=a.user.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer'];if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Username and password (minimum 10 characters) are required.'});if(users.some(x=>norm(x.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(!allowed.includes(b.role))return send(res,403,{error:'Only a Super Admin can create Admin or Super Admin accounts.'});if(b.email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.email))return send(res,400,{error:'Enter a valid email address.'});if(b.email&&users.some(x=>norm(x.email)===norm(b.email)))return send(res,409,{error:'Email address is already assigned to another user.'});const teamIds=b.teamIds||[];if(teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});const h=hash(b.password),nu={id:crypto.randomUUID(),username:String(b.username).trim(),displayName:b.displayName||b.username,email:String(b.email||'').trim(),role:b.role,teamIds,isSpoc:!!b.isSpoc,active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash};users.push(nu);write(USERS,users);return send(res,200,{ok:true,user:cleanUser(nu)})}
  if(req.method==='PUT'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),x=users.find(x=>x.id===id);if(!x)return send(res,404,{error:'User not found'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(x.role))return send(res,403,{error:'Only a Super Admin can modify Admin or Super Admin accounts.'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(b.role))return send(res,403,{error:'Only a Super Admin can assign Admin or Super Admin roles.'});if(id===a.user.id&&b.active===false)return send(res,400,{error:'You cannot disable your own account.'});if(x.role==='superadmin'&&a.user.role==='superadmin'&&((b.role&&b.role!=='superadmin')||b.active===false)&&users.filter(u=>u.role==='superadmin'&&u.active!==false).length<=1)return send(res,409,{error:'At least one active Super Admin must remain.'});if(b.username&&users.some(y=>y.id!==id&&norm(y.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(b.email&&users.some(y=>y.id!==id&&norm(y.email)===norm(b.email)))return send(res,409,{error:'Email address is already assigned to another user.'});if(b.role&&!['superadmin','admin','analyst','viewer'].includes(b.role))return send(res,400,{error:'Invalid role.'});if(b.teamIds&&b.teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});for(const k of ['username','displayName','email','role','teamIds','active','isSpoc'])if(b[k]!==undefined)x[k]=b[k];if(b.password){if(String(b.password).length<10)return send(res,400,{error:'Password must be at least 10 characters.'});Object.assign(x,hash(b.password))}write(USERS,users);return send(res,200,{ok:true,user:cleanUser(x)})}
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),target=users.find(x=>x.id===id);if(!target)return send(res,404,{error:'User not found'});if(id===a.user.id)return send(res,400,{error:'You cannot remove your own account.'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(target.role))return send(res,403,{error:'Only a Super Admin can remove Admin or Super Admin accounts.'});if(target.role==='superadmin'&&users.filter(x=>x.role==='superadmin'&&x.active!==false).length<=1)return send(res,409,{error:'At least one active Super Admin must remain.'});users=users.filter(x=>x.id!==id);write(USERS,users);for(const [key,uid] of sessions)if(uid===id){sessions.delete(key);sessionExpires.delete(key)}persistSessions();return send(res,200,{ok:true})}
  if(req.method==='GET'&&u.pathname==='/api/teams'){return send(res,200,{teams:isCrossTeamUser(a.user)?teams:teams.filter(t=>userTeamSet(a.user).has(String(t.id||'')))});}
  if(req.method==='POST'&&u.pathname==='/api/teams'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(!b.name?.trim())return send(res,400,{error:'Team name is required.'});if(teams.some(t=>norm(t.name)===norm(b.name)))return send(res,409,{error:'Team already exists.'});const t={id:crypto.randomUUID(),name:b.name.trim(),description:b.description||'',createdAt:new Date().toISOString()};teams.push(t);write(TEAMS,teams);return send(res,200,{ok:true,team:t})}
  if(req.method==='PUT'&&u.pathname.startsWith('/api/teams/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),t=teams.find(x=>x.id===id);if(!t)return send(res,404,{error:'Team not found'});if(b.name)t.name=b.name.trim();if(b.description!==undefined)t.description=b.description;write(TEAMS,teams);return send(res,200,{ok:true})}
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/teams/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop();teams=teams.filter(t=>t.id!==id);write(TEAMS,teams);users.forEach(x=>x.teamIds=(x.teamIds||[]).filter(t=>t!==id));write(USERS,users);db.results.forEach(x=>{if(x.teamId===id)x.teamId=''});saveDb();return send(res,200,{ok:true})}
  if(req.method==='POST'&&['/api/feeds/kev','/api/feeds/cve-delta','/api/feeds/epss'].includes(u.pathname)){if(!requireRole(a,res,['admin','analyst']))return;const result=await runAllFeeds(true);return send(res,200,result)}
  return send(res,404,{error:'API route not found'});
 }
 const file=u.pathname==='/'?path.join(PUBLIC,'index.html'):path.join(PUBLIC,path.normalize(u.pathname).replace(/^[/\\]+/,''));if(!file.startsWith(PUBLIC))return send(res,403,{error:'Forbidden'});fs.readFile(file,(e,d)=>{if(e){res.writeHead(404);res.end('Not found')}else{res.writeHead(200,{'content-type':mime[path.extname(file)]||'application/octet-stream'});res.end(d)}})
 }catch(e){send(res,500,{error:e.message||'Unexpected error'})}});
function configureAutoRefresh(){if(feedTimer)clearInterval(feedTimer);feedTimer=null;settings.nextFeedRun=settings.autoRefresh?new Date(Date.now()+Math.max(15,Number(settings.refreshMinutes)||15)*60000).toISOString():null;saveSettings();if(settings.autoRefresh){feedTimer=setInterval(async()=>{if(feedRunBusy||impactScanJobStatus.running)return;if(impactScanActive){feedTimer=setTimeout(configureAutoRefresh,60000);return}feedRunBusy=true;beginFeedRefreshStatus('Automatic scheduler','Refreshing enabled threat sources');try{await runAllFeeds();setFeedRefreshPhase('Synchronizing EPSS scores');try{await syncEpssScores(false)}catch(e){settings.epssLastStatus='Failed';settings.epssLastError=e.message;saveSettings();console.error('Scheduled EPSS synchronization:',e.message)}settings.lastFeedRun=new Date().toISOString();settings.nextFeedRun=new Date(Date.now()+Math.max(15,Number(settings.refreshMinutes)||15)*60000).toISOString();saveSettings()}catch(e){console.error('Scheduled feed refresh:',e.message)}finally{settings.nextFeedRun=new Date(Date.now()+Math.max(15,Number(settings.refreshMinutes)||15)*60000).toISOString();saveSettings();feedRunBusy=false;finishFeedRefreshStatus()}},Math.max(15,Number(settings.refreshMinutes)||15)*60000);if(feedTimer.unref)feedTimer.unref()}}
configureAutoRefresh();
configureDailyReportSnapshots();
/* threavise-coordinated-scan-debounce-v1 */
let impactScanActive=false,impactScanScheduled=false,impactScanPending=false,impactScanTimer=null,impactScanWaiters=[];
const restoredImpactScanJob=settings.impactScanJobStatus&&typeof settings.impactScanJobStatus==='object'?settings.impactScanJobStatus:null;
function recoveredComponents(job){const current=job?.components,pending=job?.pendingComponents;if(pending===undefined)return current===undefined?null:current;if(current===null||pending===null)return null;return [...new Set([...(current||[]),...(pending||[])])]}
let impactScanJobStatus=restoredImpactScanJob?{...restoredImpactScanJob,status:['Queued','Running'].includes(restoredImpactScanJob.status)?'Queued':restoredImpactScanJob.status,queued:['Queued','Running'].includes(restoredImpactScanJob.status),running:false,components:recoveredComponents(restoredImpactScanJob),pendingComponents:undefined,pendingDueAt:null,waitingForFeeds:false,dueAt:restoredImpactScanJob.pendingDueAt||restoredImpactScanJob.dueAt||new Date().toISOString(),progress:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.progress)||0,scanned:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.scanned)||0,lastError:['Queued','Running'].includes(restoredImpactScanJob.status)?'Resuming an interrupted impact scan.':''}:{jobId:null,status:'Idle',queued:false,running:false,progress:0,scanned:0,total:0,matches:0,components:null,pendingComponents:undefined,pendingDueAt:null,dueAt:null,waitingForFeeds:false,source:'',imported:0,product:'',startedAt:null,lastCompletedAt:null,lastError:''};
function impactScanStatusSnapshot(){return {...impactScanJobStatus}}
function persistImpactScanStatus(){settings.impactScanJobStatus=impactScanStatusSnapshot();try{saveSettings()}catch(error){console.error('Could not persist impact scan status:',error.message)}}
function updateImpactScanProgress(scanned,total,matches){if(!impactScanActive)return;impactScanJobStatus={...impactScanJobStatus,scanned:Number(scanned)||0,total:Number(total)||0,matches:Number(matches)||0,progress:total?Math.min(99,Math.floor(Number(scanned||0)/Number(total)*100)):0}}
function normalizeImpactScanComponents(value){return Array.isArray(value)&&value.length?[...new Set(value.map(norm).filter(Boolean))]:null}
function mergeImpactScanComponents(current,incoming){if(current===null||incoming===null)return null;return [...new Set([...(current||[]),...(incoming||[])])]}
function settleImpactScanWaiters(error){const waiters=impactScanWaiters.splice(0);for(const waiter of waiters){if(error)waiter.reject(error);else waiter.resolve(impactScanStatusSnapshot())}}
function waitForImpactScanJob(jobId){if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Completed')return Promise.resolve(impactScanStatusSnapshot());if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Failed')return Promise.resolve(impactScanStatusSnapshot());return new Promise((resolve,reject)=>impactScanWaiters.push({jobId,resolve,reject}))}
function queueInventoryUploadScan(imported,productName,components){const testDelay=process.env.TREAVISE_SCAN_TEST_MODE==='1'?25:300000;return queueImpactScanJob({source:'inventory-upload',imported,product:productName,components:normalizeImpactScanComponents(components),debounceMs:testDelay})}
function queueImpactScanJob(meta={}){
 const components=Object.prototype.hasOwnProperty.call(meta,'components')?normalizeImpactScanComponents(meta.components):null,dueAt=new Date(Date.now()+Math.max(0,Number(meta.debounceMs)||0)).toISOString();
 if(impactScanActive){impactScanPending=true;const pendingComponents=mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components);impactScanJobStatus={...impactScanJobStatus,queued:true,pendingComponents,pendingDueAt:dueAt,pendingImported:(Number(impactScanJobStatus.pendingImported)||0)+(Number(meta.imported)||0),pendingProduct:String(meta.product||impactScanJobStatus.pendingProduct||'')};persistImpactScanStatus();return impactScanStatusSnapshot()}
 if(impactScanScheduled||impactScanJobStatus.status==='Queued'){impactScanJobStatus={...impactScanJobStatus,...meta,components:mergeImpactScanComponents(impactScanJobStatus.components,components),dueAt,queued:true,running:false,waitingForFeeds:false,lastError:''};persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot()}
 impactScanPending=false;impactScanJobStatus={...impactScanJobStatus,...meta,jobId:crypto.randomUUID(),status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0,components,pendingComponents:undefined,pendingDueAt:null,dueAt,waitingForFeeds:false,source:meta.source||'manual',imported:Number(meta.imported)||0,product:String(meta.product||''),startedAt:null,lastError:''};persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot();
}
function scheduleImpactScanJob(){if(impactScanActive||impactScanJobStatus.status!=='Queued')return;if(impactScanTimer){clearTimeout(impactScanTimer);impactScanTimer=null}impactScanScheduled=false;if(feedRunBusy){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true};persistImpactScanStatus();return}const due=Date.parse(impactScanJobStatus.dueAt||'')||Date.now(),delay=Math.max(0,due-Date.now());impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:false,queued:true};impactScanScheduled=true;persistImpactScanStatus();impactScanTimer=setTimeout(()=>{impactScanTimer=null;impactScanScheduled=false;if(feedRunBusy){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true};persistImpactScanStatus();return}void runImpactScanJob()},delay);if(impactScanTimer&&typeof impactScanTimer.unref==='function')impactScanTimer.unref()}
async function runImpactScanJob(){if(impactScanActive||feedRunBusy||impactScanJobStatus.status!=='Queued')return;impactScanActive=true;impactScanScheduled=false;impactScanJobStatus={...impactScanJobStatus,status:'Running',queued:false,running:true,waitingForFeeds:false,progress:0,scanned:0,total:0,matches:0,startedAt:new Date().toISOString(),lastError:''};persistImpactScanStatus();try{let passes=0;while(true){impactScanPending=false;const components=impactScanJobStatus.components;impactScanJobStatus={...impactScanJobStatus,queued:false,running:true,progress:0,scanned:0,total:0,matches:0};persistImpactScanStatus();await scan(components?{components}:{});if(!impactScanPending)break;passes++;if(passes>=8)throw new Error('Inventory is changing repeatedly. Wait for uploads to finish and run the scan again.');impactScanJobStatus={...impactScanJobStatus,components:impactScanJobStatus.pendingComponents,pendingComponents:undefined,dueAt:impactScanJobStatus.pendingDueAt||new Date().toISOString(),pendingDueAt:null,imported:Number(impactScanJobStatus.pendingImported)||impactScanJobStatus.imported,product:String(impactScanJobStatus.pendingProduct||impactScanJobStatus.product),pendingImported:0,pendingProduct:'',status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0};persistImpactScanStatus();break}if(!impactScanPending){impactScanJobStatus={...impactScanJobStatus,status:'Completed',queued:false,running:false,waitingForFeeds:false,progress:100,lastCompletedAt:new Date().toISOString(),dueAt:null,lastError:''};persistImpactScanStatus();settleImpactScanWaiters(null)}}catch(error){impactScanJobStatus={...impactScanJobStatus,status:'Failed',queued:false,running:false,waitingForFeeds:false,lastError:String(error&&error.message||error||'Impact scan failed.'),lastCompletedAt:new Date().toISOString(),dueAt:null};persistImpactScanStatus();settleImpactScanWaiters(new Error(impactScanJobStatus.lastError))}finally{impactScanActive=false;if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()}}
/* threavise-coordinated-scan-debounce-v1 */
server.listen(PORT,'0.0.0.0',()=>{console.log(`Threat Advisory Impact Scanner listening on ${HOST}:${PORT}`);if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()});

/* hybrid-auth-superadmin-v1 */

/* auth-settings-console-backend-v2 */

/* impact-email-notifications-v1 */

/* remediation-audit-trail-auto-events-v1 */

/* remediation-audit-trail-route-v1 */

/* remediation-lifecycle-close-events-v1 */

/* team-scoped-data-access-v1 */

/* reports-data-and-daily-snapshots-v1 */
