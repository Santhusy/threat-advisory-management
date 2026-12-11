const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const { send: sendHttp, body, download } = require('./http/http-utils');
const { hash, setPassword, verify, safeSecretEqual } = require('./auth/passwords');
const { cleanUser, cleanAuthenticatedUser } = require('./auth/user-serializer');
const { readCookie } = require('./auth/cookies');
const { norm, verCmp, assess } = require('./domain/versioning');
const { csvEscape, csvBuffer, parseCsv } = require('./http/csv');
const { cleanXml, feedItems, cvesIn, severity, rangesV5, parseCve5, parseNvdItem, parseEuvdIds, normalizeRecord } = require('./integrations/advisory-parsers');
const { handleAuthenticationRoute } = require('./routes/authentication');
const { handleReportsRoute } = require('./routes/reports');
const { handleAdvisoryRoute } = require('./routes/advisory');
const { handleInventoryTemplateRoute, handleInventoryStatusRoutes, buildInventoryImpactRefreshPayload } = require('./routes/inventory');
const { createRemediationAudit, handleRemediationNotificationRoutes } = require('./routes/remediation');
const { createTeamAccessService } = require('./services/team-access');
const { createAdvisoryRules } = require('./services/advisory-rules');
const { createImpactScanner } = require('./services/impact-scanner');
const { groupImpactEmailOutboxItems, summarizeAffectedEmailBatch } = require('./services/impact-email-batching');
const { baselineExistingImpactFindings, getImpactBaselineStatus } = require('./services/impact-email-baseline');
const { createImpactScanScheduler } = require('./services/impact-scan-scheduler');
const { createInventoryImpactWorker } = require('./services/inventory-impact-worker');
const { archiveInventoryFindings } = require('./services/inventory-removal');
const { createReportingService } = require('./services/reporting');
const { normalizeDashboardResults } = require('./services/dashboard-normalization');
const { summarizeComponentRemediation } = require('./services/component-remediation-summary');
const { prioritizeCriticalCveAssignments } = require('./services/critical-cve-assignment-priority');
const { prioritizeComponentRemediation, componentTrackKey } = require('./services/component-remediation-queue');
const { assignComponentRemediationCycles } = require('./services/component-remediation-cycles');
const { createFeedIngestionService } = require('./services/feed-ingestion');
const { createFeedRefreshScheduler } = require('./services/feed-refresh-scheduler');
const { handleFeedRoutes } = require('./routes/feeds');
const { handleSbomRoutes } = require('./routes/sbom');
const { handleCriticalAdvisoryRoutes, discoverCriticalCases } = require('./routes/critical-advisories');
const { queueCriticalAdvisoryReminders } = require('./services/critical-advisory-reminders');
const { resolvePublicDirectory } = require('./http/public-directory');
const { createPostgresStateStore } = require('./storage/postgres-state-store');
const PORT=Number(process.env.PORT||3000),HOST=process.env.HOST||'0.0.0.0',ROOT=path.resolve(__dirname,'..'),PUBLIC=resolvePublicDirectory(ROOT,__dirname),DATA=process.env.DATA_DIR||path.join(ROOT,'data');
fs.mkdirSync(DATA,{recursive:true});
const DB=path.join(DATA,'workspace.json'),USERS=path.join(DATA,'users.json'),TEAMS=path.join(DATA,'teams.json'),SETTINGS=path.join(DATA,'settings.json');
const SESSION_FILE=path.join(DATA,'sessions.json'),RESET_FILE=path.join(DATA,'password-reset-challenges.json'),APP_SECRET_FILE=path.join(DATA,'app-secret.key'),AUTH_SETTINGS_FILE=path.join(DATA,'auth-settings.json');
const STATE_DOCUMENT_FILES=new Map([[path.resolve(DB),'workspace'],[path.resolve(USERS),'users'],[path.resolve(TEAMS),'teams'],[path.resolve(SETTINGS),'settings'],[path.resolve(SESSION_FILE),'sessions'],[path.resolve(RESET_FILE),'password_reset_challenges'],[path.resolve(AUTH_SETTINGS_FILE),'auth_settings']]);
const postgresStateStore=createPostgresStateStore({connectionString:process.env.DATABASE_URL});
const sessions=new Map();
const loginAttempts=new Map();
function authAttempt(req){const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',')[0].trim();const now=Date.now();let state=loginAttempts.get(ip);if(!state||now-state.startedAt>15*60*1000)state={count:0,startedAt:now};if(state.count>=10)return {allowed:false,retryAfter:Math.max(1,Math.ceil((15*60*1000-(now-state.startedAt))/1000))};return {allowed:true,ip,state}}
function authFailed(attempt){attempt.state.count++;loginAttempts.set(attempt.ip,attempt.state)}
function authSucceeded(attempt){loginAttempts.delete(attempt.ip)}
const read=(f,d)=>{
 const stateKey=STATE_DOCUMENT_FILES.get(path.resolve(f));
 if(stateKey&&postgresStateStore.enabled&&postgresStateStore.isInitialized()&&postgresStateStore.has(stateKey))return postgresStateStore.get(stateKey,d);
 try{return JSON.parse(fs.readFileSync(f,'utf8'))}catch{return d}
};
const write=(f,v)=>{
 const stateKey=STATE_DOCUMENT_FILES.get(path.resolve(f));
 if(stateKey&&postgresStateStore.enabled&&postgresStateStore.isInitialized()){postgresStateStore.set(stateKey,v);return}
 fs.writeFileSync(f,JSON.stringify(v,null,2));
};
function send(res,status,payload,headers){
 if(!postgresStateStore.enabled||!postgresStateStore.isInitialized()||!postgresStateStore.hasPendingWrites())return sendHttp(res,status,payload,headers);
 postgresStateStore.flush().then(()=>{
  if(!res.headersSent&&!res.destroyed)sendHttp(res,status,payload,headers);
 }).catch(error=>{
  console.error('PostgreSQL persistence failed; API response was not confirmed:',error.message);
  if(!res.headersSent&&!res.destroyed)sendHttp(res,503,{error:'Database persistence is temporarily unavailable. Please retry.'});
  else if(!res.destroyed)res.destroy();
 });
 // The response is scheduled behind the persistence flush. Tell the route
 // dispatcher this request is handled so it cannot fall through to the API 404.
 return true;
}
const SESSION_TTL_MS=Math.max(1,Math.min(90,Number(process.env.SESSION_TTL_DAYS)||14))*86400000;
const SESSION_IDLE_TIMEOUT_MS=Math.max(1000,Number(process.env.SESSION_IDLE_TIMEOUT_MS)||5*60*1000);
const SESSION_ACTIVITY_GRACE_MS=Math.max(0,Number(process.env.SESSION_ACTIVITY_GRACE_MS)||10000);
const sessionExpires=new Map();
const sessionLastActivity=new Map();
for(const rec of read(SESSION_FILE,[])){
 if(rec&&rec.key&&rec.userId&&Number(rec.expiresAt)>Date.now()){
  const lastActivityAt=Number(rec.lastActivityAt)||Date.now();
  sessions.set(rec.key,rec.userId);
  sessionExpires.set(rec.key,Number(rec.expiresAt));
  sessionLastActivity.set(rec.key,lastActivityAt);
 }
}
function sessionKey(token){return crypto.createHash('sha256').update(String(token||'')).digest('hex')}
function persistSessions(){if(postgresStateStore.enabled&&postgresStateStore.isInitialized())return;write(SESSION_FILE,[...sessions].map(([key,userId])=>({key,userId,expiresAt:sessionExpires.get(key)||0,lastActivityAt:sessionLastActivity.get(key)||Date.now()})))}
async function createSession(userId){const token=crypto.randomBytes(32).toString('hex'),key=sessionKey(token),now=Date.now(),expiresAt=now+SESSION_TTL_MS;sessions.set(key,userId);sessionExpires.set(key,expiresAt);sessionLastActivity.set(key,now);persistSessions();if(postgresStateStore.enabled&&postgresStateStore.isInitialized())await postgresStateStore.upsertSession(key,userId,expiresAt,now);return token}
async function revokeSession(key){sessions.delete(key);sessionExpires.delete(key);sessionLastActivity.delete(key);persistSessions();if(postgresStateStore.enabled&&postgresStateStore.isInitialized())await postgresStateStore.deleteSession(key)}
async function revokeSessionsForUser(userId){for(const [key,uid] of sessions)if(uid===userId){sessions.delete(key);sessionExpires.delete(key);sessionLastActivity.delete(key)}persistSessions();if(postgresStateStore.enabled&&postgresStateStore.isInitialized())await postgresStateStore.deleteSessionsForUser(userId)}
async function refreshSessionActivity(key,userId){const now=Date.now(),expiresAt=Number(sessionExpires.get(key)||0);if(!expiresAt||expiresAt<=now)return false;sessionLastActivity.set(key,now);persistSessions();if(postgresStateStore.enabled&&postgresStateStore.isInitialized())await postgresStateStore.upsertSession(key,userId,expiresAt,now);return true}
let appSecret;try{appSecret=fs.readFileSync(APP_SECRET_FILE)}catch{appSecret=crypto.randomBytes(32);fs.writeFileSync(APP_SECRET_FILE,appSecret,{mode:0o600})}
let passwordResetChallenges=read(RESET_FILE,{});
function persistPasswordResets(){write(RESET_FILE,passwordResetChallenges)}
function otpDigest(email,otp){return crypto.createHmac('sha256',appSecret).update(norm(email)+'|'+String(otp)).digest('hex')}
const oauthStates=new Map(),ssoExchangeCodes=new Map();
let authSettings=read(AUTH_SETTINGS_FILE,{});
function authSettingsKey(){return crypto.createHash('sha256').update(appSecret).digest()}
function encryptAuthSetting(value){const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv('aes-256-gcm',authSettingsKey(),iv),data=Buffer.concat([cipher.update(String(value),'utf8'),cipher.final()]);return {iv:iv.toString('base64'),tag:cipher.getAuthTag().toString('base64'),data:data.toString('base64')}}
function decryptAuthSetting(key){try{const item=authSettings[key];if(!item)return '';const decipher=crypto.createDecipheriv('aes-256-gcm',authSettingsKey(),Buffer.from(item.iv,'base64'));decipher.setAuthTag(Buffer.from(item.tag,'base64'));return Buffer.concat([decipher.update(Buffer.from(item.data,'base64')),decipher.final()]).toString('utf8')}catch{return ''}}
function authSetting(key){if(Object.prototype.hasOwnProperty.call(authSettings,key))return decryptAuthSetting(key);const env=process.env[key];return env===undefined?'':String(env)}
function authSettingSaved(key){return !!authSetting(key)}
function saveAuthSettings(values){const keys=['SMTP_HOST','SMTP_PORT','SMTP_SECURE','SMTP_USER','SMTP_PASS','SMTP_FROM','GOOGLE_SSO_ENABLED','GOOGLE_CLIENT_ID','GOOGLE_CLIENT_SECRET','GOOGLE_REDIRECT_URI','GOOGLE_ALLOWED_DOMAINS'];for(const key of keys){if(values[key]!==undefined&&String(values[key])!=='')authSettings[key]=encryptAuthSetting(values[key]);if(values['clear'+key]===true)delete authSettings[key]}write(AUTH_SETTINGS_FILE,authSettings)}
function smtpIsConfigured(){return !!(authSetting('SMTP_HOST')&&authSetting('SMTP_FROM'))}
async function sendApplicationEmail(to,subject,text,mailOptions={}){if(!smtpIsConfigured())throw Error('SMTP host and sender email must be configured.');const nodemailer=require('nodemailer'),port=Number(authSetting('SMTP_PORT'))||587,options={host:authSetting('SMTP_HOST'),port,secure:String(authSetting('SMTP_SECURE')||'').toLowerCase()==='true'||port===465};if(authSetting('SMTP_USER'))options.auth={user:authSetting('SMTP_USER'),pass:authSetting('SMTP_PASS')||''};return nodemailer.createTransport(options).sendMail({from:mailOptions.from||authSetting('SMTP_FROM'),to,bcc:Array.isArray(mailOptions.bcc)?mailOptions.bcc:undefined,subject,text})}
function allowedGoogleDomains(){return String(authSetting('GOOGLE_ALLOWED_DOMAINS')||'').split(',').map(value=>value.trim().toLowerCase()).filter(Boolean)}
function googleRedirectUri(){let base=String(process.env.PUBLIC_BASE_URL||'');while(base.endsWith('/'))base=base.slice(0,-1);return String(authSetting('GOOGLE_REDIRECT_URI')||(base+'/auth/google/callback')).trim()}
function googleSsoIsConfigured(){try{const target=new URL(googleRedirectUri()),localhost=target.protocol==='http:'&&['localhost','127.0.0.1'].includes(target.hostname),enabled=authSetting('GOOGLE_SSO_ENABLED');return (enabled==='true'||(!enabled&&!!authSetting('GOOGLE_CLIENT_ID')))&&!!(authSetting('GOOGLE_CLIENT_ID')&&authSetting('GOOGLE_CLIENT_SECRET')&&(target.protocol==='https:'||localhost)&&allowedGoogleDomains().length)}catch{return false}}

async function beginGoogleLogin(req,res){if(!googleSsoIsConfigured())return send(res,503,{error:'Google SSO is not configured. Ask a Super Admin to configure it.'});const {OAuth2Client}=require('google-auth-library'),state=crypto.randomBytes(32).toString('hex'),client=new OAuth2Client(authSetting('GOOGLE_CLIENT_ID'),authSetting('GOOGLE_CLIENT_SECRET'),googleRedirectUri());const returnTo='/';oauthStates.set(state,{expiresAt:Date.now()+600000,returnTo});const url=client.generateAuthUrl({access_type:'online',scope:['openid','email','profile'],state,prompt:'select_account'}),secure=String(req.headers['x-forwarded-proto']||'').split(',')[0].trim()==='https';res.writeHead(302,{location:url,'set-cookie':'tas_oauth_state='+state+'; Path=/; Max-Age=600; HttpOnly; SameSite=Lax'+(secure?'; Secure':'')});res.end()}
async function completeGoogleLogin(req,res,u){const state=String(u.searchParams.get('state')||''),cookie=readCookie(req,'tas_oauth_state'),stateRecord=oauthStates.get(state),expires=typeof stateRecord==='number'?stateRecord:stateRecord?.expiresAt,returnTo='/';oauthStates.delete(state);const clear='tas_oauth_state=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax'+(String(req.headers['x-forwarded-proto']||'').includes('https')?'; Secure':'');if(!state||state!==cookie||!expires||expires<Date.now())return send(res,400,{error:'Google sign-in state is invalid or expired.'},{'set-cookie':clear});if(u.searchParams.get('error'))return send(res,401,{error:'Google sign-in was cancelled.'},{'set-cookie':clear});const code=String(u.searchParams.get('code')||'');if(!code)return send(res,400,{error:'Google did not return an authorization code.'},{'set-cookie':clear});try{const {OAuth2Client}=require('google-auth-library'),client=new OAuth2Client(authSetting('GOOGLE_CLIENT_ID'),authSetting('GOOGLE_CLIENT_SECRET'),googleRedirectUri()),result=await client.getToken(code);if(!result.tokens.id_token)throw Error('No Google identity token returned');const ticket=await client.verifyIdToken({idToken:result.tokens.id_token,audience:authSetting('GOOGLE_CLIENT_ID')}),claims=ticket.getPayload()||{},email=norm(claims.email),domain=email.split('@').pop();if(!email||claims.email_verified!==true||!allowedGoogleDomains().includes(domain)||String(claims.hd||'').toLowerCase()!==domain)throw Error('Google account is not a verified member of an allowed Workspace domain');const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)throw Error('Account is not provisioned');const handoff=crypto.randomBytes(32).toString('hex');ssoExchangeCodes.set(handoff,{userId:user.id,expiresAt:Date.now()+60000});res.writeHead(302,{location:returnTo+'?sso_code='+encodeURIComponent(handoff),'set-cookie':clear,'cache-control':'no-store'});res.end()}catch(error){console.error('Google SSO failed:',error.message);return send(res,401,{error:'Google sign-in failed. Verify account access and SSO configuration.'},{'set-cookie':clear})}}
function promoteFirstSuperAdmin(){if(users.some(u=>u.role==='superadmin'))return;const first=users.filter(u=>u.role==='admin').sort((a,b)=>String(a.createdAt||'').localeCompare(String(b.createdAt||'')))[0];if(first){first.role='superadmin';write(USERS,users);console.log('Promoted the earliest existing administrator to Super Admin.')}}
let db=read(DB,{advisories:[],inventory:[],onPremInventory:[],results:[],feedLog:[],auditLog:[],notificationQueue:[],updatedAt:null});
db.auditLog=db.auditLog||[]; db.onPremInventory=db.onPremInventory||[]; db.notificationQueue=db.notificationQueue||[]; db.notificationDismissals=Array.isArray(db.notificationDismissals)?db.notificationDismissals:[];
db.inventory=db.inventory||[];db.inventoryTabs=db.inventoryTabs||[];db.products=db.products||[];db.criticalAdvisories=Array.isArray(db.criticalAdvisories)?db.criticalAdvisories:[];
// v3.9 starts with an empty product inventory. Teams assign ownership when components are imported.

let users=read(USERS,[]),teams=read(TEAMS,[]);
let settings=read(SETTINGS,{minCvss:9,lookbackDays:3,useKev:true,useEuvd:true,includeAllKev:false,autoPromote:true,autoScan:true,autoRefresh:true,refreshMinutes:15,watchMin:8,majorMin:8,newsNeeded:2,majorList:'php, java, openjdk, jdk, jre, nginx, apache http server, tomcat, openssl, openssh, linux kernel, nodejs, python, .net, spring, log4j, mongodb, mysql, postgresql, redis, kubernetes, docker, jenkins, jira, confluence, keycloak, wordpress, glibc, curl, sudo, gitlab, vmware, fortinet, citrix, ivanti, exchange, android',rssFeeds:[{id:'bleepingcomputer',name:'BleepingComputer',url:'https://www.bleepingcomputer.com/feed/',enabled:true},{id:'the-hacker-news',name:'The Hacker News',url:'https://feeds.feedburner.com/TheHackersNews',enabled:true},{id:'cisa-advisories',name:'CISA Cybersecurity Advisories',url:'https://www.cisa.gov/cybersecurity-advisories/all.xml',enabled:true}],customSources:[],nvdApiKey:'',sourceEnabled:{cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true},priorityRules:{critical:{cvss:9},high:{cvss:7},medium:{cvss:4},low:{cvss:0.1},epssThreshold:0.1},notifyPriorities:['Critical','High'],marketingEmail:'',adminReviewRequired:true});
// Workbook-aligned defaults; keep an existing administrator's saved settings unchanged.
settings.minCvss=settings.minCvss??9;settings.lookbackDays=settings.lookbackDays??3;settings.refreshMinutes=settings.refreshMinutes??15;if(!settings.feedRefreshDefaultMigratedV1){if(Number(settings.refreshMinutes)===60)settings.refreshMinutes=15;settings.feedRefreshDefaultMigratedV1=true;}settings.useKev=settings.useKev??true;settings.useEuvd=settings.useEuvd??true;settings.includeAllKev=settings.includeAllKev??false;settings.autoPromote=settings.autoPromote??true;settings.autoScan=settings.autoScan??true;settings.autoRefresh=settings.autoRefresh??true;settings.sourceEnabled={cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true,...(settings.sourceEnabled||{})};
settings.rssFeeds=settings.rssFeeds||[{id:'bleepingcomputer',name:'BleepingComputer',url:'https://www.bleepingcomputer.com/feed/',enabled:true},{id:'the-hacker-news',name:'The Hacker News',url:'https://feeds.feedburner.com/TheHackersNews',enabled:true},{id:'cisa-advisories',name:'CISA Cybersecurity Advisories',url:'https://www.cisa.gov/cybersecurity-advisories/all.xml',enabled:true}];
settings.customSources=settings.customSources||[];
if(!settings.customSources.some(x=>x.id==='certin'))settings.customSources.push({id:'certin',name:'CERT-In',type:'Website Monitoring',url:'https://www.cert-in.org.in/',listingUrl:'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST',parser:'certin',intervalMinutes:30,enabled:true});
 settings.sourceEnabled=settings.sourceEnabled||{cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true};
settings.priorityRules=settings.priorityRules||{critical:{cvss:9},high:{cvss:7},medium:{cvss:4},low:{cvss:0.1},epssThreshold:0.1};
settings.criticalAdvisoryModuleEnabled=settings.criticalAdvisoryModuleEnabled!==false;
function criticalAdvisoryModuleEnabled(){return settings.criticalAdvisoryModuleEnabled!==false}settings.priorityRules.epssThreshold=Number.isFinite(Number(settings.priorityRules.epssThreshold))?Number(settings.priorityRules.epssThreshold):0.1;
let feedRunBusy=false;
let impactScanScheduler = null;
let inventoryImpactWorker = null;
const teamAccess = createTeamAccessService({
 getDb:()=>db,getTeams:()=>teams,getSettings:()=>settings,norm,cleanUser
});
const {isCrossTeamUser,userTeamSet,teamScopedResults,teamScopedDashboardData,visibleResults,assignedNotifications}=teamAccess;
const advisoryRules = createAdvisoryRules({
 getDb:()=>db,getSettings:()=>settings,getTeams:()=>teams,getUsers:()=>users,norm,crypto
});
const {
 exploitationSignal,priorityFor,resultTrackingKey,legacyResultTrackingKey,
 dedupeAdvisoryRecords,isActionableVerdict,logAutomaticRemediationChange
}=advisoryRules;
let feedRefreshStatus={running:false,startedAt:null,startedBy:'',phase:'Idle',lastCompletedAt:null,lastError:''};
function feedRefreshSnapshot(){return {...feedRefreshStatus,running:!!feedRunBusy,phase:feedRunBusy?(feedRefreshStatus.phase||"Refreshing threat feeds"):feedRefreshStatus.phase}}
function beginFeedRefreshStatus(actor,phase){feedRefreshStatus={...feedRefreshStatus,running:true,startedAt:new Date().toISOString(),startedBy:actor?.displayName||actor?.username||String(actor||"System"),phase:phase||"Refreshing threat feeds",lastError:""}}
function setFeedRefreshPhase(phase){feedRefreshStatus={...feedRefreshStatus,phase:String(phase||"Refreshing threat feeds")}}
function synchronizeCriticalAdvisoriesFromFeed(){if(!criticalAdvisoryModuleEnabled())return null;try{const result=discoverCriticalCases({db,crypto,user:{id:'system',displayName:'Feed refresh synchronization'},timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'});if(result.created||result.updated){saveDb();console.log('Feed-to-critical advisory synchronization: '+result.created+' created, '+result.updated+' updated, '+result.unmatched+' unmatched.')}return result}catch(error){console.error('Feed-to-critical advisory synchronization failed:',error.message||error);return null}}
function finishFeedRefreshStatus(error){feedRefreshStatus={...feedRefreshStatus,running:false,phase:error?"Failed":"Completed",lastCompletedAt:new Date().toISOString(),lastError:error?String(error.message||error):""};synchronizeCriticalAdvisoriesFromFeed();db.advisoryIndexVersion=(Number(db.advisoryIndexVersion)||0)+1;if(impactScanScheduler)impactScanScheduler.schedule();if(inventoryImpactWorker)inventoryImpactWorker.wake()}
const feedRefreshState={snapshot:feedRefreshSnapshot,begin:beginFeedRefreshStatus,setPhase:setFeedRefreshPhase,finish:finishFeedRefreshStatus,isBusy:()=>feedRunBusy||!!inventoryImpactWorker?.isActive(),setBusy:value=>{feedRunBusy=!!value},setLastResult:result=>{feedRefreshStatus={...feedRefreshStatus,lastResult:result}}};
function cookieToken(req){const h=req.headers.authorization||'';if(h.startsWith('Bearer '))return h.slice(7);const c=req.headers.cookie||'';const m=c.match(/(?:^|;\s*)tas_session=([^;]+)/);return m?decodeURIComponent(m[1]):''}
async function auth(req){
 const t=cookieToken(req);if(!t)return null;
 const key=sessionKey(t);let sid,expires,lastActivityAt;
 if(postgresStateStore.enabled&&postgresStateStore.isInitialized()){
  const stored=await postgresStateStore.getSession(key);
  if(!stored){sessions.delete(key);sessionExpires.delete(key);sessionLastActivity.delete(key);return null}
  sid=stored.userId;expires=stored.expiresAt;lastActivityAt=Number(stored.lastActivityAt)||Date.now();
  sessions.set(key,sid);sessionExpires.set(key,expires);sessionLastActivity.set(key,lastActivityAt);
 }else{
  sid=sessions.get(key);expires=sessionExpires.get(key)||0;lastActivityAt=Number(sessionLastActivity.get(key)||0);
  if(!sid)return null;
 }
 if(expires<=Date.now()||!lastActivityAt||Date.now()-lastActivityAt>SESSION_IDLE_TIMEOUT_MS+SESSION_ACTIVITY_GRACE_MS){await revokeSession(key);return null}
 const u=users.find(x=>x.id===sid&&x.active!==false);
 return u?{user:u,token:t,sessionKey:key}:null;
}
async function requireAuth(req,res){try{const a=await auth(req);if(!a){send(res,401,{error:'Please sign in again.'});return null}return a}catch(error){console.error('Session validation failed:',error.message);send(res,503,{error:'Session validation is temporarily unavailable. Please retry.'});return null}}
function cachedSessionUser(req){
 const tokenValue=cookieToken(req);
 if(!tokenValue)return null;
 const key=sessionKey(tokenValue),userId=sessions.get(key),expiresAt=Number(sessionExpires.get(key)||0),lastActivityAt=Number(sessionLastActivity.get(key)||0);
 if(!userId||expiresAt<=Date.now()||!lastActivityAt||Date.now()-lastActivityAt>SESSION_IDLE_TIMEOUT_MS+SESSION_ACTIVITY_GRACE_MS)return null;
 return users.find(user=>user.id===userId&&user.active!==false)||null;
}
function requireRole(a,res,roles){if(a.user.role==='superadmin'||roles.includes(a.user.role))return true;send(res,403,{error:'You do not have permission to perform this action.'});return false}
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
/* cve-inventory-tracking-remediation-v1 */
/* patch-version-verification-v1 */
/* remediation-rescan-state-v2 */
const impactScanner = createImpactScanner(() => ({
 db,users,teams,crypto,norm,verCmp,assess,
 dedupeAdvisoryRecords,legacyResultTrackingKey,
 updateImpactScanProgress:(...args)=>impactScanScheduler.updateProgress(...args),
 resultTrackingKey,isActionableVerdict,priorityFor,exploitationSignal,
 logAutomaticRemediationChange,appendRemediationAudit,
 queueAutomaticAffectedEmail,saveDb,flushPersistence:()=>postgresStateStore.flush(),processImpactEmailOutbox
}));
const {scan}=impactScanner;
const feedIngestion=createFeedIngestionService({db,settings,DATA,read,write,path,crypto,norm,cleanXml,feedItems,cvesIn,parseCve5,parseNvdItem,parseEuvdIds,normalizeRecord,priorityFor,exploitationSignal,queueImpactScan:options=>{if(!impactScanScheduler)throw Error('Impact scan scheduler is not ready.');return impactScanScheduler.queueImpactScanJob(options)},saveDb,saveSettings,setFeedRefreshPhase,flushPersistence:()=>postgresStateStore.flush()});
const {URLS,syncEpssScores,runAllFeeds,certInAdvisoryRows}=feedIngestion;
let feedRefreshScheduler=null;

const IMPACT_NOTIFICATION_DEFAULTS={enabled:false};
function getImpactNotificationSettings(){const current=db.impactNotificationSettings&&typeof db.impactNotificationSettings==='object'?db.impactNotificationSettings:{};const enabled=typeof current.enabled==='boolean'?current.enabled:(current.affectedEmailEnabled===true||current.manualReminderEnabled===true);db.impactNotificationSettings={enabled};return db.impactNotificationSettings}
function queueImpactEmailForUser(user,type,subject,text,eventKey){if(!user||user.active===false||!String(user.email||'').trim())return false;db.impactEmailOutbox=Array.isArray(db.impactEmailOutbox)?db.impactEmailOutbox:[];if(eventKey&&db.impactEmailOutbox.some(x=>x.eventKey===eventKey&&['Pending','Sending','Sent'].includes(x.status)))return false;const createdAt=new Date().toISOString(),batchDelay=type==='affected'?60000:0;db.impactEmailOutbox.push({id:crypto.randomUUID(),eventKey:eventKey||'',type,resultId:type==='affected'?String(eventKey||'').split(':')[1]||'':'',userId:user.id,email:String(user.email).trim(),subject,text,status:'Pending',attempts:0,createdAt,nextAttemptAt:new Date(Date.now()+batchDelay).toISOString(),lastError:''});return true}
function impactPriorityRank(value){return ({unrated:0,low:1,medium:2,high:3,critical:4})[String(value||'').trim().toLowerCase()]||0}
function queueAutomaticAffectedEmail(result,previous){const affected=['IMPACTED','LIKELY IMPACTED'].includes(result.verdict),priorKey=previous?.impactEmailEventKey||'';result.impactEmailEventKey=priorKey;if(!affected)return;const currentPriority=result.priority||result.severity||'Unrated',previousPriority=previous?.priority||previous?.severity||'Unrated',currentCvss=Number(result.cvss),previousCvss=Number(previous?.cvss),severityIncreased=!!previous&&(impactPriorityRank(currentPriority)>impactPriorityRank(previousPriority)||(result.cvss!==''&&result.cvss!==undefined&&Number.isFinite(currentCvss)&&Number.isFinite(previousCvss)&&currentCvss>previousCvss)),reopened=!!previous&&['Verified Patched','Patched','Patch Applied','Validation Pending','Not Affected','N/A','Closed'].includes(String(previous.status||'').trim())&&String(result.status||'')==='Open',notificationType=!previous?'new-finding':reopened?'reopened':severityIncreased?'severity-increased':'';if(!notificationType||result.baselineAt)return;const cfg=getImpactNotificationSettings();if(!cfg.enabled)return;const user=users.find(x=>x.id===result.assignedTo&&x.active!==false);if(!user||!user.email)return;const cve=result.cve||result.advisoryId||'Vulnerability advisory',eventKey='affected:'+result.id+':'+cve+':'+notificationType+':'+currentPriority+':'+(result.cvss??'na')+':'+(notificationType==='reopened'?(result.reopenedAt||result.lastSeenAt||'reopen'):(notificationType==='severity-increased'?(result.lastSeenAt||'severity'):'new')),subject=(notificationType==='new-finding'?'New vulnerability finding: ':notificationType==='reopened'?'Vulnerability finding reopened: ':'Vulnerability severity increased: ')+cve+' - '+(result.product||'Product'),lines=['A new or changed vulnerability finding requires your review.','', 'Event: '+notificationType,'Discovery batch: '+(result.discoveryBatchId||'Not available'),'Advisory: '+cve,'Product: '+(result.product||'—'),'Component: '+(result.matched||result.component||'—'),'Inventory version: '+(result.version||'Not provided'),'Environment: '+(result.environment||'Not specified'),'Impact: '+result.verdict,'Priority: '+currentPriority,'CVSS: '+(result.cvss??'Not available'),'EPSS: '+(result.epss??'Not available'),'Affected versions: '+(result.affected||'Not provided'),'Fixed version: '+(result.fixed||'Not provided'),'Source: '+(result.source||'Not available'),'Reference: '+(result.url||'Not available'),'','Review all findings in Threavise and coordinate remediation for this component.'];const queued=queueImpactEmailForUser(user,'affected',subject,lines.join('\\n'),eventKey);if(queued||(db.impactEmailOutbox||[]).some(item=>item.eventKey===eventKey&&['Pending','Sending','Sent'].includes(item.status)))result.impactEmailEventKey=eventKey}
let impactEmailWorkerBusy=false;
async function processImpactEmailOutbox(){if(impactEmailWorkerBusy||typeof smtpIsConfigured!=='function'||!smtpIsConfigured()||typeof sendApplicationEmail!=='function')return;impactEmailWorkerBusy=true;try{const cfg=getImpactNotificationSettings(),now=Date.now(),pending=(db.impactEmailOutbox||[]).filter(x=>x.status==='Pending'),batches=groupImpactEmailOutboxItems(pending);for(const batch of batches){if(!cfg.enabled)continue;const items=batch.items||[];if(!items.length)continue;const recipient=users.find(x=>x.id===batch.userId&&x.active!==false);if(!recipient||!recipient.email){for(const item of items){item.status='Failed';item.lastError='The recipient account is inactive or has no email address.';item.updatedAt=new Date().toISOString()}saveDb();continue}const readyAt=Math.max(...items.map(item=>Math.max(Date.parse(item.nextAttemptAt||0)||0,batch.type==='affected'?(Date.parse(item.createdAt||0)||0)+60000:0)));if(readyAt>now)continue;for(const item of items){item.status='Sending';item.attempts=Number(item.attempts||0)+1;item.updatedAt=new Date().toISOString()}const summary=batch.type==='affected'?summarizeAffectedEmailBatch(items):{subject:items[0].subject,text:items[0].text};try{await sendApplicationEmail(recipient.email,summary.subject,summary.text);for(const item of items){item.status='Sent';item.sentAt=new Date().toISOString();item.lastError=''}}catch(error){for(const item of items){item.lastError=String(error.message||error).slice(0,500);if(item.attempts>=3)item.status='Failed';else{item.status='Pending';item.nextAttemptAt=new Date(Date.now()+Math.pow(2,item.attempts)*60000).toISOString()}}}for(const item of items)item.updatedAt=new Date().toISOString();saveDb()}}catch(error){console.error('Impact email delivery failed:',error.message)}finally{impactEmailWorkerBusy=false}}
/* Background email processing starts after the persisted state has been restored. */
function saveDb(){db.updatedAt=new Date().toISOString();write(DB,db)}
async function persistInventoryAndQueueImpact(items,source='inventory-change'){
 const records=(Array.isArray(items)?items:[]).filter(Boolean);
 if(!records.length){saveDb();return []}
 const now=Date.now();
 const jobs=records.map((item,index)=>{
  if(!item.id)item.id=crypto.randomUUID();
  const revision=new Date(now+index).toISOString();
  item.updatedAt=revision;
  item.analysisStatus='Pending';
  item.analysisError='';
  item.analysisRequestedAt=revision;
  const jobId=crypto.randomUUID();
  return {jobId,jobKey:String(item.id)+':'+revision,componentId:String(item.id),inventoryRevision:revision,
   product:String(item.product||''),component:String(item.component||''),scope:String(item.scope||'product'),source,
   maxAttempts:4};
 });
 saveDb();
 await postgresStateStore.persistDocumentAndEnqueueImpactJobs('workspace',db,jobs);
 inventoryImpactWorker?.wake();
 return jobs;
}
function inventoryFingerprint(item){
 const fields=['productId','product','component','version','usedFor','environment','owner','teamId','spocId','componentVendor','componentProduct','componentAliases','cpe','cpes','purl','packageUrl'];
 return JSON.stringify(fields.map(key=>item?.[key]??''));
}
function saveSettings(){write(SETTINGS,settings)}
const reportingService = createReportingService({getDb:()=>db,saveDb:()=>saveDb()});
const {reportsMetricSnapshot,recordReportSnapshot,configureDailyReportSnapshots}=reportingService;
/* remediation-audit-trail-v1 */
const appendRemediationAudit=createRemediationAudit({getDb:()=>db,getTeams:()=>teams,getUsers:()=>users,crypto});
db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];

function replaceDocument(target,value){
 const snapshot={...value};
 for(const key of Object.keys(target))delete target[key];
 Object.assign(target,snapshot);
 return target;
}
function normalizeRestoredState(){
 db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];
 db.onPremInventory=Array.isArray(db.onPremInventory)?db.onPremInventory:[];
 db.notificationQueue=Array.isArray(db.notificationQueue)?db.notificationQueue:[];
 db.inventory=Array.isArray(db.inventory)?db.inventory:[];
 db.inventoryTabs=Array.isArray(db.inventoryTabs)?db.inventoryTabs:[];
 db.products=Array.isArray(db.products)?db.products:[];
 settings.minCvss=settings.minCvss??9;
 settings.lookbackDays=settings.lookbackDays??3;
 settings.refreshMinutes=settings.refreshMinutes??15;
 if(!settings.feedRefreshDefaultMigratedV1){if(Number(settings.refreshMinutes)===60)settings.refreshMinutes=15;settings.feedRefreshDefaultMigratedV1=true;}
 settings.useKev=settings.useKev??true;settings.useEuvd=settings.useEuvd??true;settings.includeAllKev=settings.includeAllKev??false;
 settings.autoPromote=settings.autoPromote??true;settings.autoScan=settings.autoScan??true;settings.autoRefresh=settings.autoRefresh??true;
 settings.sourceEnabled={cisaKev:true,cveProgram:true,nvd:true,euvd:true,epss:true,...(settings.sourceEnabled||{})};
 settings.rssFeeds=settings.rssFeeds||[{id:'bleepingcomputer',name:'BleepingComputer',url:'https://www.bleepingcomputer.com/feed/',enabled:true},{id:'the-hacker-news',name:'The Hacker News',url:'https://feeds.feedburner.com/TheHackersNews',enabled:true},{id:'cisa-advisories',name:'CISA Cybersecurity Advisories',url:'https://www.cisa.gov/cybersecurity-advisories/all.xml',enabled:true}];
 settings.customSources=settings.customSources||[];
 if(!settings.customSources.some(x=>x.id==='certin'))settings.customSources.push({id:'certin',name:'CERT-In',type:'Website Monitoring',url:'https://www.cert-in.org.in/',listingUrl:'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST',parser:'certin',intervalMinutes:30,enabled:true});
 settings.priorityRules=settings.priorityRules||{critical:{cvss:9},high:{cvss:7},medium:{cvss:4},low:{cvss:0.1},epssThreshold:0.1};
 settings.priorityRules.epssThreshold=Number.isFinite(Number(settings.priorityRules.epssThreshold))?Number(settings.priorityRules.epssThreshold):0.1;
}
function backupJsonStateBeforePostgres(){
 if(!postgresStateStore.enabled)return;
 const backupDirectory=path.join(DATA,'pre-neon-json-backup');
 fs.mkdirSync(backupDirectory,{recursive:true});
 for(const file of [...STATE_DOCUMENT_FILES.keys(),path.resolve(APP_SECRET_FILE)]){
  if(!fs.existsSync(file))continue;
  const destination=path.join(backupDirectory,path.basename(file)+'.backup');
  if(!fs.existsSync(destination))fs.copyFileSync(file,destination);
 }
}
async function initializeStorage(){
 backupJsonStateBeforePostgres();
 const initialDocuments={
  workspace:db,
  users,
  teams,
  settings,
  sessions:read(SESSION_FILE,[]),
  password_reset_challenges:passwordResetChallenges,
  auth_settings:authSettings
 };
 const restored=await postgresStateStore.initialize(initialDocuments,{
  requiredSourceKeys:['workspace'],
  availableSourceKeys:fs.existsSync(DB)?['workspace']:[],
  allowEmpty:String(process.env.ALLOW_EMPTY_POSTGRES_INITIALIZATION||'').toLowerCase()==='true'
 });
 const documents=restored.documents||initialDocuments;
 if(!documents.workspace||typeof documents.workspace!=='object'||Array.isArray(documents.workspace))throw new Error('Stored workspace data is invalid; startup has been stopped to protect application data.');
 if(!Array.isArray(documents.users)||!Array.isArray(documents.teams))throw new Error('Stored users or teams data is invalid; startup has been stopped to protect application data.');
 if(!documents.settings||typeof documents.settings!=='object'||Array.isArray(documents.settings))throw new Error('Stored settings data is invalid; startup has been stopped to protect application data.');
 replaceDocument(db,documents.workspace);
 postgresStateStore.bind('workspace',db);
 users=documents.users;
 teams=documents.teams;
 replaceDocument(settings,documents.settings);
 postgresStateStore.bind('settings',settings);
 passwordResetChallenges=documents.password_reset_challenges&&typeof documents.password_reset_challenges==='object'?documents.password_reset_challenges:{};
 authSettings=documents.auth_settings&&typeof documents.auth_settings==='object'?documents.auth_settings:{};
 sessions.clear();
 sessionExpires.clear();
 if(!postgresStateStore.enabled){
  for(const record of Array.isArray(documents.sessions)?documents.sessions:[]){
   if(record&&record.key&&record.userId&&Number(record.expiresAt)>Date.now()){
    sessions.set(record.key,record.userId);
    sessionExpires.set(record.key,Number(record.expiresAt));
   }
  }
 }
 // PostgreSQL-backed sessions are validated from the shared session table. Do not import the legacy JSON session snapshot: it may contain previously revoked tokens.
 normalizeRestoredState();
 promoteFirstSuperAdmin();
 getImpactNotificationSettings();
 if(db.remediationAuditVersion!==1){
  for(const item of db.results||[]){
   if(item.assignedTo&&!db.auditLog.some(x=>x.resultId===item.id&&['Assigned','Reassigned','Assignment tracking started'].includes(x.event))){
    appendRemediationAudit(item,'Assignment tracking started',{newAssignee:item.assignedTo,changedBy:'System - audit migration',reason:'Existing assignment found. Its original assignment date was not available.'});
   }
  }
  db.remediationAuditVersion=1;
  saveDb();
 }
 persistSessions();
 await postgresStateStore.flush();
 const storeStatus=postgresStateStore.getStatus();
 console.log('Threavise storage initialized:',storeStatus.mode,'; imported documents:',storeStatus.importedKeys.join(', ')||'none');
}

function teamValid(id){return !id||teams.some(t=>t.id===id)}
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json'};


const server=http.createServer(async(req,res)=>{const u=new URL(req.url,`http://${req.headers.host||'localhost'}`);try{
 if(req.method==='OPTIONS'){res.writeHead(204,{'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'content-type,authorization'});return res.end()}
 if(req.method==='GET'&&u.pathname==='/auth/google')return beginGoogleLogin(req,res);
 if(req.method==='GET'&&u.pathname==='/auth/google/callback')return await completeGoogleLogin(req,res,u);
 if(u.pathname.startsWith('/api/')){
  if(await handleAuthenticationRoute(req,res,u,{
   send,authAttempt,authFailed,authSucceeded,body,safeSecretEqual,
   setupToken:process.env.INITIAL_ADMIN_SETUP_TOKEN,
   getUsers:()=>users,setUsers:value=>{users=value},writeUsers:()=>write(USERS,users),
   hash,crypto,createSession,cleanUser:user=>cleanAuthenticatedUser(user,teams),norm,verify,ssoExchangeCodes,
   googleSsoIsConfigured:googleSsoIsConfigured,smtpIsConfigured:smtpIsConfigured,
   sessionTtlDays:Math.round(SESSION_TTL_MS/86400000),
   sessionIdleTimeoutMinutes:Math.round(SESSION_IDLE_TIMEOUT_MS/60000)
  }))return;
  if(req.method==='POST'&&u.pathname==='/api/password/forgot'){if(!smtpIsConfigured())return send(res,503,{error:'Password recovery email is not configured. Contact a Super Admin.'});const b=await body(req),email=norm(b.email);if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return send(res,400,{error:'Enter a valid registered email address.'});const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)return send(res,200,{ok:true,message:'If the account exists, a recovery code will be sent.'});const old=passwordResetChallenges[email];if(old&&Date.now()-Number(old.lastSentAt||0)<60000)return send(res,429,{error:'Please wait one minute before requesting another OTP.'});const otp=String(crypto.randomInt(0,1000000)).padStart(6,'0');passwordResetChallenges[email]={digest:otpDigest(email,otp),expiresAt:Date.now()+600000,attempts:0,lastSentAt:Date.now()};persistPasswordResets();try{await sendApplicationEmail(email,'Threavise password reset','Your password reset code is '+otp+'. It expires in 10 minutes. If you did not request this, ignore this email.');return send(res,200,{ok:true,message:'If the account exists, a recovery code will be sent.'})}catch(error){delete passwordResetChallenges[email];persistPasswordResets();console.error('Password reset email delivery failed:',error.message);return send(res,502,{error:'Unable to send the recovery email. Contact a Super Admin.'})}}
  if(req.method==='POST'&&u.pathname==='/api/password/reset'){const b=await body(req),email=norm(b.email),entry=passwordResetChallenges[email],otp=String(b.otp||'').trim(),password=String(b.newPassword||'');if(!entry||Number(entry.expiresAt)<Date.now())return send(res,400,{error:'Recovery code is invalid or expired. Request a new code.'});if(Number(entry.attempts)>=5){delete passwordResetChallenges[email];persistPasswordResets();return send(res,429,{error:'Too many incorrect OTP attempts. Request a new code.'})}if(!/^[0-9]{6}$/.test(otp)||!crypto.timingSafeEqual(Buffer.from(entry.digest,'hex'),Buffer.from(otpDigest(email,otp),'hex'))){entry.attempts=Number(entry.attempts||0)+1;persistPasswordResets();return send(res,400,{error:'Incorrect recovery code.'})}if(password.length<10)return send(res,400,{error:'New password must be at least 10 characters.'});const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)return send(res,400,{error:'Account is not available.'});Object.assign(user,hash(password));write(USERS,users);delete passwordResetChallenges[email];persistPasswordResets();await revokeSessionsForUser(user.id);return send(res,200,{ok:true,message:'Password reset successfully. Sign in with your new password.'})}

  if(req.method==='GET'&&u.pathname==='/api/admin/system-health'){
   const healthUser=cachedSessionUser(req);
   if(!healthUser)return sendHttp(res,401,{error:'Your session is unavailable. Sign in again.'},{'cache-control':'no-store'});
   if(!['admin','superadmin'].includes(String(healthUser.role||'').toLowerCase()))return sendHttp(res,403,{error:'Administrator access is required.'},{'cache-control':'no-store'});
   const storeStatus=postgresStateStore.getStatus();
   let database={connected:false,mode:storeStatus.mode,pendingWrites:postgresStateStore.hasPendingWrites(),pendingDocuments:storeStatus.pendingDocuments||0,relationalPending:!!storeStatus.relationalPending,lastPersistedAt:storeStatus.lastPersistedAt||null,lastQueryDurationMs:storeStatus.lastQueryDurationMs??null,reconnectCount:storeStatus.reconnectCount||0,lastError:storeStatus.lastError||''};
   if(!postgresStateStore.enabled)database.error='DATABASE_URL is not configured; JSON-file storage is active.';
   else if(postgresStateStore.isInitialized()){
    try{const probe=await postgresStateStore.checkHealth({timeoutMs:4000});database={...database,...probe,connected:!!probe.connected};}
    catch(error){database.error=String(error.message||error);}
   }
   const impact=impactScanScheduler?.snapshot?.()||{};
   const feed=feedRefreshSnapshot();
   const feedHistory=(Array.isArray(db.feedLog)?db.feedLog:[]).slice(0,8).map(entry=>({source:String(entry.source||'Threat feed refresh'),time:entry.time||null,added:Number(entry.added)||0,updated:Number(entry.updated)||0,removed:Number(entry.removed)||0}));
   const sources=[...(settings.customSources||[]),...(settings.rssFeeds||[])];
   const errors=[];
   if(database.error)errors.push({area:'Database',message:database.error,time:new Date().toISOString()});
   if(feed.lastError)errors.push({area:'Threat feeds',message:String(feed.lastError).slice(0,500),time:feed.lastCompletedAt||null});
   if(impact.lastError)errors.push({area:'Impact scan',message:String(impact.lastError).slice(0,500),time:impact.lastCompletedAt||null});
   if(settings.epssLastStatus==='Failed'&&settings.epssLastError)errors.push({area:'EPSS synchronization',message:String(settings.epssLastError).slice(0,500),time:settings.epssLastSync||null});
   return sendHttp(res,200,{
    application:{status:'healthy',uptimeSeconds:Math.floor(process.uptime()),version:process.env.npm_package_version||'Not set',commit:process.env.RENDER_GIT_COMMIT||process.env.GITHUB_SHA||process.env.COMMIT_SHA||'',deployedAt:process.env.RENDER_DEPLOYED_AT||process.env.DEPLOYED_AT||null},
    database,
    feeds:{running:!!feed.running,lastRun:settings.lastFeedRun||feed.lastCompletedAt||null,nextRun:settings.nextFeedRun||null,schedulerEnabled:!!settings.autoRefresh,sourceCount:sources.length,history:feedHistory,epss:{status:settings.epssLastStatus||'Not run',lastSync:settings.epssLastSync||null,nextSync:settings.epssNextSync||null,error:settings.epssLastError||''}},
    impactScan:{status:impact.status||'Idle',queued:!!impact.queued,running:!!impact.running,progress:Number(impact.progress)||0,lastCompletedAt:impact.lastCompletedAt||null,lastError:impact.lastError||''},
    inventoryWorker:{active:!!inventoryImpactWorker?.isActive?.(),activeJobId:inventoryImpactWorker?.activeJobId?.()||''},
    errors
   },{'cache-control':'no-store'});
  }

  if(req.method==='GET'&&u.pathname==='/api/admin/storage-health'){
   // This diagnostic must not depend on a fresh database session lookup:
   // its purpose is to report when the database connection itself is unavailable.
   const healthUser=cachedSessionUser(req);
   if(!healthUser)return sendHttp(res,401,{error:'Your in-memory session is unavailable. Sign in again while the database is reachable.'},{'cache-control':'no-store'});
   if(healthUser.role!=='superadmin')return sendHttp(res,403,{error:'Only a Super Admin can check database health.'},{'cache-control':'no-store'});
   if(!postgresStateStore.enabled)return sendHttp(res,200,{connected:false,mode:'json',message:'DATABASE_URL is not configured; the application is using JSON-file storage.'},{'cache-control':'no-store'});
   let timeoutHandle;
   try{
    const probeTimeoutMs=11000;
    const timeout=new Promise((_,reject)=>{
     timeoutHandle=setTimeout(()=>reject(Object.assign(new Error('The database health probe timed out after 11 seconds.'),{code:'HEALTH_CHECK_TIMEOUT'})),probeTimeoutMs);
     if(timeoutHandle&&typeof timeoutHandle.unref==='function')timeoutHandle.unref();
    });
    const health=await Promise.race([postgresStateStore.checkHealth({timeoutMs:8000}),timeout]);
    const storeStatus=postgresStateStore.getStatus();
    return sendHttp(res,200,{...health,storageMode:storeStatus.mode,relational:storeStatus.relational||null,pendingDocuments:storeStatus.pendingDocuments,relationalPending:storeStatus.relationalPending||false,lastPersistedAt:storeStatus.lastPersistedAt,lastError:storeStatus.lastError},{'cache-control':'no-store'});
   }catch(error){
    const storeStatus=postgresStateStore.getStatus();
    console.error('Database storage health check failed:',error.message||error);
    const timedOut=error&&error.code==='HEALTH_CHECK_TIMEOUT';
    return sendHttp(res,timedOut?504:503,{connected:false,mode:storeStatus.mode,error:timedOut?'Database connection did not respond within 11 seconds.':String(error.message||error||'Database connection failed.'),reconnectCount:storeStatus.reconnectCount||0},{'cache-control':'no-store'});
   }finally{
    if(timeoutHandle)clearTimeout(timeoutHandle);
   }
  }
  if(req.method==='GET'&&u.pathname==='/api/public/critical-advisories'){if(!criticalAdvisoryModuleEnabled())return send(res,404,{error:'Critical Advisory Management is disabled.'});
   const items=(db.criticalAdvisories||[]).filter(item=>item.publication?.published).map(item=>({
    advisoryId:item.publication.advisoryId,cve:item.publication.cve,shortenedDescription:item.publication.shortenedDescription,
    status:item.publication.status,severity:item.publication.severity,products:item.publication.products,
    issueDate:item.publication.issueDate,updatedOn:item.publication.updatedOn,explanation:item.publication.explanation,
    affectedProductsVersions:item.publication.affectedProductsVersions,fixedVersion:item.publication.fixedVersion,
    customerAction:item.publication.customerAction,workaround:item.publication.workaround,reference:item.publication.reference,contact:item.publication.contact
   }));
   return send(res,200,{items});
  }
  if(req.method==='GET'&&u.pathname.startsWith('/api/public/critical-advisories/')){if(!criticalAdvisoryModuleEnabled())return send(res,404,{error:'Critical Advisory Management is disabled.'});
   const id=decodeURIComponent(u.pathname.split('/').pop());
   const item=(db.criticalAdvisories||[]).find(row=>row.publication?.published&&row.publication.advisoryId===id);
   if(!item)return send(res,404,{error:'Published advisory not found.'});
   const p=item.publication;
   return send(res,200,{item:{advisoryId:p.advisoryId,cve:p.cve,shortenedDescription:p.shortenedDescription,status:p.status,severity:p.severity,products:p.products,issueDate:p.issueDate,updatedOn:p.updatedOn,explanation:p.explanation,affectedProductsVersions:p.affectedProductsVersions,fixedVersion:p.fixedVersion,customerAction:p.customerAction,workaround:p.workaround,reference:p.reference,contact:p.contact}});
  }
  const a=await requireAuth(req,res);if(!a)return;
  if(req.method==='POST'&&u.pathname==='/api/session/activity'){const refreshed=await refreshSessionActivity(a.sessionKey,a.user.id);if(!refreshed)return send(res,401,{error:'Please sign in again.'});return send(res,200,{ok:true,idleTimeoutMs:SESSION_IDLE_TIMEOUT_MS})}
  if(req.method==='GET'&&u.pathname==='/api/admin/critical-advisory-module'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can view module settings.'});return send(res,200,{enabled:criticalAdvisoryModuleEnabled()})}
  if(req.method==='PUT'&&u.pathname==='/api/admin/critical-advisory-module'){if(a.user.role!=='superadmin')return send(res,403,{error:'Only a Super Admin can change module settings.'});const b=await body(req);if(typeof b.enabled!=='boolean')return send(res,400,{error:'enabled must be true or false.'});settings.criticalAdvisoryModuleEnabled=b.enabled;saveSettings();return send(res,200,{ok:true,enabled:criticalAdvisoryModuleEnabled()})}
  if((u.pathname.startsWith('/api/critical-advisories')||u.pathname.startsWith('/api/critical-advisory-'))&&!criticalAdvisoryModuleEnabled())return send(res,404,{error:'Critical Advisory Management is disabled.'});
  if(await handleCriticalAdvisoryRoutes({req,res,u,a,body,send,requireRole,db,teams,users,crypto,saveDb,isCrossTeamUser,userTeamSet,sendApplicationEmail,smtpIsConfigured}))return;
  if(await handleReportsRoute({req,res,u,a,requireRole,recordReportSnapshot,db,send}))return;
  if(handleAdvisoryRoute({req,res,u,db,settings,send}))return;
  if(handleInventoryTemplateRoute({req,res,u,download,csvBuffer}))return;
  if(handleInventoryStatusRoutes({req,res,u,a,send,impactScanStatusSnapshot:impactScanScheduler.snapshot}))return;
   if(await handleSbomRoutes({req,res,u,a,body,send,requireRole,db,teams,userTeamSet,isCrossTeamUser,crypto,persistInventoryAndQueueImpact,saveDb,teamScopedResults}))return;
   if(await handleFeedRoutes({req,res,u,a,requireRole,body,send,settings,db,saveSettings,saveDb,flushPersistence:()=>postgresStateStore.flush(),feedIngestion,feedRefreshScheduler,feedRefreshState,impactScanScheduler,crypto,feedItems,priorityFor,exploitationSignal}))return;
   if(await handleRemediationNotificationRoutes({req,res,u,a,send,requireRole,body,assignedNotifications,getImpactNotificationSettings,smtpIsConfigured:()=>smtpIsConfigured(),getDb:()=>db,getUsers:()=>users,getTeams:()=>teams,saveDb,processImpactEmailOutbox,queueImpactEmailForUser,baselineImpactFindings:(actor)=>baselineExistingImpactFindings({db,actor}),getImpactBaselineStatus:()=>getImpactBaselineStatus(db),crypto}))return;
  if(req.method==='POST'&&u.pathname==='/api/logout'){await revokeSession(a.sessionKey);return send(res,200,{ok:true})}
  if(req.method==='GET'&&u.pathname==='/api/me'){const memberTeams=isCrossTeamUser(a.user)?teams:teams.filter(t=>userTeamSet(a.user).has(String(t.id||'')));return send(res,200,{user:{...cleanAuthenticatedUser(a.user,teams),criticalAdvisoryModuleEnabled:criticalAdvisoryModuleEnabled()},teams:memberTeams});}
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


  if(req.method==='POST'&&u.pathname==='/api/onprem-inventory'){if(!requireRole(a,res,['admin','analyst']))return;const b=await body(req);if(!b.product?.trim()||!b.component?.trim())return send(res,400,{error:'Product and component are required.'});const t=teams.find(x=>x.id===b.teamId);if(b.teamId&&!t)return send(res,400,{error:'Invalid team.'});const item={id:crypto.randomUUID(),product:String(b.product).trim(),component:String(b.component).trim(),version:String(b.version||'').trim(),usedFor:String(b.usedFor||'').trim(),environment:String(b.environment||'On-premises').trim(),owner:String(b.owner||'').trim(),teamId:b.teamId||'',scope:'onprem'};db.onPremInventory.push(item);const analysisJobs=await persistInventoryAndQueueImpact([item],'onprem-inventory-add');const criticalAdvisorySync=criticalAdvisoryModuleEnabled()?discoverCriticalCases({db,crypto,user:{id:'system',displayName:'Inventory synchronization'},timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'}):{created:0,updated:0,unmatched:0,disabled:true};if(criticalAdvisorySync.created||criticalAdvisorySync.updated)saveDb();return send(res,201,{ok:true,item,analysisQueued:true,analysisJobs,criticalAdvisorySync})}
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/onprem-inventory/')){if(!requireRole(a,res,['admin','analyst']))return;const id=u.pathname.split('/').pop(),removed=db.onPremInventory.find(x=>x.id===id);if(!removed)return send(res,404,{error:'Inventory item not found.'});archiveInventoryFindings(db,removed,appendRemediationAudit);db.onPremInventory=db.onPremInventory.filter(x=>x.id!==id);saveDb();if(postgresStateStore.enabled){await postgresStateStore.flush();await postgresStateStore.deleteInventoryItems([id])}return send(res,200,{ok:true,scanRequired:true})}
  if(req.method==='POST'&&u.pathname==='/api/notification-queue/generate'){if(!requireRole(a,res,['admin','analyst']))return;const results=scan();const pending=(db.notificationQueue||[]).filter(x=>x.status==='Pending review').length;saveDb();return send(res,200,{ok:true,scanned:results.length,pending,created:(db.notificationQueue||[]).filter(x=>x.createdAt&&Date.now()-new Date(x.createdAt).getTime()<5000).length})}
  if(req.method==='GET'&&u.pathname==='/api/notification-queue'){if(!requireRole(a,res,['admin']))return;return send(res,200,{items:db.notificationQueue||[]})}
  if(req.method==='POST'&&u.pathname.startsWith('/api/notification-queue/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),item=(db.notificationQueue||[]).find(x=>x.id===id);if(!item)return send(res,404,{error:'Notification draft not found'});if(!['approve','hold','reject'].includes(b.action))return send(res,400,{error:'Invalid review action'});item.status=b.action==='approve'?'Approved - awaiting email setup':b.action==='hold'?'On hold':'Rejected';item.reviewedBy=a.user.displayName||a.user.username;item.reviewedAt=new Date().toISOString();if(b.subject!==undefined)item.subject=String(b.subject).slice(0,250);if(b.body!==undefined)item.body=String(b.body).slice(0,12000);if(b.recipients!==undefined)item.recipients=Array.isArray(b.recipients)?b.recipients.filter(x=>/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x)):item.recipients;saveDb();return send(res,200,{ok:true,item})}

  if(req.method==='GET'&&u.pathname==='/api/inventory-items'){
   const elevated=isCrossTeamUser(a.user),allowed=userTeamSet(a.user);
   const requestedTeam=String(u.searchParams.get('teamId')||'');
   if(requestedTeam&&!elevated&&!allowed.has(requestedTeam))return send(res,403,{error:'You can only view inventory for your assigned teams.'});
   const queryOptions={
    includeAll:elevated,
    teamIds:[...allowed],
    teamId:requestedTeam,
    productId:String(u.searchParams.get('productId')||''),
    search:String(u.searchParams.get('q')||''),
    page:Number(u.searchParams.get('page')||1),
    pageSize:Number(u.searchParams.get('pageSize')||200)
   };
   let inventory,products,total=0,page=1,pageSize=200;
   if(postgresStateStore.enabled){
    const [inventoryPage,productPage]=await Promise.all([
     postgresStateStore.listInventory(queryOptions),
     postgresStateStore.listProducts({includeAll:elevated,teamIds:[...allowed]})
    ]);
    inventory=inventoryPage.items;total=inventoryPage.total;page=inventoryPage.page;pageSize=inventoryPage.pageSize;
    products=productPage.products;
   }else{
    inventory=(db.inventory||[]).filter(item=>(elevated||allowed.has(String(item.teamId||'')))&&(!requestedTeam||String(item.teamId||'')===requestedTeam)&&(!queryOptions.productId||String(item.productId||'')===queryOptions.productId)&&(!queryOptions.search||[item.product,item.component,item.version].join(' ').toLowerCase().includes(queryOptions.search.toLowerCase())));
    total=inventory.length;page=queryOptions.page;pageSize=Math.min(200,Math.max(1,queryOptions.pageSize));
    inventory=inventory.slice((page-1)*pageSize,page*pageSize);
    products=(db.products||[]).filter(product=>elevated||allowed.has(String(product.teamId||'')));
   }
   const visibleTeams=(teams||[]).filter(team=>elevated||allowed.has(String(team.id||'')));
   const visibleUsers=(users||[]).filter(user=>user.active!==false&&(elevated||(user.teamIds||[]).some(id=>allowed.has(String(id)))));
   return send(res,200,{inventory,products,teams:visibleTeams,users:visibleUsers.map(cleanUser),total,page,pageSize,updatedAt:db.updatedAt||null});
  }
  if(req.method==='GET'&&u.pathname==='/api/products'){
   if(!requireRole(a,res,['admin']))return;
   const visibleUsers=a.user.role==='superadmin'
    ? users.filter(x=>x.active!==false)
    : users.filter(x=>x.active!==false&&(!['admin','superadmin'].includes(x.role)||x.id===a.user.id));
   let products,inventoryCounts;
   if(postgresStateStore.enabled){
    const result=await postgresStateStore.listProducts({includeAll:true});
    products=result.products;inventoryCounts=result.inventoryCounts;
   }else{
    products=db.products||[];inventoryCounts=Object.create(null);
    for(const item of db.inventory||[]){
     let productId=String(item.productId||item.productMasterId||'');
     if(!productId){const linked=products.find(product=>norm(product.name)===norm(item.product));productId=String(linked?.id||'');}
     if(productId)inventoryCounts[productId]=(inventoryCounts[productId]||0)+1;
    }
   }
   return send(res,200,{products,teams,users:visibleUsers.map(cleanUser),inventoryCounts});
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
   const previousName=p.name,linkedItems=db.inventory.filter(x=>String(x.productId||x.productMasterId||'')===id||norm(x.product)===norm(previousName));
   Object.assign(p,{name,code:String((b.code??p.code)||'').trim(),description:String((b.description??p.description)||'').trim(),teamId:team.id,spocId:spoc.id,status:b.status||p.status||'Active',updatedAt:new Date().toISOString()});
   // Preserve ownership behavior and re-analyze only components belonging to this product.
   for(const i of linkedItems)Object.assign(i,{product:p.name,teamId:p.teamId,spocId:p.spocId});
   const analysisJobs=linkedItems.length?await persistInventoryAndQueueImpact(linkedItems,'product-ownership-update'):(saveDb(),[]);
   const criticalAdvisorySync=criticalAdvisoryModuleEnabled()?discoverCriticalCases({db,crypto,user:{id:'system',displayName:'Product ownership synchronization'},timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'}):{created:0,updated:0,unmatched:0,disabled:true};if(criticalAdvisorySync.created||criticalAdvisorySync.updated)saveDb();
   return send(res,200,{ok:true,product:p,analysisQueued:analysisJobs.length>0,analysisJobs,criticalAdvisorySync});
  }
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/products/')){
   if(!requireRole(a,res,['admin']))return;
   const id=u.pathname.split('/').pop(),p=(db.products||[]).find(x=>x.id===id);
   if(!p)return send(res,404,{error:'Product not found.'});
   const linkedInventory=[...(db.inventory||[]),...(db.onPremInventory||[])].filter(x=>String(x.productId||x.productMasterId||'')===id||norm(x.product)===norm(p.name));
   const inventoryIds=new Set(linkedInventory.map(x=>String(x.id||'')));
   const linkedResults=(db.results||[]).filter(x=>String(x.productId||x.productMasterId||'')===id||inventoryIds.has(String(x.inventoryItemId||''))||(String(x.teamId||'')===String(p.teamId||'')&&norm(x.product)===norm(p.name)));
   db.inventory=(db.inventory||[]).filter(x=>!linkedInventory.includes(x));db.onPremInventory=(db.onPremInventory||[]).filter(x=>!linkedInventory.includes(x));
   db.results=(db.results||[]).filter(x=>!linkedResults.includes(x));db.products=(db.products||[]).filter(x=>String(x.id)!==id);
   const owner=users.find(x=>String(x.id)===String(p.spocId||'')),team=teams.find(x=>String(x.id)===String(p.teamId||''));
   const teamHasProducts=team&&(db.products||[]).some(x=>String(x.teamId||'')===String(team.id));
   const teamHasOtherMembers=team&&users.some(x=>x.id!==owner?.id&&(x.teamIds||[]).includes(team.id));
   const removedTeam=!!team&&!teamHasProducts&&!teamHasOtherMembers;
   if(removedTeam){teams=teams.filter(x=>x.id!==team.id);users.forEach(x=>x.teamIds=(x.teamIds||[]).filter(teamId=>teamId!==team.id));}
   const ownerHasResponsibilities=owner&&((owner.teamIds||[]).length||(db.products||[]).some(x=>x.spocId===owner.id)||(db.inventory||[]).some(x=>x.spocId===owner.id)||(db.onPremInventory||[]).some(x=>x.spocId===owner.id)||(db.results||[]).some(x=>x.assignedTo===owner.id));
   const removedOwner=!!owner&&!ownerHasResponsibilities&&!['admin','superadmin'].includes(owner.role)&&owner.id!==a.user.id;
   if(removedOwner){users=users.filter(x=>x.id!==owner.id);await revokeSessionsForUser(owner.id);}
   write(TEAMS,teams);write(USERS,users);saveDb();
   return send(res,200,{ok:true,deleted:{product:1,inventory:linkedInventory.length,impactFindings:linkedResults.length,team:removedTeam?1:0,user:removedOwner?1:0}});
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
   for(const x of items){
    const component=String(x.component||'').trim(),deployment=String(x.deployment||'');
    if(!component)return send(res,400,{error:'Every component must have a name.'});
    if(!['SaaS','On-premise','Both','None'].includes(deployment))return send(res,400,{error:'Select SaaS, On-premise, Both or None for every component.'});
    const k=norm(component);if(existing.has(k)||batch.has(k))return send(res,409,{error:`Duplicate component "${component}" for ${product.name}.`});batch.add(k);
    for(const scope of (deployment==='None'?[]:deployment==='Both'?['SaaS','On-premise']:[deployment])){
      const prefix=scope==='SaaS'?'saas':'onPrem',ownerTeamId=String(x[prefix+'TeamId']||team.id),ownerSpocId=String(x[prefix+'SpocId']||spoc.id);
      const ownerTeam=teams.find(row=>String(row.id)===ownerTeamId),ownerSpoc=users.find(row=>String(row.id)===ownerSpocId&&row.active!==false&&(row.teamIds||[]).some(id=>String(id)===ownerTeamId));
      if(!ownerTeam||!ownerSpoc)return send(res,400,{error:scope+' ownership requires a valid team and active SPOC belonging to that team.'});
    }
   }
   const added=items.map(x=>{
    const deployment=String(x.deployment),saasTeamId=deployment==='None'?'':String(x.saasTeamId||team.id),saasSpocId=deployment==='None'?'':String(x.saasSpocId||spoc.id),onPremTeamId=deployment==='None'?'':String(x.onPremTeamId||team.id),onPremSpocId=deployment==='None'?'':String(x.onPremSpocId||spoc.id);
    return {id:crypto.randomUUID(),productId:product.id,product:product.name,component:String(x.component).trim(),version:String(x.version||'').trim(),usedFor:String(x.usedFor||'').trim(),environment:String(x.environment||'').trim(),deployment,teamId:deployment==='None'?team.id:deployment==='On-premise'?onPremTeamId:saasTeamId,spocId:deployment==='None'?spoc.id:deployment==='On-premise'?onPremSpocId:saasSpocId,saasTeamId,saasSpocId,onPremTeamId,onPremSpocId};
   });
   db.inventory.push(...added);const analysisJobs=await persistInventoryAndQueueImpact(added,'inventory-add');
   const criticalAdvisorySync=criticalAdvisoryModuleEnabled()?discoverCriticalCases({db,crypto,user:{id:'system',displayName:'Inventory synchronization'},timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'}):{created:0,updated:0,unmatched:0,disabled:true};if(criticalAdvisorySync.created||criticalAdvisorySync.updated)saveDb();
   return send(res,201,{ok:true,imported:added.length,analysisQueued:true,analysisJobs,criticalAdvisorySync,items:added});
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
   const deployment=String(b.deployment||item.deployment||'SaaS');if(!['SaaS','On-premise','Both','None'].includes(deployment))return send(res,400,{error:'Select SaaS, On-premise, Both or None for component deployment.'});
   const saasTeamId=deployment==='None'?'':String(b.saasTeamId||team.id),saasSpocId=deployment==='None'?'':String(b.saasSpocId||spoc.id),onPremTeamId=deployment==='None'?'':String(b.onPremTeamId||team.id),onPremSpocId=deployment==='None'?'':String(b.onPremSpocId||spoc.id);
   for(const scope of (deployment==='None'?[]:deployment==='Both'?['SaaS','On-premise']:[deployment])){
    const ownerTeamId=scope==='SaaS'?saasTeamId:onPremTeamId,ownerSpocId=scope==='SaaS'?saasSpocId:onPremSpocId;
    const ownerTeam=teams.find(row=>String(row.id)===ownerTeamId),ownerSpoc=users.find(row=>String(row.id)===ownerSpocId&&row.active!==false&&(row.teamIds||[]).some(id=>String(id)===ownerTeamId));
    if(!ownerTeam||!ownerSpoc)return send(res,400,{error:scope+' ownership requires a valid team and active SPOC belonging to that team.'});
   }
   Object.assign(item,{productId:product.id,product:product.name,component,version:String(b.version||'').trim(),usedFor:String(b.usedFor||'').trim(),environment:String(b.environment||'').trim(),deployment,teamId:deployment==='None'?team.id:deployment==='On-premise'?onPremTeamId:saasTeamId,spocId:deployment==='None'?spoc.id:deployment==='On-premise'?onPremSpocId:saasSpocId,saasTeamId,saasSpocId,onPremTeamId,onPremSpocId});
   const analysisJobs=await persistInventoryAndQueueImpact([item],'inventory-update');
   const criticalAdvisorySync=criticalAdvisoryModuleEnabled()?discoverCriticalCases({db,crypto,user:{id:'system',displayName:'Inventory synchronization'},timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'}):{created:0,updated:0,unmatched:0,disabled:true};if(criticalAdvisorySync.created||criticalAdvisorySync.updated)saveDb();
   return send(res,200,{ok:true,item,analysisQueued:true,analysisJobs,criticalAdvisorySync});
  }
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/inventory-items/')){
   if(!requireRole(a,res,['admin','analyst']))return;
   const id=u.pathname.split('/').pop(),removed=db.inventory.find(x=>x.id===id);
   if(!removed)return send(res,404,{error:'Inventory component not found.'});
   archiveInventoryFindings(db,removed,appendRemediationAudit);db.inventory=db.inventory.filter(x=>x.id!==id);saveDb();if(postgresStateStore.enabled){await postgresStateStore.flush();await postgresStateStore.deleteInventoryItems([id])}return send(res,200,{ok:true,scanRequired:true});
  }
  if(req.method==='GET'&&u.pathname==='/api/impact-results'){
   const elevated=isCrossTeamUser(a.user),allowed=userTeamSet(a.user);
   const requestedTeam=String(u.searchParams.get('teamId')||'');
   if(requestedTeam&&!elevated&&!allowed.has(requestedTeam))return send(res,403,{error:'You can only view findings for your assigned teams.'});
   const queryOptions={
    includeAll:elevated,
    teamIds:[...allowed],
    teamId:requestedTeam,
    verdict:String(u.searchParams.get('verdict')||''),
    status:String(u.searchParams.get('status')||''),
    search:String(u.searchParams.get('q')||''),
    page:Number(u.searchParams.get('page')||1),
    pageSize:Number(u.searchParams.get('pageSize')||50),
    sort:String(u.searchParams.get('sort')||'updated_at'),
    direction:String(u.searchParams.get('direction')||'desc'),
    dateFrom:String(u.searchParams.get('dateFrom')||''),
    dateTo:String(u.searchParams.get('dateTo')||'')
   };
   const view=String(u.searchParams.get('view')||'component')==='individual'?'individual':'component';
   let scopedResults;
   if(postgresStateStore.enabled){
    const allRows=[];
    let currentPage=1,totalRows=0;
    do{
     const pageResult=await postgresStateStore.listImpactResults({...queryOptions,verdict:'',status:'',search:'',dateFrom:'',dateTo:'',page:currentPage,pageSize:200});
     allRows.push(...(pageResult.items||[]));
     totalRows=Number(pageResult.total)||0;
     currentPage+=1;
    }while(allRows.length<totalRows&&currentPage<=Math.ceil(totalRows/200)+1);
    scopedResults=allRows;
   }else scopedResults=teamScopedResults(a.user);

   const filtered=scopedResults.filter(row=>
    (!requestedTeam||String(row.teamId||'')===requestedTeam)&&
    (!queryOptions.verdict||row.verdict===queryOptions.verdict)&&
    (!queryOptions.status||String(row.status||'Open')===queryOptions.status)&&
    (!queryOptions.search||[row.cve,row.component,row.product,row.matched].join(' ').toLowerCase().includes(queryOptions.search.toLowerCase()))&&
    (!queryOptions.dateFrom||String(row.publishedDate||row.reportedDate||'').slice(0,10)>=queryOptions.dateFrom)&&
    (!queryOptions.dateTo||String(row.publishedDate||row.reportedDate||'').slice(0,10)<=queryOptions.dateTo)
   );
   const prioritized=prioritizeComponentRemediation(scopedResults,{isActionableVerdict});
   const filteredIds=new Set(filtered.map(row=>String(row.id||row.trackingKey||'')));
   const priorityByFindingId=new Map(prioritized.map(row=>[String(row.id||row.trackingKey||''),row]));
   const page=Math.max(1,queryOptions.page),pageSize=Math.min(200,Math.max(1,queryOptions.pageSize));
   const dateValue=row=>Date.parse(row?.reportedDate||row?.publishedDate||row?.identifiedAt||'')||0;
   if(view==='component'){
    const groups=new Map();
    for(const row of prioritized){
     const key=componentTrackKey(row);
     const group=groups.get(key)||[];
     group.push(row);
     groups.set(key,group);
    }
    const componentRows=[...groups.values()].map(rows=>{
     const ordered=[...rows].sort((a,b)=>dateValue(b)-dateValue(a));
     const primary=ordered.find(row=>row.isPrimaryRemediationAssignment)||ordered[0];
     const summary=summarizeComponentRemediation(ordered);
     return {...primary,componentRemediationSummary:summary,componentCveCount:ordered.length,isComponentGroup:ordered.length>1,
      primaryRemediationCve:primary?.isPrimaryRemediationAssignment?(primary.cve||primary.advisoryId||''):'',remediationCycleId:primary?.remediationCycleId||'',remediationCycleStatus:primary?.remediationCycleStatus||'No Active Cycle',componentFindingIds:ordered.map(row=>row.id).filter(Boolean),activeCycleFindingIds:ordered.filter(row=>primary?.remediationCycleId&&row.remediationCycleId===primary.remediationCycleId&&row.remediationCycleStatus==='Active'&&row.remediationAssignmentPriority!=='No Active Assignment').map(row=>row.id).filter(Boolean),
      componentBackgroundFindings:ordered.filter(row=>row.id!==primary?.id).map(row=>({id:row.id,cve:row.cve||row.advisoryId||'',reportedDate:row.reportedDate||row.publishedDate||'',status:row.status||'Open',priority:row.priority||'Unrated',discoveryBatchId:row.discoveryBatchId||'',discoveryBatchAt:row.discoveryBatchAt||'',discoveryReviewStatus:row.discoveryReviewStatus||'Reviewed',discoveryReviewedAt:row.discoveryReviewedAt||''}))};
    }).filter(group=>group.componentFindingIds.some(id=>filteredIds.has(String(id)))||filteredIds.has(String(group.id||''))).sort((a,b)=>dateValue(b)-dateValue(a));
    const items=componentRows.slice((page-1)*pageSize,page*pageSize);
    return send(res,200,{items,total:componentRows.length,totalFindings:filtered.length,page,pageSize,view,updatedAt:db.updatedAt||null});
   }
   const individualRows=filtered.map(row=>priorityByFindingId.get(String(row.id||row.trackingKey||''))||row);
   const sorted=['status','published_date','assignment_priority'].includes(queryOptions.sort)?[...individualRows].sort((left,right)=>{
    if(queryOptions.sort==='assignment_priority'){
     const priorityComparison=Number(left.isPrimaryCriticalAssignment===true)-Number(right.isPrimaryCriticalAssignment===true);
     if(priorityComparison)return queryOptions.direction==='asc'?priorityComparison:-priorityComparison;
     const dateComparison=dateValue(left)-dateValue(right);
     return queryOptions.direction==='asc'?dateComparison:-dateComparison;
    }
    if(queryOptions.sort==='published_date'){
     const comparison=dateValue(left)-dateValue(right);
     return queryOptions.direction==='asc'?comparison:-comparison;
    }
    const normalizeStatus=value=>['Patched','Validation Pending'].includes(String(value||''))?'Patch Applied':String(value||'Open');
    const comparison=normalizeStatus(left.status).localeCompare(normalizeStatus(right.status),undefined,{sensitivity:'base'});
    return queryOptions.direction==='asc'?comparison:-comparison;
   }):individualRows;
   const items=sorted.slice((page-1)*pageSize,page*pageSize);
   return send(res,200,{items,total:filtered.length,page,pageSize,view,totalFindings:filtered.length,updatedAt:db.updatedAt||null});
  }
  if(req.method==='GET'&&u.pathname==='/api/inventory-impact-refresh'){
   const snapshot=impactScanScheduler.snapshot(),requestedJobId=String(u.searchParams.get('jobId')||'');
   if(!requestedJobId||requestedJobId!==String(snapshot.jobId||''))return send(res,409,{error:'The requested inventory scan is no longer the latest job. Refresh the workspace and retry.'});
   if(snapshot.status!=='Completed')return send(res,409,{error:'Inventory impact analysis has not completed yet.',status:snapshot.status});
   if(!snapshot.product||!Array.isArray(snapshot.components)||!snapshot.components.length)return send(res,409,{error:'This scan updates the full workspace and requires a full data refresh.'});
   const payload=buildInventoryImpactRefreshPayload({snapshot,db,user:a.user,teamScopedResults,isCrossTeamUser,userTeamSet,norm});
   return send(res,200,payload);
  }
  if(req.method==='GET'&&u.pathname==='/api/inventory-analysis-status'){
   const requested=new Set(String(u.searchParams.get('ids')||'').split(',').map(value=>value.trim()).filter(Boolean).slice(0,500));
   let items,results;
   if(postgresStateStore.enabled){
    // Read analysis state from PostgreSQL, not this process's cached workspace.
    // A different application replica may have completed the durable job.
    const snapshot=await postgresStateStore.getInventoryAnalysisStatus({
     ids:[...requested],
     includeAll:isCrossTeamUser(a.user),
     teamIds:[...userTeamSet(a.user)]
    });
    items=snapshot.items;
    results=snapshot.results;
   }else{
    const visible=item=>isCrossTeamUser(a.user)||userTeamSet(a.user).has(String(item.teamId||''));
    items=[...(db.inventory||[]),...(db.onPremInventory||[])].filter(item=>visible(item)&&(!requested.size||requested.has(String(item.id||''))));
    const ids=new Set(items.map(item=>String(item.id||'')));
    results=teamScopedResults(a.user).filter(row=>ids.has(String(row.inventoryItemId||'')));
   }
   return send(res,200,{ok:true,items,results,updatedAt:db.updatedAt});
  }
  if(req.method==='GET'&&u.pathname==='/api/workspace/revision'){
   const updatedAt=postgresStateStore.enabled?((await postgresStateStore.getWorkspaceUpdatedAt())||db.updatedAt||null):(db.updatedAt||null);
   return send(res,200,{updatedAt});
  }
  if(req.method==='GET'&&u.pathname==='/api/dashboard-data'){
   const dashboard=teamScopedDashboardData(a.user);
   const advisoryFields=['id','advisoryId','cve','component','aliases','severity','cvss','epss','epssPercentile','epssDate','kev','euvd','priority','priorityReason','priorityWatch','source','discoverySources','publishedDate','lastModifiedDate'];
   const resultFields=['id','trackingKey','advisoryId','cve','component','severity','cvss','epss','epssPercentile','epssDate','kev','source','discoverySources','product','matched','version','environment','verdict','versionCheck','status','notes','teamId','assignedTo','updatedAt','priority','exploitationSignal','lastSeenAt','isPrimaryCriticalAssignment','assignmentPriority','primaryCriticalCve'];
   const productFields=['id','name','teamId','spocId','status'];
   const project=(rows,fields)=>rows.map(row=>Object.fromEntries(fields.filter(key=>row[key]!==undefined).map(key=>[key,row[key]])));
   return send(res,200,{
    ...dashboard,
    advisories:project(dashboard.advisories||[],advisoryFields),
    results:project(dashboard.results||[],resultFields),
    products:project(dashboard.products||[],productFields),
    inventory:[],
    inventoryCount:(dashboard.inventory||[]).length,
    onPremInventory:[]
   });
  }
  if(req.method==='GET'&&u.pathname==='/api/dashboard-summary'){
   const dashboard=teamScopedDashboardData(a.user);
   const advisories=Array.isArray(dashboard.advisories)?dashboard.advisories:[];
   const rawResults=Array.isArray(dashboard.results)?dashboard.results:[];
   const inventory=Array.isArray(dashboard.inventory)?dashboard.inventory:[];
   const onPremInventory=Array.isArray(dashboard.onPremInventory)?dashboard.onPremInventory:[];
   const teams=Array.isArray(dashboard.teams)?dashboard.teams:[];
   const products=Array.isArray(dashboard.products)?dashboard.products:[];
   // Normalize legacy inventory ID aliases and resolve ownership from inventory first,
   // then the result's explicit team, then the owning product master.
   const results=normalizeDashboardResults({results:rawResults,inventory,onPremInventory,products,teams});
   const teamById=new Map(teams.map(team=>[String(team.id),team.name||'Unassigned']));
   const remediation=dashboard.remediationSummary||{};
   // Dashboard impact metrics represent affected inventory components, not CVE rows.
   // Keep CVE-level records intact in Recent Findings and remediation history.
   const componentKey=row=>{
    const inventoryId=String(row.inventoryItemId||'').trim();
    if(inventoryId)return 'inventory:'+inventoryId;
    const productId=String(row.productId||row.productMasterId||'').trim();
    const product=productId||norm(row.product||'');
    const component=norm(row.componentId||row.component||'');
    return component?'component:'+product+'|'+component:'result:'+String(row.id||'');
   };
   const uniqueComponentCount=rows=>new Set(rows.map(componentKey)).size;
   const currentInventoryIds=new Set([...inventory,...onPremInventory]
    .map(item=>String(item.id||'').trim()).filter(Boolean));
   const currentInventoryResults=results.filter(row=>currentInventoryIds.has(String(row.inventoryItemId||'').trim()));
   const pendingCveStatuses=new Set(['open','acknowledged','in progress','patch applied','validation pending']);
   const terminalCveStatuses=new Set(['verified patched','not affected','accepted risk','false positive','n/a','closed']);
   const dashboardLifecycleStatuses=new Set(['OPEN','ACKNOWLEDGED','IN PROGRESS','PATCH APPLIED','VALIDATION PENDING','VERIFIED PATCHED','NOT AFFECTED','ACCEPTED RISK','FALSE POSITIVE']);
   const resultActivityAt=row=>Math.max(0,...[
    row.remediationUpdatedAt,row.identifiedAt,row.updatedAt,row.publishedDate,row.reportedDate,row.lastSeenAt
   ].map(value=>Date.parse(value||'')||0));
   let recentResults=[...results].filter(row=>
    (['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(String(row.verdict||'').toUpperCase())||
     dashboardLifecycleStatuses.has(String(row.status||'').trim().toUpperCase()))&&
    String(row.verdict||'').toUpperCase()!=='INVENTORY REMOVED'
   ).sort((left,right)=>Number(right.isPrimaryCriticalAssignment===true)-Number(left.isPrimaryCriticalAssignment===true)||resultActivityAt(right)-resultActivityAt(left)
   ).slice(0,100).map(row=>{
    const cve=String(row.cve||row.advisoryId||'').trim().toUpperCase();
    const component=String(row.component||'').trim().toLowerCase();
    const advisory=advisories.find(item=>
     String(item.cve||item.advisoryId||'').trim().toUpperCase()===cve &&
     String(item.component||'').trim().toLowerCase()===component
    )||advisories.find(item=>String(item.cve||item.advisoryId||'').trim().toUpperCase()===cve);
    return {
     id:row.id,cve:row.cve||row.advisoryId||'',advisoryId:row.advisoryId||'',
     inventoryItemId:row.inventoryItemId||row.inventoryId||row.inventoryComponentId||'',
     productId:row.productId||row.productMasterId||'',deployment:row.deployment||row.scope||'',
     component:row.component||'',product:row.product||'',severity:row.severity||advisory?.severity||'',
     publishedDate:row.publishedDate||row.reportedDate||advisory?.publishedDate||advisory?.publishedAt||advisory?.reportedDate||'',
     reportedDate:row.reportedDate||row.publishedDate||advisory?.reportedDate||advisory?.publishedDate||advisory?.publishedAt||'',
     verdict:row.verdict||'',status:row.status||'Open',priority:row.priority||'',isPrimaryCriticalAssignment:row.isPrimaryCriticalAssignment===true,assignmentPriority:row.assignmentPriority||'Standard',primaryCriticalCve:row.primaryCriticalCve||'',identifiedAt:row.identifiedAt||'',lastSeenAt:row.lastSeenAt||'',updatedAt:row.updatedAt||'',remediationUpdatedAt:row.remediationUpdatedAt||row.updatedAt||'',remediationUpdatedBy:row.remediationUpdatedBy||'',assignedTo:row.assignedTo||'',teamId:row.teamId||'',
     teamName:teamById.get(String(row.teamId||''))||'Unassigned',notes:row.notes||''
    };
   });

   // Aggregate every CVE finding for each current inventory component.
   // A newly discovered actionable CVE must keep the component in Action Required,
   // even when older CVEs on that component are already Verified Patched.
   const currentInventoryById=new Map([...inventory,...onPremInventory]
    .map(item=>[String(item.id||'').trim(),item]).filter(([id])=>id));
   const findingsByInventory=new Map();
   for(const row of results){
    const inventoryId=String(row.inventoryItemId||row.inventoryId||row.inventoryComponentId||'').trim();
    if(!inventoryId||!currentInventoryById.has(inventoryId))continue;
    const rows=findingsByInventory.get(inventoryId)||[];
    rows.push(row);
    findingsByInventory.set(inventoryId,rows);
   }
   const groupMap=new Map();
   const componentRemediationSummaryByInventory=new Map();
   for(const [inventoryId,componentFindings] of findingsByInventory){
    const inventoryItem=currentInventoryById.get(inventoryId);
    const latest=[...componentFindings].sort((left,right)=>
     (Date.parse(right.remediationUpdatedAt||right.identifiedAt||right.updatedAt||right.publishedDate||right.lastSeenAt||'')||0)-
     (Date.parse(left.remediationUpdatedAt||left.identifiedAt||left.updatedAt||left.publishedDate||left.lastSeenAt||'')||0)
    )[0];
    const summary=summarizeComponentRemediation(componentFindings);
    componentRemediationSummaryByInventory.set(inventoryId,summary);
    const teamId=String(inventoryItem.teamId||latest?.teamId||'');
    const status=summary.status;
    const verdict=summary.verdict||'Unknown';
    const key=teamId+'|'+status+'|'+verdict;
    const item=groupMap.get(key)||{teamId,teamName:teamById.get(teamId)||'Unassigned',status,verdict,componentKeys:new Set(),actionRequiredCount:0,cveCount:0,actionableCveCount:0,verifiedPatchedCveCount:0};
    item.componentKeys.add('inventory:'+inventoryId);
    item.actionRequiredCount+=summary.actionRequiredCount;
    item.cveCount+=summary.cveCount;
    item.actionableCveCount+=summary.actionableCount;
    item.verifiedPatchedCveCount+=Number(summary.statusCounts?.['Verified Patched']||0);
    groupMap.set(key,item);
   }
   const teamStatusSummary=[...groupMap.values()].map(({componentKeys,...item})=>({
    ...item,componentKeys:[...componentKeys],count:componentKeys.size
   })).sort((left,right)=>
    left.teamName.localeCompare(right.teamName)||left.status.localeCompare(right.status)||left.verdict.localeCompare(right.verdict)
   );

   // Attach the full component-level aggregate to each recent CVE row.
   // The recent-findings payload is intentionally bounded, but its component
   // status/count must still reflect every CVE linked to that inventory item.
   recentResults=recentResults.map(row=>{
    const summary=componentRemediationSummaryByInventory.get(String(row.inventoryItemId||''));
    return summary?{...row,componentRemediationSummary:summary}:row;
   });

   const cveStatusCounts=new Map();
   currentInventoryResults.forEach(row=>{
    const status=String(row.status||'Open').trim()||'Open';
    cveStatusCounts.set(status,(cveStatusCounts.get(status)||0)+1);
   });
   const cveStatusSummary=[...cveStatusCounts.entries()].map(([status,count])=>({status,count}))
    .sort((left,right)=>right.count-left.count||left.status.localeCompare(right.status));

   const rules=dashboard.priorityRules||{};
   const isKev=row=>row?.kev===true||['yes','true','1'].includes(String(row?.kev||'').toLowerCase());
   const numeric=value=>value!==undefined&&value!==null&&value!==''&&Number.isFinite(Number(value));
   const watchPriority=row=>{
    if(isKev(row))return 'Critical';
    const cvss=numeric(row.cvss)?Number(row.cvss):null;
    const epss=numeric(row.epss)?Number(row.epss):null;
    if(cvss!==null&&cvss>=Number(rules.critical?.cvss??9))return 'Critical';
    if(cvss!==null&&cvss>=Number(rules.high?.cvss??7))return 'High';
    if(epss!==null&&epss>=Number(rules.epssThreshold??0.1))return 'High';
    return '';
   };
   const watchKey=row=>{
    const cve=String(row.cve||row.advisoryId||'').trim().toUpperCase();
    const component=String(row.component||'').trim().toLowerCase();
    return cve?cve+'|'+component:'';
   };
   const advisoryByKey=new Map();
   advisories.forEach(row=>{
    const key=watchKey(row);
    if(key&&!advisoryByKey.has(key))advisoryByKey.set(key,row);
   });
   const matchedAdvisories=new Set();
   const candidates=[];
   const preferred=(value,fallback)=>value!==undefined&&value!==null&&value!==''?value:fallback;
   results.forEach(row=>{
    if(String(row.verdict||'').toUpperCase()==='INVENTORY REMOVED')return;
    const key=watchKey(row),advisory=key?advisoryByKey.get(key):null;
    if(key&&advisory)matchedAdvisories.add(key);
    const merged=advisory?{...advisory,...row}: {...row};
    for(const field of ['cvss','epss','epssPercentile','kev','component','source']){
     merged[field]=preferred(row[field],advisory?.[field]);
    }
    merged.cve=preferred(row.cve,advisory?.cve||advisory?.advisoryId);
    merged.advisoryId=preferred(row.advisoryId,advisory?.advisoryId);
    merged.product=row.product||'—';
    merged.priority=watchPriority(merged);
    if(merged.priority)candidates.push(merged);
   });
   advisoryByKey.forEach((advisory,key)=>{
    if(matchedAdvisories.has(key))return;
    const row={...advisory,product:'—',verdict:'NO PRODUCT USES THIS COMPONENT',status:'Not assessed'};
    row.priority=watchPriority(row);
    if(row.priority)candidates.push(row);
   });
   // Group repeated version descriptions under a canonical component family.
   // Keep different component families separate even when they share a CVE.
   const canonicalWatchComponent=value=>{
    const label=String(value||'').trim().replace(/\s+/g,' ');
    if(!label)return '';
    if(/^microsoft\s+\.net\s+framework\b/i.test(label))return 'Microsoft .NET Framework';
    return label;
   };
   const uniqueWatch=new Map();
   const candidateStrength=row=>[
    row.priority==='Critical'?2:1,
    numeric(row.cvss)?Number(row.cvss):-1,
    numeric(row.epss)?Number(row.epss):-1
   ];
   const stronger=(left,right)=>{
    const a=candidateStrength(left),b=candidateStrength(right);
    for(let index=0;index<a.length;index++){if(a[index]!==b[index])return a[index]>b[index]}
    return false;
   };
   candidates.forEach(row=>{
    const cve=String(row.cve||row.advisoryId||'').trim().toUpperCase();
    const componentFamily=canonicalWatchComponent(row.component);
    const key=(cve||'record:'+String(row.id||uniqueWatch.size))+'|'+componentFamily.toLowerCase();
    let aggregate=uniqueWatch.get(key);
    if(!aggregate){
     aggregate={...row,component:componentFamily||row.component,componentMatches:[],productMatches:[],inventoryMatches:[]};
     uniqueWatch.set(key,aggregate);
    }else if(stronger(row,aggregate)){
     const matches={componentMatches:aggregate.componentMatches,productMatches:aggregate.productMatches,inventoryMatches:aggregate.inventoryMatches};
     Object.assign(aggregate,row,matches,{component:componentFamily||row.component});
    }
    const add=(field,value)=>{
     const label=String(value||'').trim();
     if(label&&!aggregate[field].some(item=>item.toLowerCase()===label.toLowerCase()))aggregate[field].push(label);
    };
    add('componentMatches',row.component);
    add('productMatches',row.product);
    add('inventoryMatches',row.inventoryItemId||row.inventoryId||row.inventoryComponentId);
   });
   const highRisk=[...uniqueWatch.values()].map(row=>({
    ...row,
    componentMatches:row.componentMatches.sort((a,b)=>a.localeCompare(b)),
    productMatches:row.productMatches.sort((a,b)=>a.localeCompare(b))
   })).sort((left,right)=>{
    const priority=(left.priority==='Critical'?0:1)-(right.priority==='Critical'?0:1);
    if(priority)return priority;
    const lc=numeric(left.cvss)?Number(left.cvss):-1,rc=numeric(right.cvss)?Number(right.cvss):-1;
    if(lc!==rc)return rc-lc;
    const le=numeric(left.epss)?Number(left.epss):-1,re=numeric(right.epss)?Number(right.epss):-1;
    return re-le;
   });
   const cveSet=rows=>new Set(rows.map(row=>String(row.cve||row.advisoryId||'').trim().toUpperCase()).filter(Boolean));
   const criticalRows=highRisk.filter(row=>row.priority==='Critical');
   const highRows=highRisk.filter(row=>row.priority==='High');
   const watchlistCounts={
    total:cveSet(highRisk).size,
    criticalHigh:cveSet(highRisk).size,
    critical:cveSet(criticalRows).size,
    high:cveSet(highRows).size,
    kev:cveSet(highRisk.filter(isKev)).size,
    highEpss:cveSet(highRisk.filter(row=>numeric(row.epss)&&Number(row.epss)>=Number(rules.epssThreshold??0.1))).size
   };
   return send(res,200,{
    summary:{
     advisories:advisories.length,
     critical:advisories.filter(row=>String(row.severity||'').toLowerCase()==='critical'||String(row.priority||'').toLowerCase()==='critical'||(numeric(row.cvss)&&Number(row.cvss)>=9)).length,
     inventoryComponents:Number(inventory.length+onPremInventory.length),
     // Security posture KPIs are component-level and use the complete CVE set.
     // A component is only Verified Patched when every linked CVE is Verified Patched;
     // one patched CVE must not mask another unresolved CVE on the same component.
     impacted:new Set([...findingsByInventory].filter(([,componentFindings])=>
      componentFindings.some(row=>String(row.verdict||'').toUpperCase()==='IMPACTED'&&
       !['verified patched','not affected','accepted risk','false positive','n/a','closed'].includes(String(row.status||'Open').trim().toLowerCase()))
     ).map(([inventoryId])=>'inventory:'+inventoryId)).size,
     needsReview:new Set([...findingsByInventory].filter(([,componentFindings])=>
      componentFindings.some(row=>['LIKELY IMPACTED','VERIFY MATCH'].includes(String(row.verdict||'').toUpperCase())&&
       !['verified patched','not affected','accepted risk','false positive','n/a','closed'].includes(String(row.status||'Open').trim().toLowerCase()))
     ).map(([inventoryId])=>'inventory:'+inventoryId)).size,
     verifiedPatched:new Set([...findingsByInventory].filter(([,componentFindings])=>
      componentFindings.length>0&&componentFindings.every(row=>String(row.status||'').trim().toLowerCase()==='verified patched')
     ).map(([inventoryId])=>'inventory:'+inventoryId)).size,
     awaitingVerification:new Set([...findingsByInventory].filter(([,componentFindings])=>
      componentFindings.some(row=>['patch applied','validation pending'].includes(String(row.status||'').trim().toLowerCase()))
     ).map(([inventoryId])=>'inventory:'+inventoryId)).size,
     // Count only N/A findings linked to inventory records that still exist.
     // Historical/orphaned results remain available in Impact Results but do not
     // inflate the current-inventory dashboard KPI.
     totalCves:currentInventoryResults.length,
     impactedCves:currentInventoryResults.filter(row=>String(row.verdict||'').toUpperCase()==='IMPACTED').length,
     needsReviewCves:currentInventoryResults.filter(row=>['LIKELY IMPACTED','VERIFY MATCH'].includes(String(row.verdict||'').toUpperCase())).length,
     actionRequiredCves:currentInventoryResults.filter(row=>pendingCveStatuses.has(String(row.status||'Open').trim().toLowerCase())||(['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(String(row.verdict||'').toUpperCase())&&!terminalCveStatuses.has(String(row.status||'Open').trim().toLowerCase()))).length,
     verifiedPatchedCves:currentInventoryResults.filter(row=>String(row.status||'').trim().toLowerCase()==='verified patched').length,
     naComponents:new Set(results.filter(row=>{
      const inventoryId=String(row.inventoryItemId||'').trim();
      return inventoryId&&currentInventoryIds.has(inventoryId)&&String(row.status||'').trim().toUpperCase()==='N/A';
     }).map(row=>'inventory:'+String(row.inventoryItemId).trim())).size
    },
    teams:teams.map(team=>({id:team.id,name:team.name||'Unassigned'})),
    teamStatusSummary,
    cveStatusSummary,
    watchlist:highRisk.slice(0,500).map(row=>({
     id:row.id||'',cve:row.cve||row.advisoryId||'',advisoryId:row.advisoryId||'',
     component:row.component||'',product:row.product||'—',cvss:row.cvss??null,
     epss:row.epss??null,epssPercentile:row.epssPercentile??null,kev:row.kev||false,
     verdict:row.verdict||'Not assessed',status:row.status||'Open',priority:row.priority,
     source:row.source||'',publishedDate:row.publishedDate||row.reportedDate||''
    })),
    watchlistTotal:highRisk.length,
    watchlistCounts,
    recentResults,
    updatedAt:dashboard.updatedAt||null
   });
  }
  if(req.method==='GET'&&u.pathname==='/api/data'){return send(res,200,teamScopedDashboardData(a.user));}
  if(req.method==='GET'&&u.pathname==='/api/assignees')return send(res,200,{users:users.filter(x=>x.active!==false&&(isCrossTeamUser(a.user)||(x.teamIds||[]).some(id=>userTeamSet(a.user).has(String(id))))).map(cleanUser)});
  if(req.method==='GET'&&u.pathname==='/api/export-results'){const rows=teamScopedResults(a.user).map(r=>({...r,teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',assignedUser:(users.find(x=>x.id===r.assignedTo)||{}).displayName||'',vulnerabilityDescription:r.description||'',affectedVersions:r.affected||'',fixedVersion:r.fixed||'',primaryReference:r.url||'',referenceLinks:(r.references||[]).map(x=>x.url).filter(Boolean).join('\n')}));return download(res,'threat-advisory-impact-report.csv',csvBuffer(rows), 'text/csv; charset=utf-8');}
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
    const deployment=read('deployment','deployment type');if(!['SaaS','On-premise','Both','None'].includes(deployment)){errors.push({row:index+2,error:'Deployment is required and must be SaaS, On-premise, Both or None'});return}
    added.push({id:crypto.randomUUID(),productId:productMaster.id,product:productMaster.name,component,version:read('version'),usedFor:read('usedfor','used for'),environment:read('environment'),deployment,owner:read('owner'),teamId:team.id,spocId:spoc.id,scope:'product'});
   });
   if(errors.length)return send(res,400,{error:'Inventory file validation failed. Correct the listed rows and upload again.',errors,validRows:added.length});
   db.inventory.push(...added);const analysisJobs=await persistInventoryAndQueueImpact(added,'inventory-csv-upload');
   const criticalAdvisorySync=criticalAdvisoryModuleEnabled()?discoverCriticalCases({db,crypto,user:{id:'system',displayName:'Inventory synchronization'},timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'}):{created:0,updated:0,unmatched:0,disabled:true};if(criticalAdvisorySync.created||criticalAdvisorySync.updated)saveDb();
   return send(res,201,{ok:true,imported:added.length,analysisQueued:true,analysisJobs,criticalAdvisorySync,product:productMaster.name,team:team.name,spoc:spoc.displayName,items:added});
  }
  /* inventory-delta-import-with-automatic-analysis-v2 */
  if(req.method==='POST'&&u.pathname==='/api/data'){
   if(!requireRole(a,res,['admin','analyst']))return;
   const b=await body(req),changedItems=[];
   if(Array.isArray(b.advisories)&&isCrossTeamUser(a.user))db.advisories=b.advisories;
   if(Array.isArray(b.inventory)){
    for(const x of b.inventory){
     if(!x.product||!x.component||!teamValid(x.teamId))return send(res,400,{error:'Every inventory row must include Product, Component and a valid Team.'});
     if(x.spocId&&!users.some(u=>u.id===x.spocId&&u.active!==false&&(u.teamIds||[]).includes(x.teamId)))return send(res,400,{error:'Inventory SPOC must be an active member of the selected team.'});
    }
    if(!isCrossTeamUser(a.user)&&b.inventory.some(x=>!userTeamSet(a.user).has(String(x.teamId||''))))return send(res,403,{error:'You can only update inventory for your assigned team.'});
    const previous=new Map((db.inventory||[]).map(item=>[String(item.id||''),item]));
    const incoming=b.inventory.map(raw=>{
     const item={...raw,id:String(raw.id||crypto.randomUUID())},old=previous.get(item.id);
     if(old&&inventoryFingerprint(old)===inventoryFingerprint(item)){
      return {...item,updatedAt:old.updatedAt,analysisStatus:old.analysisStatus,analysisError:old.analysisError,analysisRequestedAt:old.analysisRequestedAt,analysisStartedAt:old.analysisStartedAt,analysisCompletedAt:old.analysisCompletedAt,analysisFailedAt:old.analysisFailedAt,analysisMatchCount:old.analysisMatchCount};
     }
     changedItems.push(item);return item;
    });
    db.inventory=isCrossTeamUser(a.user)?incoming:[...(db.inventory||[]).filter(x=>!userTeamSet(a.user).has(String(x.teamId||''))),...incoming];
   }
   if(Array.isArray(b.onPremInventory)){
    for(const x of b.onPremInventory){if(!x.product||!x.component||!teamValid(x.teamId))return send(res,400,{error:'Every on-premises inventory row must include Product, Component and a valid Team.'})}
    if(!isCrossTeamUser(a.user)&&b.onPremInventory.some(x=>!userTeamSet(a.user).has(String(x.teamId||''))))return send(res,403,{error:'You can only update on-premises inventory for your assigned team.'});
    const previous=new Map((db.onPremInventory||[]).map(item=>[String(item.id||''),item]));
    const incoming=b.onPremInventory.map(raw=>{
     const item={...raw,id:String(raw.id||crypto.randomUUID()),scope:'onprem'},old=previous.get(item.id);
     if(old&&inventoryFingerprint(old)===inventoryFingerprint(item)){
      return {...item,updatedAt:old.updatedAt,analysisStatus:old.analysisStatus,analysisError:old.analysisError,analysisRequestedAt:old.analysisRequestedAt,analysisStartedAt:old.analysisStartedAt,analysisCompletedAt:old.analysisCompletedAt,analysisFailedAt:old.analysisFailedAt,analysisMatchCount:old.analysisMatchCount};
     }
     changedItems.push(item);return item;
    });
    db.onPremInventory=isCrossTeamUser(a.user)?incoming:[...(db.onPremInventory||[]).filter(x=>!userTeamSet(a.user).has(String(x.teamId||''))),...incoming];
   }
   const analysisJobs=changedItems.length?await persistInventoryAndQueueImpact(changedItems,'inventory-data-import'):(saveDb(),[]);
   return send(res,200,{ok:true,analysisQueued:analysisJobs.length>0,analysisItems:changedItems,analysisJobs});
  }
  if(req.method==='POST'&&u.pathname==='/api/scan'){ if(!requireRole(a,res,['admin','analyst','superadmin']))return; const job=impactScanScheduler.queueImpactScanJob({source:'manual'}); const completed=await impactScanScheduler.waitForJob(job.jobId); if(completed.status!=='Completed')return send(res,500,{error:completed.lastError||'Impact scan failed.',jobId:job.jobId,scanStatus:impactScanScheduler.snapshot()}); return send(res,200,{ok:true,results:teamScopedResults(a.user),updatedAt:db.updatedAt,jobId:job.jobId});}
  if(req.method==='POST'&&u.pathname==='/api/impact-discovery/review'){
   if(!requireRole(a,res,['admin','analyst']))return;
   const b=await body(req),findingId=String(b.id||'').trim(),finding=db.results.find(item=>String(item.id||'')===findingId);
   if(!finding||(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(finding.teamId||''))))return send(res,404,{error:'Finding not found.'});
   if(String(finding.discoveryReviewStatus||'Reviewed')!=='New')return send(res,409,{error:'This discovery has already been reviewed.'});
   const now=new Date().toISOString();
   finding.discoveryReviewStatus='Reviewed';finding.discoveryReviewedAt=now;finding.discoveryReviewedBy=String(a.user.displayName||a.user.username||a.user.email||a.user.id||'');
   appendRemediationAudit(finding,'New CVE reviewed',{status:finding.status||'Open',changedBy:finding.discoveryReviewedBy,changedById:a.user.id||'',reason:'The assigned owner reviewed this newly discovered CVE and its advisory references.'});
   saveDb();
   return send(res,200,{ok:true,result:{id:finding.id,discoveryReviewStatus:finding.discoveryReviewStatus,discoveryReviewedAt:finding.discoveryReviewedAt}});
  }
  if(req.method==='POST'&&u.pathname==='/api/result'){if(!requireRole(a,res,['admin','analyst']))return;const b=await body(req),r=db.results.find(x=>x.id===b.id);if(!r||(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(r.teamId||''))))return send(res,404,{error:'Finding not found'});if(b.teamId!==undefined&&!teamValid(b.teamId))return send(res,400,{error:'Selected team does not exist'});if(b.teamId!==undefined&&!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(b.teamId)))return send(res,403,{error:'You can only update findings for your assigned team.'});if(b.status==='Verified Patched')return send(res,400,{error:'Verified Patched is assigned automatically only after inventory confirms the reported patch version.'});if(b.status==='Patched'||b.status==='Validation Pending')b.status='Patch Applied';if(b.status==='Patch Applied'){const pv=String(b.patchedVersion||'').trim();if(!pv)return send(res,400,{error:'Enter the patched version before submitting this remediation status.'});const fixed=String(r.fixed||'').trim(),simple=/^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$/;if(fixed&&simple.test(fixed)&&simple.test(pv)&&verCmp(pv,fixed)<0)return send(res,400,{error:'The reported patched version '+pv+' is below the vendor fixed version '+fixed+'.'});b.patchedVersion=pv;r.patchReportedAt=new Date().toISOString();r.patchReportedBy=a.user.username||a.user.displayName||'';r.patchVerificationStatus=fixed&&simple.test(fixed)?'Awaiting inventory confirmation':(fixed?'Manual validation required: fixed version is not directly comparable':'Vendor fixed version unavailable; manual validation required');}else if(b.patchedVersion!==undefined)b.patchedVersion=String(b.patchedVersion||'').trim();const before={status:r.status||'Open',notes:r.notes||'',patchedVersion:r.patchedVersion||'',teamId:r.teamId||'',assignedTo:r.assignedTo||''};for(const k of ['status','notes','patchedVersion','teamId','reason'])if(b[k]!==undefined)r[k]=b[k];r.updatedAt=new Date().toISOString();const changed=before.status!==(r.status||'Open')||before.notes!==(r.notes||'')||before.patchedVersion!==(r.patchedVersion||'')||before.teamId!==(r.teamId||'')||before.assignedTo!==(r.assignedTo||'')||Boolean(b.reason);if(changed){const actor=cleanUser(a.user);const event={id:crypto.randomUUID(),resultId:r.id,cve:r.cve||r.advisoryId||'',component:r.component||'',product:r.product||'',teamId:r.teamId||'',teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',assignedTo:(users.find(x=>x.id===r.assignedTo)||{}).displayName||'',status:r.status||'Open',previousStatus:before.status,comment:r.notes||'',patchedVersion:r.patchedVersion||'',inventoryVersion:r.version||'',vendorFixedVersion:r.fixed||'',patchVerificationStatus:r.patchVerificationStatus||'',reason:r.reason||'',changedBy:actor.displayName||actor.username,changedAt:r.updatedAt};db.auditLog.unshift(event);db.auditLog=db.auditLog.slice(0,5000)}/* inventory-version-auto-update-v1 */
const inventoryReportVersion=String(r.patchedVersion||'').trim();
if(r.status==='Patch Applied'&&inventoryReportVersion){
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
  db.auditLog.unshift({id:crypto.randomUUID(),event:'Product Inventory version updated',action:'Version Updated',resultId:r.id,cve:r.cve||r.advisoryId||'',product:inventoryTarget.product||r.product||'',component:inventoryTarget.component||r.matched||r.component||'',environment:inventoryTarget.environment||r.environment||'unspecified',teamId:r.teamId||'',teamName:(teams.find(t=>t.id===r.teamId)||{}).name||'Unassigned',previousStatus:before.status,status:r.status||'Open',previousVersion:previousInventoryVersion,newVersion:inventoryReportVersion,changedBy:r.patchReportedBy||'Assigned owning team',changedAt:inventoryVersionUpdateAt,source:'Impact Results patch report'});
  db.auditLog=db.auditLog.slice(0,5000);
 }
 r.inventoryPreviousVersion=previousInventoryVersion;
 r.inventoryVersion=inventoryReportVersion;
 r.inventoryVersionUpdatedAt=inventoryTarget.versionUpdatedAt||inventoryVersionUpdateAt;
}
r.remediationUpdatedBy=String((typeof a!=='undefined'&&a&&a.user&&(a.user.displayName||a.user.username||a.user.email||a.user.id))||'Authenticated application user');r.remediationUpdatedById=String((typeof a!=='undefined'&&a&&a.user&&a.user.id)||'');r.remediationUpdatedAt=new Date().toISOString();r.patchReportedBy=r.patchReportedBy||r.remediationUpdatedBy;for(const event of db.auditLog||[])if(event.resultId===r.id&&event.event==='Product Inventory version updated'&&event.changedBy==='Assigned owning team')event.changedBy=r.remediationUpdatedBy;const remediationLastStatusEvent=(db.auditLog||[]).filter(x=>x.resultId===r.id&&x.status).sort((x,y)=>Date.parse(y.changedAt||0)-Date.parse(x.changedAt||0))[0],remediationPriorStatus=remediationLastStatusEvent?.status||'Open';if(remediationPriorStatus!==String(r.status||'')){const remediationEventName=r.status==='Acknowledged'?'Acknowledged':r.status==='Verified Patched'?'Patch verified':remediationPriorStatus==='Verified Patched'&&r.status==='Open'?'Finding reopened':'Status updated';appendRemediationAudit(r,remediationEventName,{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:r.status==='Acknowledged'?'The assigned owner acknowledged the finding.':''});if(r.status==='Acknowledged')r.acknowledgedAt=r.remediationUpdatedAt;if(['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(r.status||''))&&!['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(remediationPriorStatus||'')))appendRemediationAudit(r,'Finding closed',{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:r.status==='Verified Patched'?'The latest inventory/CVE verification confirmed the patch.':'The finding moved to a terminal remediation status.'});if(['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(remediationPriorStatus||''))&&!['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(r.status||''))&&!(remediationPriorStatus==='Verified Patched'&&r.status==='Open'))appendRemediationAudit(r,'Finding reopened',{previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:'The finding was moved from a terminal state back into active remediation.'});}const remediationLastPatchEvent=(db.auditLog||[]).filter(x=>x.resultId===r.id&&x.event==='Patch details submitted').sort((x,y)=>Date.parse(y.changedAt||0)-Date.parse(x.changedAt||0))[0];if((r.patchedVersion&&String(remediationLastPatchEvent?.patchedVersion||'')!==String(r.patchedVersion))||(r.status==='Patch Applied'&&remediationPriorStatus!=='Patch Applied'))appendRemediationAudit(r,'Patch details submitted',{patchedVersion:r.patchedVersion||'',previousStatus:remediationPriorStatus,status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes||'',reason:'The owning team submitted remediation details.'});const remediationLastNoteEvent=(db.auditLog||[]).find(x=>x.resultId===r.id&&x.event==='Remediation update saved');if(r.notes&&remediationLastNoteEvent?.comment!==r.notes)appendRemediationAudit(r,'Remediation update saved',{status:r.status,changedBy:r.remediationUpdatedBy,changedById:r.remediationUpdatedById,comment:r.notes});db.results=prioritizeCriticalCveAssignments(db.results,{isActionableVerdict});db.results=assignComponentRemediationCycles(db.results,{isActionableVerdict,trackKeyFor:componentTrackKey});saveDb();const persisted=read(DB,null);if(!persisted||!Array.isArray(persisted.results)||!persisted.results.some(x=>x.id===r.id&&x.status===r.status&&x.notes===r.notes&&x.patchedVersion===r.patchedVersion))return send(res,500,{error:'Remediation update could not be confirmed on disk. Please retry.'});return send(res,200,{ok:true,updatedAt:db.updatedAt,result:{...r}})}
  if(req.method==='GET'&&u.pathname==='/api/remediation/history'){
   const resultId=String(u.searchParams.get('resultId')||'').trim();
   if(!resultId)return send(res,400,{error:'Finding ID is required.'});
   const target=(db.results||[]).find(item=>String(item.id||'')===resultId);
   if(!target||(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(target.teamId||''))))return send(res,404,{error:'Finding not found.'});
   const items=(db.auditLog||[]).filter(event=>String(event.resultId||'')===resultId)
    .sort((left,right)=>Date.parse(right.changedAt||right.createdAt||0)-Date.parse(left.changedAt||left.createdAt||0))
    .slice(0,100);
   return send(res,200,{items});
  }
  if(req.method==='GET'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const visible=a.user.role==='superadmin'?users:users.filter(x=>!['admin','superadmin'].includes(x.role)||x.id===a.user.id);return send(res,200,{users:visible.map(cleanUser),teams})}
  if(req.method==='POST'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const b=await body(req),allowed=a.user.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer'];if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Username and password (minimum 10 characters) are required.'});if(users.some(x=>norm(x.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(!allowed.includes(b.role))return send(res,403,{error:'Only a Super Admin can create Admin or Super Admin accounts.'});if(b.email&&!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.email))return send(res,400,{error:'Enter a valid email address.'});if(b.email&&users.some(x=>norm(x.email)===norm(b.email)))return send(res,409,{error:'Email address is already assigned to another user.'});if(b.teamIds!==undefined&&!Array.isArray(b.teamIds))return send(res,400,{error:'Team assignments must be an array.'});const teamIds=[...new Set((b.teamIds||[]).map(String))];if(teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});const h=hash(b.password),nu={id:crypto.randomUUID(),username:String(b.username).trim(),displayName:b.displayName||b.username,email:String(b.email||'').trim(),role:b.role,teamIds,isSpoc:!!b.isSpoc,active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash};users.push(nu);write(USERS,users);return send(res,200,{ok:true,user:cleanUser(nu)})}
  if(req.method==='PUT'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),x=users.find(x=>x.id===id);if(!x)return send(res,404,{error:'User not found'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(x.role))return send(res,403,{error:'Only a Super Admin can modify Admin or Super Admin accounts.'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(b.role))return send(res,403,{error:'Only a Super Admin can assign Admin or Super Admin roles.'});if(id===a.user.id&&b.active===false)return send(res,400,{error:'You cannot disable your own account.'});if(x.role==='superadmin'&&a.user.role==='superadmin'&&((b.role&&b.role!=='superadmin')||b.active===false)&&users.filter(u=>u.role==='superadmin'&&u.active!==false).length<=1)return send(res,409,{error:'At least one active Super Admin must remain.'});if(b.username&&users.some(y=>y.id!==id&&norm(y.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(b.email&&users.some(y=>y.id!==id&&norm(y.email)===norm(b.email)))return send(res,409,{error:'Email address is already assigned to another user.'});if(b.role&&!['superadmin','admin','analyst','viewer'].includes(b.role))return send(res,400,{error:'Invalid role.'});if(b.teamIds!==undefined&&!Array.isArray(b.teamIds))return send(res,400,{error:'Team assignments must be an array.'});const nextTeamIds=b.teamIds===undefined?(x.teamIds||[]):[...new Set(b.teamIds.map(String))];if(nextTeamIds.some(teamId=>!teamValid(teamId)))return send(res,400,{error:'Invalid team assignment.'});const removedTeamIds=(x.teamIds||[]).filter(teamId=>!nextTeamIds.includes(teamId));if(removedTeamIds.length){const productOwnership=(db.products||[]).filter(item=>item.spocId===id&&removedTeamIds.includes(String(item.teamId||'')));const inventoryOwnership=[...(db.inventory||[]),...(db.onPremInventory||[])].filter(item=>item.spocId===id&&removedTeamIds.includes(String(item.teamId||'')));const assignedFindings=(db.results||[]).filter(item=>item.assignedTo===id&&removedTeamIds.includes(String(item.teamId||'')));if(productOwnership.length||inventoryOwnership.length||assignedFindings.length)return send(res,409,{error:'Cannot remove this user from the selected team(s) while they own '+productOwnership.length+' product(s), '+inventoryOwnership.length+' inventory component(s), or '+assignedFindings.length+' assigned finding(s). Reassign ownership first.'});}for(const k of ['username','displayName','email','role','active','isSpoc'])if(b[k]!==undefined)x[k]=b[k];if(b.teamIds!==undefined)x.teamIds=nextTeamIds;if(b.password){if(String(b.password).length<10)return send(res,400,{error:'Password must be at least 10 characters.'});setPassword(x,b.password)}write(USERS,users);return send(res,200,{ok:true,user:cleanUser(x)})}
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/users/')){
   if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),target=users.find(x=>x.id===id);
   if(!target)return send(res,404,{error:'User not found'});if(id===a.user.id)return send(res,400,{error:'You cannot remove your own account.'});
   if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(target.role))return send(res,403,{error:'Only a Super Admin can remove Admin or Super Admin accounts.'});
   if(target.role==='superadmin'&&users.filter(x=>x.role==='superadmin'&&x.active!==false).length<=1)return send(res,409,{error:'At least one active Super Admin must remain.'});
   const ownedProducts=(db.products||[]).filter(x=>String(x.spocId||'')===id),productIds=new Set(ownedProducts.map(x=>String(x.id)));
   const linkedInventory=[...(db.inventory||[]),...(db.onPremInventory||[])].filter(x=>String(x.spocId||'')===id||productIds.has(String(x.productId||x.productMasterId||'')));
   const inventoryIds=new Set(linkedInventory.map(x=>String(x.id||'')));
   const linkedResults=(db.results||[]).filter(x=>String(x.assignedTo||'')===id||productIds.has(String(x.productId||x.productMasterId||''))||inventoryIds.has(String(x.inventoryItemId||'')));
   db.products=(db.products||[]).filter(x=>!ownedProducts.includes(x));db.inventory=(db.inventory||[]).filter(x=>!linkedInventory.includes(x));db.onPremInventory=(db.onPremInventory||[]).filter(x=>!linkedInventory.includes(x));db.results=(db.results||[]).filter(x=>!linkedResults.includes(x));
   users=users.filter(x=>x.id!==id);
   const removedTeamIds=new Set(ownedProducts.map(x=>String(x.teamId||'')));
   teams=teams.filter(team=>!removedTeamIds.has(String(team.id))||(db.products||[]).some(x=>String(x.teamId||'')===String(team.id))||users.some(x=>(x.teamIds||[]).includes(team.id)));
   users.forEach(x=>x.teamIds=(x.teamIds||[]).filter(teamId=>teams.some(team=>team.id===teamId)));
   write(TEAMS,teams);write(USERS,users);saveDb();await revokeSessionsForUser(id);
   return send(res,200,{ok:true,deleted:{user:1,products:ownedProducts.length,inventory:linkedInventory.length,impactFindings:linkedResults.length}});
  }
  if(req.method==='GET'&&u.pathname==='/api/teams'){return send(res,200,{teams:isCrossTeamUser(a.user)?teams:teams.filter(t=>userTeamSet(a.user).has(String(t.id||'')))});}
  if(req.method==='POST'&&u.pathname==='/api/teams'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(!b.name?.trim())return send(res,400,{error:'Team name is required.'});if(teams.some(t=>norm(t.name)===norm(b.name)))return send(res,409,{error:'Team already exists.'});const t={id:crypto.randomUUID(),name:b.name.trim(),description:b.description||'',criticalAdvisoryAccess:b.criticalAdvisoryAccess===true,createdAt:new Date().toISOString()};teams.push(t);write(TEAMS,teams);return send(res,200,{ok:true,team:t})}
  if(req.method==='PUT'&&u.pathname.startsWith('/api/teams/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),t=teams.find(x=>x.id===id);if(!t)return send(res,404,{error:'Team not found'});if(b.name)t.name=b.name.trim();if(b.description!==undefined)t.description=b.description;if(b.criticalAdvisoryAccess!==undefined)t.criticalAdvisoryAccess=b.criticalAdvisoryAccess===true;write(TEAMS,teams);return send(res,200,{ok:true})}
  if(req.method==='DELETE'&&u.pathname.startsWith('/api/teams/')){
   if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),team=teams.find(x=>x.id===id);
   if(!team)return send(res,404,{error:'Team not found.'});
   const linkedProducts=(db.products||[]).filter(x=>String(x.teamId||'')===id),productIds=new Set(linkedProducts.map(x=>String(x.id)));
   const linkedInventory=[...(db.inventory||[]),...(db.onPremInventory||[])].filter(x=>String(x.teamId||'')===id||productIds.has(String(x.productId||x.productMasterId||'')));
   const inventoryIds=new Set(linkedInventory.map(x=>String(x.id||'')));
   const linkedResults=(db.results||[]).filter(x=>String(x.teamId||'')===id||productIds.has(String(x.productId||x.productMasterId||''))||inventoryIds.has(String(x.inventoryItemId||'')));
   db.products=(db.products||[]).filter(x=>!linkedProducts.includes(x));db.inventory=(db.inventory||[]).filter(x=>!linkedInventory.includes(x));db.onPremInventory=(db.onPremInventory||[]).filter(x=>!linkedInventory.includes(x));db.results=(db.results||[]).filter(x=>!linkedResults.includes(x));
   teams=teams.filter(x=>x.id!==id);const remaining=new Set(teams.map(x=>x.id)),removedUsers=[];
   users=users.filter(user=>{user.teamIds=(user.teamIds||[]).filter(teamId=>remaining.has(teamId));const responsible=(db.products||[]).some(x=>x.spocId===user.id)||(db.inventory||[]).some(x=>x.spocId===user.id)||(db.onPremInventory||[]).some(x=>x.spocId===user.id)||(db.results||[]).some(x=>x.assignedTo===user.id);const orphan=!user.teamIds.length&&!responsible&&!['admin','superadmin'].includes(user.role)&&user.id!==a.user.id;if(orphan)removedUsers.push(user.id);return !orphan;});
   write(TEAMS,teams);write(USERS,users);saveDb();for(const userId of removedUsers)await revokeSessionsForUser(userId);
   return send(res,200,{ok:true,deleted:{team:1,products:linkedProducts.length,inventory:linkedInventory.length,impactFindings:linkedResults.length,users:removedUsers.length}});
  }
  return send(res,404,{error:'API route not found'});
 }
 if(u.pathname==='/legacy'||u.pathname==='/legacy/'){res.writeHead(308,{location:'/','cache-control':'no-store'});return res.end()}const reactEntryRequest=u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/';const staticPath=reactEntryRequest?'/index.html':u.pathname;let file=path.join(PUBLIC,path.normalize(staticPath).replace(/^[/\\]+/,''));if(!file.startsWith(PUBLIC))return send(res,403,{error:'Forbidden'});fs.readFile(file,(e,d)=>{if(e){res.writeHead(404,{'cache-control':'no-store','x-content-type-options':'nosniff'});res.end('Not found')}else{const extension=path.extname(file).toLowerCase(),cacheControl=extension==='.html'?'no-store':(['.js','.css'].includes(extension)?'no-cache, must-revalidate':'public, max-age=300');res.writeHead(200,{'content-type':mime[extension]||'application/octet-stream','cache-control':cacheControl,'x-content-type-options':'nosniff'});res.end(d)}})
 }catch(e){
  console.error('HTTP request handler failed:',e.message||e);
  // Async route handlers and response callbacks can race with this fallback.
  // Once headers are committed, a second JSON response would crash Node with
  // ERR_HTTP_HEADERS_SENT; leave the existing response intact instead.
  if(!res.headersSent&&!res.destroyed&&!res.writableEnded)send(res,500,{error:e.message||'Unexpected error'});
 }});

async function startServer(){
 await initializeStorage();
 const impactEmailSettings=getImpactNotificationSettings();
 // If notifications were already enabled before this baseline feature was deployed,
 // establish the baseline on startup so legacy findings do not trigger an email wave.
 if(impactEmailSettings.enabled&&!db.impactBaseline?.completedAt){baselineExistingImpactFindings({db,actor:'System - initial impact email baseline'});saveDb();}
 const criticalAdvisoryDiscovery=synchronizeCriticalAdvisoriesFromFeed;
 const criticalAdvisoryReminderSweep=()=>{try{if(!criticalAdvisoryModuleEnabled()||!getImpactNotificationSettings().enabled)return;const result=queueCriticalAdvisoryReminders({db,users,queueEmail:queueImpactEmailForUser,now:new Date()});if(result.queued){saveDb();console.log('Critical advisory reminders: '+result.queued+' queued across '+result.cases+' case(s).')}}catch(error){console.error('Critical advisory reminder sweep failed:',error.message||error)}};
 if(criticalAdvisoryModuleEnabled()){criticalAdvisoryDiscovery();setInterval(()=>{if(criticalAdvisoryModuleEnabled())criticalAdvisoryDiscovery()},60000).unref?.();criticalAdvisoryReminderSweep();setInterval(()=>{if(criticalAdvisoryModuleEnabled())criticalAdvisoryReminderSweep()},60000).unref?.();}
 setInterval(()=>processImpactEmailOutbox().catch(()=>{}),15000).unref?.();
 if(postgresStateStore.enabled){
  let lastFlushError='';
  setInterval(()=>postgresStateStore.flush().catch(error=>{
   const message=String(error.message||error);
   if(message!==lastFlushError){console.error('PostgreSQL background persistence retry failed:',message);lastFlushError=message;}
  }),1000).unref?.();
 }
 configureDailyReportSnapshots();
 impactScanScheduler = createImpactScanScheduler({
  getSettings:()=>settings,saveSettings,isFeedRunBusy:()=>feedRunBusy||!!inventoryImpactWorker?.isActive(),scan,
  onIdle:()=>inventoryImpactWorker?.wake()
 });
 inventoryImpactWorker=createInventoryImpactWorker({
  queue:postgresStateStore,getDb:()=>db,scan,saveDb,
  workerId:'inventory-worker-'+process.pid,
  canRun:()=>!feedRunBusy&&!impactScanScheduler?.isActive()&&!impactScanScheduler?.status().queued&&!impactScanScheduler?.status().running,
  onIdle:()=>impactScanScheduler?.schedule(),
  logger:console
 });
 feedRefreshScheduler=createFeedRefreshScheduler({getSettings:()=>settings,saveSettings,isFeedRunBusy:()=>feedRunBusy||!!inventoryImpactWorker?.isActive(),setFeedRunBusy:value=>{feedRunBusy=!!value},beginFeedRefreshStatus,finishFeedRefreshStatus,setFeedRefreshPhase,runAllFeeds,syncEpssScores,getImpactScanScheduler:()=>impactScanScheduler});
 feedRefreshScheduler.configureDailyEpssSync();
 feedRefreshScheduler.configureAutoRefresh({runImmediately:true});
 // Bind the HTTP port before running potentially large startup backfills. AIC Cloud
 // expects the process to listen promptly; queueing thousands of legacy inventory
 // components must not hold the service outside its health-check window.
 server.listen(PORT,'0.0.0.0',()=>{
  console.log(`Threat Advisory Impact Scanner listening on ${HOST}:${PORT}`);
  impactScanScheduler.resume();
  inventoryImpactWorker.start();
  setImmediate(async()=>{
   try{
    // Queue legacy Product Inventory records that predate per-component impact
    // analysis. The status update makes this backfill idempotent across restarts.
    const unanalysedInventory=(db.inventory||[]).filter(item=>item&&item.id&&String(item.product||'').trim()&&String(item.component||'').trim()&&!item.analysisStatus);
    if(unanalysedInventory.length){
     console.log('Starting background inventory analysis backfill for '+unanalysedInventory.length+' existing component(s).');
     const backfillJobs=await persistInventoryAndQueueImpact(unanalysedInventory,'startup-inventory-backfill');
     console.log('Queued '+backfillJobs.length+' existing Product Inventory component(s) for impact analysis.');
    }
   }catch(error){
    console.error('Background inventory analysis backfill failed:',error.message||error);
   }
  });
 });
}
startServer().catch(error=>{
 console.error('Threavise startup failed:',error.message);
 postgresStateStore.close().catch(()=>{});
 process.exitCode=1;
});
















