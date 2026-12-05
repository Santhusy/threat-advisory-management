'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),root=process.cwd(),serverFile=path.join(root,'server.js');
let src=fs.readFileSync(serverFile,'utf8');
if(src.includes('hybrid-auth-superadmin-v1'))throw Error('Hybrid auth patch already applied');
function once(s,a,b,label){if(!s.includes(a))throw Error('Missing patch anchor: '+label);return s.replace(a,b)}

// Persistent sessions, protected OTP challenges, and provider helpers.
src=once(src,
"const read=(f,d)=>{try{return JSON.parse(fs.readFileSync(f,'utf8'))}catch{return d}};\nconst write=(f,v)=>fs.writeFileSync(f,JSON.stringify(v,null,2));",
"const read=(f,d)=>{try{return JSON.parse(fs.readFileSync(f,'utf8'))}catch{return d}};\nconst write=(f,v)=>fs.writeFileSync(f,JSON.stringify(v,null,2));\nconst SESSION_FILE=path.join(DATA,'sessions.json'),RESET_FILE=path.join(DATA,'password-reset-challenges.json'),APP_SECRET_FILE=path.join(DATA,'app-secret.key');\nconst SESSION_TTL_MS=Math.max(1,Math.min(90,Number(process.env.SESSION_TTL_DAYS)||14))*86400000;\nconst sessionExpires=new Map();\nfor(const rec of read(SESSION_FILE,[])){if(rec&&rec.key&&rec.userId&&Number(rec.expiresAt)>Date.now()){sessions.set(rec.key,rec.userId);sessionExpires.set(rec.key,Number(rec.expiresAt));}}\nfunction sessionKey(token){return crypto.createHash('sha256').update(String(token||'')).digest('hex')}\nfunction persistSessions(){write(SESSION_FILE,[...sessions].map(([key,userId])=>({key,userId,expiresAt:sessionExpires.get(key)||0})))}\nfunction createSession(userId){const token=crypto.randomBytes(32).toString('hex'),key=sessionKey(token);sessions.set(key,userId);sessionExpires.set(key,Date.now()+SESSION_TTL_MS);persistSessions();return token}\nlet appSecret;try{appSecret=fs.readFileSync(APP_SECRET_FILE)}catch{appSecret=crypto.randomBytes(32);fs.writeFileSync(APP_SECRET_FILE,appSecret,{mode:0o600})}\nconst passwordResetChallenges=read(RESET_FILE,{});\nfunction persistPasswordResets(){write(RESET_FILE,passwordResetChallenges)}\nfunction otpDigest(email,otp){return crypto.createHmac('sha256',appSecret).update(norm(email)+'|'+String(otp)).digest('hex')}\nfunction smtpIsConfigured(){return !!(process.env.SMTP_HOST&&process.env.SMTP_FROM)}\nasync function sendApplicationEmail(to,subject,text){if(!smtpIsConfigured())throw Error('SMTP_HOST and SMTP_FROM must be configured.');const nodemailer=require('nodemailer'),port=Number(process.env.SMTP_PORT)||587,opts={host:process.env.SMTP_HOST,port,secure:String(process.env.SMTP_SECURE||'').toLowerCase()==='true'||port===465};if(process.env.SMTP_USER)opts.auth={user:process.env.SMTP_USER,pass:process.env.SMTP_PASS||''};return nodemailer.createTransport(opts).sendMail({from:process.env.SMTP_FROM,to,subject,text})}\nconst oauthStates=new Map(),ssoExchangeCodes=new Map();\nfunction allowedGoogleDomains(){return String(process.env.GOOGLE_ALLOWED_DOMAINS||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean)}\nfunction googleRedirectUri(){return String(process.env.GOOGLE_REDIRECT_URI||((process.env.PUBLIC_BASE_URL||'').replace(/\\/$/,'')+'/auth/google/callback')).trim()}\nfunction googleSsoIsConfigured(){return !!(process.env.GOOGLE_CLIENT_ID&&process.env.GOOGLE_CLIENT_SECRET&&googleRedirectUri()&&allowedGoogleDomains().length)}\nfunction readCookie(req,name){const m=String(req.headers.cookie||'').match(new RegExp('(?:^|;\\s*)'+name+'=([^;]+)'));return m?decodeURIComponent(m[1]):''}\nasync function beginGoogleLogin(req,res){if(!googleSsoIsConfigured())return send(res,503,{error:'Google SSO is not configured. Ask a Super Admin to configure it.'});const {OAuth2Client}=require('google-auth-library'),state=crypto.randomBytes(32).toString('hex'),client=new OAuth2Client(process.env.GOOGLE_CLIENT_ID,process.env.GOOGLE_CLIENT_SECRET,googleRedirectUri());oauthStates.set(state,Date.now()+600000);const url=client.generateAuthUrl({access_type:'online',scope:['openid','email','profile'],state,prompt:'select_account'}),secure=String(req.headers['x-forwarded-proto']||'').split(',')[0].trim()==='https';res.writeHead(302,{location:url,'set-cookie':'tas_oauth_state='+state+'; Path=/; Max-Age=600; HttpOnly; SameSite=Lax'+(secure?'; Secure':'')});res.end()}\nasync function completeGoogleLogin(req,res,u){const state=String(u.searchParams.get('state')||''),cookie=readCookie(req,'tas_oauth_state'),expires=oauthStates.get(state);oauthStates.delete(state);const clear='tas_oauth_state=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax'+(String(req.headers['x-forwarded-proto']||'').includes('https')?'; Secure':'');if(!state||state!==cookie||!expires||expires<Date.now())return send(res,400,{error:'Google sign-in state is invalid or expired.'},{'set-cookie':clear});if(u.searchParams.get('error'))return send(res,401,{error:'Google sign-in was cancelled.'},{'set-cookie':clear});const code=String(u.searchParams.get('code')||'');if(!code)return send(res,400,{error:'Google did not return an authorization code.'},{'set-cookie':clear});try{const {OAuth2Client}=require('google-auth-library'),client=new OAuth2Client(process.env.GOOGLE_CLIENT_ID,process.env.GOOGLE_CLIENT_SECRET,googleRedirectUri()),result=await client.getToken(code);if(!result.tokens.id_token)throw Error('No Google identity token returned');const ticket=await client.verifyIdToken({idToken:result.tokens.id_token,audience:process.env.GOOGLE_CLIENT_ID}),claims=ticket.getPayload()||{},email=norm(claims.email),domain=email.split('@').pop();if(!email||claims.email_verified!==true||!allowedGoogleDomains().includes(domain)||String(claims.hd||'').toLowerCase()!==domain)throw Error('Google account is not a verified member of an allowed Workspace domain');const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)throw Error('Account is not provisioned');const handoff=crypto.randomBytes(32).toString('hex');ssoExchangeCodes.set(handoff,{userId:user.id,expiresAt:Date.now()+60000});res.writeHead(302,{location:'/?sso_code='+encodeURIComponent(handoff),'set-cookie':clear,'cache-control':'no-store'});res.end()}catch(error){console.error('Google SSO failed:',error.message);return send(res,401,{error:'Google sign-in failed. Verify account access and SSO configuration.'},{'set-cookie':clear})}}\nfunction promoteFirstSuperAdmin(){if(users.some(u=>u.role==='superadmin'))return;const first=users.filter(u=>u.role==='admin').sort((a,b)=>String(a.createdAt||'').localeCompare(String(b.createdAt||'')))[0];if(first){first.role='superadmin';write(USERS,users);console.log('Promoted the earliest existing administrator to Super Admin.')}}",
'auth persistence and provider helpers');
src=once(src,"let users=read(USERS,[]),teams=read(TEAMS,[]);","let users=read(USERS,[]),teams=read(TEAMS,[]);\npromoteFirstSuperAdmin();",'Super Admin migration');
src=once(src,
"function auth(req){const t=cookieToken(req),sid=sessions.get(t);if(!sid)return null;const u=users.find(x=>x.id===sid&&x.active!==false);return u?{user:u,token:t}:null}",
"function auth(req){const t=cookieToken(req),key=sessionKey(t),sid=sessions.get(key),expires=sessionExpires.get(key)||0;if(!sid)return null;if(expires<=Date.now()){sessions.delete(key);sessionExpires.delete(key);persistSessions();return null}const u=users.find(x=>x.id===sid&&x.active!==false);return u?{user:u,token:t,sessionKey:key}:null}",
'persistent session lookup');
src=once(src,
"function requireRole(a,res,roles){if(!roles.includes(a.user.role)){send(res,403,{error:'You do not have permission to perform this action.'});return false}return true}",
"function requireRole(a,res,roles){if(a.user.role==='superadmin'||roles.includes(a.user.role))return true;send(res,403,{error:'You do not have permission to perform this action.'});return false}",
'role hierarchy');
src=src.replace("role:'admin',teamIds:[],active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash","role:'superadmin',teamIds:[],active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash");
const sc="const token=crypto.randomBytes(32).toString('hex');sessions.set(token,user.id);return send(res,200,{ok:true,user:cleanUser(user),token})";
if(!src.includes(sc))throw Error('Local session creation not found');
src=src.replaceAll(sc,"const token=createSession(user.id);return send(res,200,{ok:true,user:cleanUser(user),token})");
src=once(src,"if(req.method==='POST'&&u.pathname==='/api/logout'){sessions.delete(a.token);return send(res,200,{ok:true})}","if(req.method==='POST'&&u.pathname==='/api/logout'){sessions.delete(a.sessionKey);sessionExpires.delete(a.sessionKey);persistSessions();return send(res,200,{ok:true})}",'persistent logout');
src=src.replace("function visibleResults(user){if(user.role==='admin')return db.results;","function visibleResults(user){if(user.role==='admin'||user.role==='superadmin')return db.results;");
src=src.replace("u.active!==false&&u.role==='admin'","u.active!==false&&['admin','superadmin'].includes(u.role)");

const oldGet="if(req.method==='GET'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;return send(res,200,{users:users.map(cleanUser),teams})}";
src=once(src,oldGet,"if(req.method==='GET'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const visible=a.user.role==='superadmin'?users:users.filter(x=>!['admin','superadmin'].includes(x.role)||x.id===a.user.id);return send(res,200,{users:visible.map(cleanUser),teams})}",'user listing');
const oldPost="if(req.method==='POST'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Username and password (minimum 10 characters) are required.'});if(users.some(x=>norm(x.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(!['admin','analyst','viewer'].includes(b.role))return send(res,400,{error:'Invalid role.'});const teamIds=b.teamIds||[];if(teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});const h=hash(b.password),nu={id:crypto.randomUUID(),username:String(b.username).trim(),displayName:b.displayName||b.username,email:b.email||'',role:b.role,teamIds,isSpoc:!!b.isSpoc,active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash};users.push(nu);write(USERS,users);return send(res,200,{ok:true,user:cleanUser(nu)})}";
const newPost="if(req.method==='POST'&&u.pathname==='/api/users'){if(!requireRole(a,res,['admin']))return;const b=await body(req),allowed=a.user.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer'];if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Username and password (minimum 10 characters) are required.'});if(users.some(x=>norm(x.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(!allowed.includes(b.role))return send(res,403,{error:'Only a Super Admin can create Admin or Super Admin accounts.'});if(b.email&&!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(b.email))return send(res,400,{error:'Enter a valid email address.'});if(b.email&&users.some(x=>norm(x.email)===norm(b.email)))return send(res,409,{error:'Email address is already assigned to another user.'});const teamIds=b.teamIds||[];if(teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});const h=hash(b.password),nu={id:crypto.randomUUID(),username:String(b.username).trim(),displayName:b.displayName||b.username,email:String(b.email||'').trim(),role:b.role,teamIds,isSpoc:!!b.isSpoc,active:true,createdAt:new Date().toISOString(),salt:h.salt,passwordHash:h.hash};users.push(nu);write(USERS,users);return send(res,200,{ok:true,user:cleanUser(nu)})}";
src=once(src,oldPost,newPost,'user creation');
const oldPut="if(req.method==='PUT'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),x=users.find(x=>x.id===id);if(!x)return send(res,404,{error:'User not found'});if(id===a.user.id&&b.active===false)return send(res,400,{error:'You cannot disable your own account.'});if(b.username&&users.some(y=>y.id!==id&&norm(y.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(b.role&&!['admin','analyst','viewer'].includes(b.role))return send(res,400,{error:'Invalid role.'});if(b.teamIds&&b.teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});for(const k of ['username','displayName','email','role','teamIds','active','isSpoc'])if(b[k]!==undefined)x[k]=b[k];if(b.password){if(String(b.password).length<10)return send(res,400,{error:'Password must be at least 10 characters.'});Object.assign(x,hash(b.password))}write(USERS,users);return send(res,200,{ok:true,user:cleanUser(x)})}";
const newPut="if(req.method==='PUT'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),b=await body(req),x=users.find(x=>x.id===id);if(!x)return send(res,404,{error:'User not found'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(x.role))return send(res,403,{error:'Only a Super Admin can modify Admin or Super Admin accounts.'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(b.role))return send(res,403,{error:'Only a Super Admin can assign Admin or Super Admin roles.'});if(id===a.user.id&&b.active===false)return send(res,400,{error:'You cannot disable your own account.'});if(x.role==='superadmin'&&a.user.role==='superadmin'&&((b.role&&b.role!=='superadmin')||b.active===false)&&users.filter(u=>u.role==='superadmin'&&u.active!==false).length<=1)return send(res,409,{error:'At least one active Super Admin must remain.'});if(b.username&&users.some(y=>y.id!==id&&norm(y.username)===norm(b.username)))return send(res,409,{error:'Username already exists.'});if(b.email&&users.some(y=>y.id!==id&&norm(y.email)===norm(b.email)))return send(res,409,{error:'Email address is already assigned to another user.'});if(b.role&&!['superadmin','admin','analyst','viewer'].includes(b.role))return send(res,400,{error:'Invalid role.'});if(b.teamIds&&b.teamIds.some(id=>!teamValid(id)))return send(res,400,{error:'Invalid team assignment.'});for(const k of ['username','displayName','email','role','teamIds','active','isSpoc'])if(b[k]!==undefined)x[k]=b[k];if(b.password){if(String(b.password).length<10)return send(res,400,{error:'Password must be at least 10 characters.'});Object.assign(x,hash(b.password))}write(USERS,users);return send(res,200,{ok:true,user:cleanUser(x)})}";
src=once(src,oldPut,newPut,'user update');
const oldDelete="if(req.method==='DELETE'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop();if(id===a.user.id)return send(res,400,{error:'You cannot remove your own account.'});users=users.filter(x=>x.id!==id);write(USERS,users);for(const [t,uid] of sessions)if(uid===id)sessions.delete(t);return send(res,200,{ok:true})}";
const newDelete="if(req.method==='DELETE'&&u.pathname.startsWith('/api/users/')){if(!requireRole(a,res,['admin']))return;const id=u.pathname.split('/').pop(),target=users.find(x=>x.id===id);if(!target)return send(res,404,{error:'User not found'});if(id===a.user.id)return send(res,400,{error:'You cannot remove your own account.'});if(a.user.role!=='superadmin'&&['admin','superadmin'].includes(target.role))return send(res,403,{error:'Only a Super Admin can remove Admin or Super Admin accounts.'});if(target.role==='superadmin'&&users.filter(x=>x.role==='superadmin'&&x.active!==false).length<=1)return send(res,409,{error:'At least one active Super Admin must remain.'});users=users.filter(x=>x.id!==id);write(USERS,users);for(const [key,uid] of sessions)if(uid===id){sessions.delete(key);sessionExpires.delete(key)}persistSessions();return send(res,200,{ok:true})}";
src=once(src,oldDelete,newDelete,'user deletion');

// Public password reset and Google handoff endpoints.
const publicRoutes =
"  if(req.method==='POST'&&u.pathname==='/api/sso/exchange'){const b=await body(req),code=String(b.code||''),entry=ssoExchangeCodes.get(code);ssoExchangeCodes.delete(code);if(!entry||entry.expiresAt<Date.now())return send(res,400,{error:'Google sign-in code is invalid or expired. Please try again.'});const user=users.find(x=>x.id===entry.userId&&x.active!==false);if(!user)return send(res,403,{error:'This account is no longer active.'});const token=createSession(user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}\n"+
"  if(req.method==='POST'&&u.pathname==='/api/password/forgot'){if(!smtpIsConfigured())return send(res,503,{error:'Password recovery email is not configured. Contact a Super Admin.'});const b=await body(req),email=norm(b.email);if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email))return send(res,400,{error:'Enter a valid registered email address.'});const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)return send(res,200,{ok:true,message:'If the account exists, a recovery code will be sent.'});const old=passwordResetChallenges[email];if(old&&Date.now()-Number(old.lastSentAt||0)<60000)return send(res,429,{error:'Please wait one minute before requesting another OTP.'});const otp=String(crypto.randomInt(0,1000000)).padStart(6,'0');passwordResetChallenges[email]={digest:otpDigest(email,otp),expiresAt:Date.now()+600000,attempts:0,lastSentAt:Date.now()};persistPasswordResets();try{await sendApplicationEmail(email,'Threat Advisory Management password reset','Your password reset code is '+otp+'. It expires in 10 minutes. If you did not request this, ignore this email.');return send(res,200,{ok:true,message:'If the account exists, a recovery code will be sent.'})}catch(error){delete passwordResetChallenges[email];persistPasswordResets();console.error('Password reset email delivery failed:',error.message);return send(res,502,{error:'Unable to send the recovery email. Contact a Super Admin.'})}}\n"+
"  if(req.method==='POST'&&u.pathname==='/api/password/reset'){const b=await body(req),email=norm(b.email),entry=passwordResetChallenges[email],otp=String(b.otp||'').trim(),password=String(b.newPassword||'');if(!entry||Number(entry.expiresAt)<Date.now())return send(res,400,{error:'Recovery code is invalid or expired. Request a new code.'});if(Number(entry.attempts)>=5){delete passwordResetChallenges[email];persistPasswordResets();return send(res,429,{error:'Too many incorrect OTP attempts. Request a new code.'})}if(!/^[0-9]{6}$/.test(otp)||!crypto.timingSafeEqual(Buffer.from(entry.digest,'hex'),Buffer.from(otpDigest(email,otp),'hex'))){entry.attempts=Number(entry.attempts||0)+1;persistPasswordResets();return send(res,400,{error:'Incorrect recovery code.'})}if(password.length<10)return send(res,400,{error:'New password must be at least 10 characters.'});const user=users.find(x=>norm(x.email)===email&&x.active!==false);if(!user)return send(res,400,{error:'Account is not available.'});Object.assign(user,hash(password));write(USERS,users);delete passwordResetChallenges[email];persistPasswordResets();for(const [key,uid] of sessions)if(uid===user.id){sessions.delete(key);sessionExpires.delete(key)}persistSessions();return send(res,200,{ok:true,message:'Password reset successfully. Sign in with your new password.'})}\n"+
"  if(req.method==='GET'&&u.pathname==='/api/auth/config')return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),emailRecoveryEnabled:smtpIsConfigured(),sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)});\n";
src=once(src,"  const a=requireAuth(req,res);if(!a)return;",publicRoutes+"  const a=requireAuth(req,res);if(!a)return;",'public recovery routes');
src=once(src,
"  if(req.method==='GET'&&u.pathname==='/api/me')return send(res,200,{user:cleanUser(a.user),teams});",
"  if(req.method==='GET'&&u.pathname==='/api/me')return send(res,200,{user:cleanUser(a.user),teams});\n  if(req.method==='GET'&&u.pathname==='/api/admin/auth-config'){if(!requireRole(a,res,['admin']))return;return send(res,200,{googleSsoEnabled:googleSsoIsConfigured(),allowedGoogleDomains:allowedGoogleDomains(),smtpConfigured:smtpIsConfigured(),smtpHost:process.env.SMTP_HOST||'',smtpPort:Number(process.env.SMTP_PORT)||587,smtpFrom:process.env.SMTP_FROM||'',sessionTtlDays:Math.round(SESSION_TTL_MS/86400000)})}\n  if(req.method==='POST'&&u.pathname==='/api/admin/email-test'){if(!requireRole(a,res,['admin']))return;const b=await body(req);if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(String(b.to||'')))return send(res,400,{error:'Enter a valid test recipient email.'});try{await sendApplicationEmail(String(b.to).trim(),'Threat Advisory Management email test','The configured application email service is working.');return send(res,200,{ok:true,message:'Test email sent.'})}catch(error){return send(res,502,{error:'Email delivery failed: '+error.message})}}",
'admin email test endpoint');
src=once(src,
" if(req.method==='OPTIONS'){res.writeHead(204,{'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'content-type,authorization'});return res.end()}\n if(u.pathname.startsWith('/api/')){",
" if(req.method==='OPTIONS'){res.writeHead(204,{'access-control-allow-origin':'*','access-control-allow-methods':'GET,POST,PUT,DELETE,OPTIONS','access-control-allow-headers':'content-type,authorization'});return res.end()}\n if(req.method==='GET'&&u.pathname==='/auth/google')return beginGoogleLogin(req,res);\n if(req.method==='GET'&&u.pathname==='/auth/google/callback')return await completeGoogleLogin(req,res,u);\n if(u.pathname.startsWith('/api/')){",
'Google OAuth routing');
src += "\n/* hybrid-auth-superadmin-v1 */\n";
fs.writeFileSync(serverFile,src);

// Browser login and role-based controls.
{
 const file=path.join(root,'public/index.html');let html=fs.readFileSync(file,'utf8');
 const role="const roles=['admin','analyst','viewer'],statuses=";
 if(!html.includes(role))throw Error('Missing frontend role list');
 html=html.replace(role,"let roles=['analyst','viewer'],statuses=");
 html=html.replace("document.querySelectorAll('.adminOnly').forEach(el=>el.classList.toggle('hidden',me.role!=='admin'));","document.querySelectorAll('.adminOnly').forEach(el=>el.classList.toggle('hidden',!['admin','superadmin'].includes(me.role)));");
 html=html.replace("if(me.role==='admin'){","roles=me.role==='superadmin'?['superadmin','admin','analyst','viewer']:['analyst','viewer'];\n if(['admin','superadmin'].includes(me.role)){");
 html=html.replace("function canEdit(){return !!me&&['admin','analyst'].includes(me.role)}","function canEdit(){return !!me&&['superadmin','admin','analyst'].includes(me.role)}");
 let a=html.indexOf('function showAuth(setup){'),b=html.indexOf('\nfunction field(',a);if(a<0||b<0)throw Error('Missing showAuth');
 const show=[
 "function showAuth(setup){",
 " document.getElementById('auth').classList.remove('hidden');document.getElementById('app').classList.add('hidden');",
 " document.getElementById('authTitle').textContent=setup?'Create first Super Admin':'Sign in';",
 " document.getElementById('authSub').textContent=setup?'Create the first system owner. Use a strong password of at least 10 characters.':'Sign in using Google Workspace or your local account.';",
 " const google=!!window.googleSsoEnabled&&!setup;",
 " document.getElementById('authFields').innerHTML=(setup?field('One-time administrator setup token','setupToken','password'):'')+field('Username','username')+field('Password','password','password')+(google?'<button type=\"button\" class=\"btn\" style=\"width:100%;margin-top:10px\" onclick=\"window.location.href=\\'/auth/google\\'\">Continue with Google Workspace</button>':'')+(!setup?'<div style=\"text-align:right;margin-top:10px\"><button type=\"button\" class=\"btn\" onclick=\"forgotPassword()\">Forgot password?</button></div>':'');",
 " document.getElementById('authError').classList.add('hidden');document.getElementById('authGo').textContent=setup?'Create Super Admin':'Sign in';",
 " document.getElementById('authGo').onclick=async()=>{let b=vals();try{let r=await fetch(setup?'/api/setup':'/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)}),j=await r.json();if(!r.ok)throw Error(j.error);token=j.token;localStorage.setItem('tas_token',token);sessionStorage.setItem('threaviseWelcomePending','1');window.dispatchEvent(new Event('threavise:login'));await boot()}catch(e){let el=document.getElementById('authError');el.textContent=e.message;el.classList.remove('hidden')}};",
 "}"
 ].join('\n');html=html.slice(0,a)+show+html.slice(b);
 a=html.indexOf('async function start(){');b=html.indexOf('\nasync function boot()',a);if(a<0||b<0)throw Error('Missing start()');
 const start=[
 "async function start(){try{",
 " const params=new URLSearchParams(location.search),handoff=params.get('sso_code'),ssoError=params.get('sso_error');",
 " if(handoff){const ex=await fetch('/api/sso/exchange',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code:handoff})}),ej=await ex.json();if(!ex.ok)throw Error(ej.error||'Google sign-in failed');token=ej.token;localStorage.setItem('tas_token',token);sessionStorage.setItem('threaviseWelcomePending','1');history.replaceState({},'',location.pathname)}",
 " const r=await fetch('/api/setup-status');if(!r.ok)throw Error('Unable to contact the local application server.');const status=await r.json();",
 " const cfg=await fetch('/api/auth/config'),authCfg=cfg.ok?await cfg.json():{};window.googleSsoEnabled=!!authCfg.googleSsoEnabled;",
 " if(ssoError)history.replaceState({},'',location.pathname);",
 " if(status.needsSetup){showAuth(true);return}if(!token){showAuth(false);if(ssoError){const el=document.getElementById('authError');el.textContent='Google sign-in failed. Use your local account or try again.';el.classList.remove('hidden')}return}await boot();",
 "}catch(err){console.error('Application startup failed:',err);if(token){token='';localStorage.removeItem('tas_token')}showAuth(false);const el=document.getElementById('authError');el.textContent=err.message||'Application startup failed';el.classList.remove('hidden')}}"
 ].join('\n');html=html.slice(0,a)+start+html.slice(b);
 const anchor="\nfunction field(label,k,type='text',value=''){";if(!html.includes(anchor))throw Error('Missing frontend helper insertion point');
 const forgot=[
 "async function forgotPassword(){",
 " const email=prompt('Enter your registered company email address:');if(!email)return;",
 " try{const s=await fetch('/api/password/forgot',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:email.trim()})}),j=await s.json();if(!s.ok)throw Error(j.error||'Could not request a recovery code.');",
 " const otp=prompt('Enter the six-digit OTP sent to your email:');if(!otp)return;const newPassword=prompt('Enter your new password (at least 10 characters):');if(!newPassword)return;",
 " const r=await fetch('/api/password/reset',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:email.trim(),otp:otp.trim(),newPassword})}),x=await r.json();if(!r.ok)throw Error(x.error||'Password reset failed.');alert(x.message||'Password reset successfully. Please sign in.');",
 " }catch(e){alert(e.message||'Password recovery failed.')}}"
 ].join('\n');html=html.replace(anchor,"\n"+forgot+anchor);
 const userSection='<section class="page adminOnly" id="users">';
 const authPanel='<div class="panel" id="authEmailPanel"><h2>Authentication & Email</h2><div class="sub">Google Workspace SSO and password-recovery email are configured using secure server environment variables. Secrets are not stored in this application screen.</div><div id="authConfigStatus" class="notice">Loading authentication configuration...</div><div class="actions"><button class="btn" onclick="loadAuthConfiguration()">Refresh status</button><button class="btn primary" onclick="sendAuthTestEmail()">Send test email</button></div></div>';
 if(!html.includes('id="authEmailPanel"')){if(!html.includes(userSection))throw Error('Could not find User Management page for authentication status panel');html=html.replace(userSection,userSection+authPanel);}
 const authFunctions=[
 "async function loadAuthConfiguration(){const el=document.getElementById('authConfigStatus');if(!el)return;try{const c=await api('/api/admin/auth-config');el.textContent='Google Workspace SSO: '+(c.googleSsoEnabled?'Configured':'Not configured')+' | Allowed domains: '+((c.allowedGoogleDomains||[]).join(', ')||'Not set')+' | SMTP email: '+(c.smtpConfigured?'Configured':'Not configured')+' | Sender: '+(c.smtpFrom||'Not set')+' | Session lifetime: '+c.sessionTtlDays+' days'}catch(e){el.textContent='Could not load authentication settings: '+e.message}}",
 "async function sendAuthTestEmail(){const to=prompt('Enter the recipient address for the test email:');if(!to)return;try{const r=await api('/api/admin/email-test',{to:to.trim()});alert(r.message||'Test email sent.')}catch(e){alert(e.message||'Test email failed.')}}"
 ].join('\n');
 if(!html.includes('async function loadAuthConfiguration()')){const at=html.indexOf("\nfunction field(label,k,type='text',value=''){");if(at<0)throw Error('Could not locate frontend insertion point for authentication status functions');html=html.slice(0,at)+'\n'+authFunctions+html.slice(at);}
 html=html.replace("const jobs=[loadAdmin,loadFeedConfig,loadSources,loadPriority,loadQueue,loadThreatSourceStatus];","const jobs=[loadAdmin,loadFeedConfig,loadSources,loadPriority,loadQueue,loadThreatSourceStatus,loadAuthConfiguration];");
 if(!html.includes('loadAuthConfiguration'))throw Error('Could not register auth configuration initialization');
 const blocks=html.split('<script').slice(1).map(p=>{const x=p.indexOf('>'),y=p.indexOf('</script>');return x>=0&&y>x?p.slice(x+1,y):''}).filter(x=>x.trim());
 blocks.forEach((code,i)=>new vm.Script(code,{filename:'hybrid-auth-ui-'+i+'.js'}));fs.writeFileSync(file,html);
}

// Runtime dependencies, integration test and setup documentation.
{
 const file=path.join(root,'package.json'),pkg=JSON.parse(fs.readFileSync(file,'utf8'));
 pkg.version='4.10.0';pkg.dependencies={...(pkg.dependencies||{}),'google-auth-library':'^9.15.1','nodemailer':'^7.0.7'};
 fs.writeFileSync(file,JSON.stringify(pkg,null,2)+'\n');
}
{
 const dir=path.join(root,'tests');fs.mkdirSync(dir,{recursive:true});
 const lines=[
 "'use strict';",
 "const {test}=require('node:test');const assert=require('node:assert/strict');const {spawn}=require('node:child_process');const net=require('node:net');const fs=require('node:fs');const os=require('node:os');const path=require('node:path');",
 "const wait=ms=>new Promise(r=>setTimeout(r,ms));",
 "async function freePort(){return new Promise((resolve,reject)=>{const s=net.createServer();s.once('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p))})})}",
 "async function startServer(port,dataDir){const child=spawn(process.execPath,['server.js'],{cwd:process.cwd(),env:{...process.env,PORT:String(port),HOST:'127.0.0.1',DATA_DIR:dataDir,INITIAL_ADMIN_SETUP_TOKEN:'hybrid-test-setup-token',SESSION_TTL_DAYS:'7',GOOGLE_CLIENT_ID:'',GOOGLE_CLIENT_SECRET:'',GOOGLE_ALLOWED_DOMAINS:'',GOOGLE_REDIRECT_URI:'',SMTP_HOST:'',SMTP_FROM:''},stdio:['ignore','pipe','pipe']});let logs='';child.stdout.on('data',x=>logs+=x);child.stderr.on('data',x=>logs+=x);const base='http://127.0.0.1:'+port;let ready=false;for(let i=0;i<100;i++){if(child.exitCode!==null)throw Error('App exited: '+logs);try{const r=await fetch(base+'/api/setup-status');if(r.ok){ready=true;break}}catch{}await wait(100)}if(!ready){child.kill();throw Error('App did not start: '+logs)}return {child,base}}",
 "async function stop(child){if(!child||child.exitCode!==null)return;child.kill();await Promise.race([new Promise(r=>child.once('exit',r)),wait(3000)])}",
 "async function request(base,p,body,token,method='POST'){const headers={'content-type':'application/json'};if(token)headers.authorization='Bearer '+token;return fetch(base+p,{method,headers,body:body===undefined?undefined:JSON.stringify(body)})}",
 "test('hybrid login, Super Admin roles and persistent sessions',async()=>{const port=await freePort(),dataDir=fs.mkdtempSync(path.join(os.tmpdir(),'tam-hybrid-'));let app;try{",
 " app=await startServer(port,dataDir);",
 " const setup=await request(app.base,'/api/setup',{username:'root',password:'RootPassword123!',displayName:'Root',setupToken:'hybrid-test-setup-token'});assert.equal(setup.status,200);const first=await setup.json();assert.equal(first.user.role,'superadmin');const superToken=first.token;",
 " const cfg=await (await fetch(app.base+'/api/auth/config')).json();assert.equal(cfg.googleSsoEnabled,false);assert.equal(cfg.emailRecoveryEnabled,false);",
 " for(const username of ['admin-one','admin-two']){const r=await request(app.base,'/api/users',{username,password:'AdminPassword123!',displayName:username,email:username+'@example.com',role:'admin',teamIds:[]},superToken);assert.equal(r.status,200,'Super Admin can create multiple Admins')}",
 " const login=await request(app.base,'/api/login',{username:'admin-one',password:'AdminPassword123!'});assert.equal(login.status,200);const adminToken=(await login.json()).token;",
 " const denied=await request(app.base,'/api/users',{username:'not-super',password:'AdminPassword123!',role:'superadmin',teamIds:[]},adminToken);assert.equal(denied.status,403,'Admin cannot create another Super Admin');",
 " await stop(app.child);app=await startServer(port,dataDir);const me=await request(app.base,'/api/me',undefined,superToken,'GET');assert.equal(me.status,200,'session survives restart');assert.equal((await me.json()).user.role,'superadmin');",
 " }finally{if(app)await stop(app.child);fs.rmSync(dataDir,{recursive:true,force:true})}});"
 ];fs.writeFileSync(path.join(dir,'hybrid-auth.test.js'),lines.join('\n'));
}
const docs=[
"# Hybrid authentication setup","",
"The application supports local username/password sign-in and optional Google Workspace SSO. Password recovery uses a single-use six-digit email OTP.","",
"## Super Admin and roles",
"- The first account on a new installation is a Super Admin.",
"- On an existing installation without a Super Admin, the earliest existing Admin is promoted at startup.",
"- Super Admins can create multiple Admins and Super Admins and manage all users.",
"- Admins can manage Analyst and Viewer accounts but cannot create, promote, modify or delete Admin/Super Admin accounts.",
"- At least one active Super Admin must remain.",
"- Google SSO links only to an existing active app user with the same verified email. A Super Admin provisions users and assigns roles first.","",
"## Persistent sessions",
"Session bearer tokens are stored as SHA-256 hashes in DATA_DIR/sessions.json. The default lifetime is 14 days; SESSION_TTL_DAYS can set 1–90 days. Keep DATA_DIR on persistent storage and back it up.","",
"## Google Workspace SSO (OIDC)",
"Create an OAuth 2.0 Web application client in Google Cloud Console. Register the exact callback URI: https://YOUR_HOST/auth/google/callback. Configure:",
"- GOOGLE_CLIENT_ID",
"- GOOGLE_CLIENT_SECRET",
"- GOOGLE_REDIRECT_URI (must exactly match the Google Console callback URI)",
"- GOOGLE_ALLOWED_DOMAINS (comma-separated Workspace domains, e.g. example.com,subsidiary.example.com)",
"The application verifies Google's signed ID token, verified email and Workspace hosted domain. It does not auto-create application users; a Super Admin must provision the same email address first.","",
"## SMTP for password reset OTP",
"Configure server-side environment variables:",
"- SMTP_HOST",
"- SMTP_PORT (normally 587 for STARTTLS or 465 for implicit TLS)",
"- SMTP_SECURE (true for port 465; otherwise false)",
"- SMTP_USER and SMTP_PASS (when required by the approved relay)",
"- SMTP_FROM (approved sender email)",
"- SESSION_TTL_DAYS (optional; default 14)",
"- PUBLIC_BASE_URL (canonical HTTPS origin if deriving callback URI)",
"- INITIAL_ADMIN_SETUP_TOKEN (only for first setup on a new data directory)",
"For Google Workspace, ask the Workspace administrator to configure an approved SMTP relay and its sender, TLS, authentication and network restrictions. Keep credentials in the hosting provider secret settings, never in GitHub or browser code.","",
"Recovery OTPs expire after 10 minutes, are single-use, are HMAC-protected at rest, allow five verification attempts and are throttled to one send per email address per minute. A password reset revokes that user's existing sessions.","",
"## Deployment",
"Use HTTPS, persistent DATA_DIR storage and regular backups. Configure the Google callback URL identically in Google Console and GOOGLE_REDIRECT_URI."
];
fs.writeFileSync(path.join(root,'AUTHENTICATION_SETUP.md'),docs.join('\n')+'\n');

const envFile=path.join(root,'.env.example');
let envText=fs.existsSync(envFile)?fs.readFileSync(envFile,'utf8'):'';
if(!envText.includes('GOOGLE_CLIENT_ID=')){
 envText+='\n# Optional Google Workspace OpenID Connect SSO\nGOOGLE_CLIENT_ID=\nGOOGLE_CLIENT_SECRET=\nGOOGLE_REDIRECT_URI=https://YOUR_HOST/auth/google/callback\nGOOGLE_ALLOWED_DOMAINS=example.com\nPUBLIC_BASE_URL=https://YOUR_HOST\n\n# SMTP relay for password-reset OTP and test email\nSMTP_HOST=\nSMTP_PORT=587\nSMTP_SECURE=false\nSMTP_USER=\nSMTP_PASS=\nSMTP_FROM=\n\n# Persistent login session lifetime (days; default 14)\nSESSION_TTL_DAYS=14\n';
 fs.writeFileSync(envFile,envText);
}

src=src.replace("if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0,setupTokenRequired:true});","if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0,setupTokenRequired:true});");
// Keep the legacy smoke test aligned with the expanded Admin/Super Admin role hierarchy.
{
 const file=path.join(root,'tests/smoke-test.js');
 let testSrc=fs.readFileSync(file,'utf8');
 const marker='Admin-only modules must remain role restricted';
 const at=testSrc.indexOf(marker);
 if(at<0)throw Error('Could not locate existing admin-only module assertion');
 const lineStart=testSrc.lastIndexOf('\n',at)+1,lineEnd=testSrc.indexOf('\n',at);
 const assertion=" assert.match(html,/!\\['admin','superadmin'\\]\\.includes\\(me\\.role\\)/,'Admin-only modules must remain restricted to Admin and Super Admin');";
 testSrc=testSrc.slice(0,lineStart)+assertion+testSrc.slice(lineEnd<0?testSrc.length:lineEnd);
 fs.writeFileSync(file,testSrc);
}
console.log('Added hybrid local login, Google Workspace OIDC SSO, email OTP recovery, persistent sessions and Super Admin role management.');
