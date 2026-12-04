#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');

function patch(file, marker, before, after, label) {
  const full = path.join(process.cwd(), file);
  let src = fs.readFileSync(full, 'utf8');
  if (src.includes(marker)) return;
  if (!src.includes(before)) throw new Error('Could not apply hosting hardening patch: ' + label);
  src = src.replace(before, after);
  fs.writeFileSync(full, src);
  console.log('Applied hosting hardening: ' + label);
}

{
  const file = path.join(process.cwd(), 'server.js');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes("server.listen(PORT,'0.0.0.0',")) {
    const listenPattern = /server\.listen\(PORT\s*,\s*HOST\s*,/;
    if (!listenPattern.test(src)) throw new Error('Could not apply hosting hardening patch: server listen binding');
    src = src.replace(listenPattern, "server.listen(PORT,'0.0.0.0',");
    fs.writeFileSync(file, src);
  }
}
patch(
  'server.js',
  'setupTokenRequired:true',
  "if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0});",
  "if(req.method==='GET'&&u.pathname==='/api/setup-status')return send(res,200,{needsSetup:users.length===0,setupTokenRequired:true});",
  'setup status'
);
patch(
  'server.js',
  'function safeSecretEqual(a,b)',
  "function verify(pass,u){try{return crypto.timingSafeEqual(Buffer.from(hash(pass,u.salt).hash,'hex'),Buffer.from(u.passwordHash,'hex'))}catch{return false}}",
  "function verify(pass,u){try{return crypto.timingSafeEqual(Buffer.from(hash(pass,u.salt).hash,'hex'),Buffer.from(u.passwordHash,'hex'))}catch{return false}}\nfunction safeSecretEqual(a,b){const aa=Buffer.from(String(a||'')),bb=Buffer.from(String(b||''));return aa.length===bb.length&&aa.length>0&&crypto.timingSafeEqual(aa,bb)}",
  'constant-time secret comparison'
);
patch(
  'server.js',
  'const loginAttempts=new Map();',
  'const sessions=new Map();',
  "const sessions=new Map();\nconst loginAttempts=new Map();\nfunction authAttempt(req){const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',')[0].trim();const now=Date.now();let state=loginAttempts.get(ip);if(!state||now-state.startedAt>15*60*1000)state={count:0,startedAt:now};if(state.count>=10)return {allowed:false,retryAfter:Math.max(1,Math.ceil((15*60*1000-(now-state.startedAt))/1000))};return {allowed:true,ip,state}}\nfunction authFailed(attempt){attempt.state.count++;loginAttempts.set(attempt.ip,attempt.state)}\nfunction authSucceeded(attempt){loginAttempts.delete(attempt.ip)}",
  'authentication rate limiter'
);
patch(
  'server.js',
  "String(process.env.INITIAL_ADMIN_SETUP_TOKEN||'')",
  "if(req.method==='POST'&&u.pathname==='/api/setup'){if(users.length)return send(res,409,{error:'Initial admin already exists.'});const b=await body(req);if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Enter a username and a password of at least 10 characters.'});",
  "if(req.method==='POST'&&u.pathname==='/api/setup'){const attempt=authAttempt(req);if(!attempt.allowed)return send(res,429,{error:'Too many setup attempts. Try again later.'},{'retry-after':String(attempt.retryAfter)});const expected=String(process.env.INITIAL_ADMIN_SETUP_TOKEN||'');if(!expected)return send(res,503,{error:'Initial administrator setup is locked. Configure INITIAL_ADMIN_SETUP_TOKEN in the hosting environment first.'});const b=await body(req);if(!safeSecretEqual(b.setupToken,expected)){authFailed(attempt);return send(res,403,{error:'Invalid one-time setup token.'})}if(users.length)return send(res,409,{error:'Initial admin already exists.'});if(!b.username||!b.password||String(b.password).length<10)return send(res,400,{error:'Enter a username and a password of at least 10 characters.'});authSucceeded(attempt);",
  'protect initial administrator creation'
);
patch(
  'server.js',
  'Too many sign-in attempts',
  "if(req.method==='POST'&&u.pathname==='/api/login'){const b=await body(req),user=users.find(x=>norm(x.username)===norm(b.username));if(!user||user.active===false||!verify(String(b.password||''),user))return send(res,401,{error:'Invalid username or password, or account disabled.'});const token=crypto.randomBytes(32).toString('hex');sessions.set(token,user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}",
  "if(req.method==='POST'&&u.pathname==='/api/login'){const attempt=authAttempt(req);if(!attempt.allowed)return send(res,429,{error:'Too many sign-in attempts. Try again later.'},{'retry-after':String(attempt.retryAfter)});const b=await body(req),user=users.find(x=>norm(x.username)===norm(b.username));if(!user||user.active===false||!verify(String(b.password||''),user)){authFailed(attempt);return send(res,401,{error:'Invalid username or password, or account disabled.'})}authSucceeded(attempt);const token=crypto.randomBytes(32).toString('hex');sessions.set(token,user.id);return send(res,200,{ok:true,user:cleanUser(user),token})}",
  'limit repeated sign-in attempts'
);
patch(
  'public/index.html',
  "field('One-time administrator setup token'",
  "document.getElementById('authFields').innerHTML=field('Username','username')+field('Password','password','password');",
  "document.getElementById('authFields').innerHTML=(setup?field('One-time administrator setup token','setupToken','password'):'')+field('Username','username')+field('Password','password','password');",
  'add setup token input'
);
patch(
  'tests/smoke-test.js',
  "INITIAL_ADMIN_SETUP_TOKEN:'smoke-test-setup-token'",
  "env:{...process.env,PORT:String(port),DATA_DIR:dataDir}",
  "env:{...process.env,PORT:String(port),DATA_DIR:dataDir,INITIAL_ADMIN_SETUP_TOKEN:'smoke-test-setup-token'}",
  'pass setup token to test server'
);
patch(
  'tests/smoke-test.js',
  "setupToken:'smoke-test-setup-token'",
  "post('/api/setup',{username:'admin',password:'StrongTestPassword123!',displayName:'Admin'})",
  "post('/api/setup',{username:'admin',password:'StrongTestPassword123!',displayName:'Admin',setupToken:'smoke-test-setup-token'})",
  'pass setup token in test request'
);
const envPath=path.join(process.cwd(),'.env.example');
let env=fs.readFileSync(envPath,'utf8');
if(!env.includes('INITIAL_ADMIN_SETUP_TOKEN=')) {
  env += '\n# Required only for the first administrator account on a new hosted instance\nINITIAL_ADMIN_SETUP_TOKEN=replace-with-a-long-random-one-time-secret\n';
  fs.writeFileSync(envPath,env);
}

{
  const file = path.join(process.cwd(), 'public/index.html');
  let src = fs.readFileSync(file, 'utf8');
  if (!src.includes('hosted-modal-layer-fix')) {
    const css = '<style id="hosted-modal-layer-fix">#modalHost{position:relative;z-index:10000}.modalback,.authback{z-index:10000!important}.modal{position:relative;z-index:10001}</style>';
    if (!src.includes('</head>')) throw new Error('Could not apply modal layering fix: document head not found');
    src = src.replace('</head>', css + '</head>');
    fs.writeFileSync(file, src);
  }
}

patch(
  'public/index.html',
  'BRANDING_LABEL_REMOVED',
  '<small>SECURITY OPERATIONS PLATFORM · V4.3</small>',
  '<!-- BRANDING_LABEL_REMOVED -->',
  'remove obsolete security operations platform version label'
);
