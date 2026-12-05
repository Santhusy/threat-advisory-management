'use strict';

const crypto = require('node:crypto');

function hash(pass,salt=crypto.randomBytes(16).toString('hex')){return {salt,hash:crypto.scryptSync(pass,salt,64).toString('hex')}}
function verify(pass,u){try{return crypto.timingSafeEqual(Buffer.from(hash(pass,u.salt).hash,'hex'),Buffer.from(u.passwordHash,'hex'))}catch{return false}}
function safeSecretEqual(a,b){const aa=Buffer.from(String(a||'')),bb=Buffer.from(String(b||''));return aa.length===bb.length&&aa.length>0&&crypto.timingSafeEqual(aa,bb)}

module.exports = { hash, verify, safeSecretEqual };
