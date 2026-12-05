'use strict';

function cleanUser(u){return {id:u.id,username:u.username,displayName:u.displayName,role:u.role,teamIds:u.teamIds||[],email:u.email||'',isSpoc:!!u.isSpoc,active:u.active!==false,createdAt:u.createdAt}}

module.exports = { cleanUser };
