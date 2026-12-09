'use strict';

function cleanUser(u){return {id:u.id,username:u.username,displayName:u.displayName,role:u.role,teamIds:u.teamIds||[],email:u.email||'',isSpoc:!!u.isSpoc,criticalAdvisoryAccess:['admin','superadmin'].includes(String(u.role||'').toLowerCase())||u.criticalAdvisoryAccess===true,active:u.active!==false,createdAt:u.createdAt}}

module.exports = { cleanUser };
