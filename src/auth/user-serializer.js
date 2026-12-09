'use strict';

function cleanUser(u){return {id:u.id,username:u.username,displayName:u.displayName,role:u.role,teamIds:u.teamIds||[],email:u.email||'',isSpoc:!!u.isSpoc,active:u.active!==false,createdAt:u.createdAt}}

/**
 * Build the authenticated browser profile from current team membership.
 * Team entitlement is intentionally calculated at request time so login,
 * SSO and /api/me cannot disagree or rely on stale user/session data.
 */
function cleanAuthenticatedUser(user, teams = []) {
  const profile = cleanUser(user);
  const role = String(user?.role || '').toLowerCase();
  const elevated = role === 'admin' || role === 'superadmin';
  const memberships = new Set((user?.teamIds || []).map(value => String(value)));
  profile.criticalAdvisoryTeamAccess = elevated || (teams || []).some(team =>
    memberships.has(String(team.id || '')) && team.criticalAdvisoryAccess === true
  );
  return profile;
}

module.exports = { cleanUser, cleanAuthenticatedUser };
