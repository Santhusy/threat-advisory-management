'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { cleanAuthenticatedUser } = require('../src/auth/user-serializer');

const teams = [
  { id: 'team-enabled', name: 'Enabled', criticalAdvisoryAccess: true },
  { id: 'team-disabled', name: 'Disabled', criticalAdvisoryAccess: false }
];

test('team member receives Critical Advisory entitlement when assigned team enables it', () => {
  const user = cleanAuthenticatedUser({ id: 'u1', role: 'analyst', teamIds: ['team-enabled'] }, teams);
  assert.equal(user.criticalAdvisoryTeamAccess, true);
});

test('team member does not receive entitlement when assigned team has it disabled', () => {
  const user = cleanAuthenticatedUser({ id: 'u2', role: 'viewer', teamIds: ['team-disabled'] }, teams);
  assert.equal(user.criticalAdvisoryTeamAccess, false);
});

test('membership in any enabled team grants entitlement across multiple teams', () => {
  const user = cleanAuthenticatedUser({ id: 'u3', role: 'analyst', teamIds: ['team-disabled', 'team-enabled'] }, teams);
  assert.equal(user.criticalAdvisoryTeamAccess, true);
});

test('team entitlement is recalculated from current team settings, not stored on the user', () => {
  const user = cleanAuthenticatedUser({ id: 'u4', role: 'analyst', teamIds: ['team-enabled'], criticalAdvisoryTeamAccess: false }, [
    { id: 'team-enabled', criticalAdvisoryAccess: false }
  ]);
  assert.equal(user.criticalAdvisoryTeamAccess, false);
});

test('administrators retain cross-team Critical Advisory access', () => {
  for (const role of ['admin', 'superadmin']) {
    const user = cleanAuthenticatedUser({ id: role, role, teamIds: [] }, []);
    assert.equal(user.criticalAdvisoryTeamAccess, true);
  }
});

