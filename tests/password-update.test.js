'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { setPassword, verify } = require('../src/auth/passwords');

test('updating an existing user password replaces the stored password hash', () => {
  const user = { salt: 'old-salt', passwordHash: 'old-hash' };
  setPassword(user, 'new-secure-password-123');
  assert.equal(verify('new-secure-password-123', user), true);
  assert.equal(verify('old-password', user), false);
  assert.equal(Object.hasOwn(user, 'hash'), false);
});
