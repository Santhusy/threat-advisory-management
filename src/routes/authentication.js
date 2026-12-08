'use strict';

async function handleAuthenticationRoute(req, res, u, deps) {
  const {
    send, authAttempt, authFailed, authSucceeded, body, safeSecretEqual,
    setupToken, getUsers, setUsers, writeUsers, hash, crypto, createSession,
    cleanUser, norm, verify, ssoExchangeCodes, googleSsoIsConfigured,
    smtpIsConfigured, sessionTtlDays, sessionIdleTimeoutMinutes
  } = deps;

  if (req.method === 'GET' && u.pathname === '/api/setup-status') {
    const users = getUsers();
    send(res, 200, { needsSetup: users.length === 0, setupTokenRequired: true });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/setup') {
    const attempt = authAttempt(req);
    if (!attempt.allowed) {
      send(res, 429, { error: 'Too many setup attempts. Try again later.' }, { 'retry-after': String(attempt.retryAfter) });
      return true;
    }
    const expected = String(setupToken || '');
    if (!expected) {
      send(res, 503, { error: 'Initial administrator setup is locked. Configure INITIAL_ADMIN_SETUP_TOKEN in the hosting environment first.' });
      return true;
    }
    const b = await body(req);
    if (!safeSecretEqual(b.setupToken, expected)) {
      authFailed(attempt);
      send(res, 403, { error: 'Invalid one-time setup token.' });
      return true;
    }
    if (getUsers().length) {
      send(res, 409, { error: 'Initial admin already exists.' });
      return true;
    }
    if (!b.username || !b.password || String(b.password).length < 10) {
      send(res, 400, { error: 'Enter a username and a password of at least 10 characters.' });
      return true;
    }
    authSucceeded(attempt);
    const h = hash(b.password);
    const user = {
      id: crypto.randomUUID(),
      username: String(b.username).trim(),
      displayName: b.displayName || 'Administrator',
      role: 'superadmin',
      teamIds: [],
      active: true,
      createdAt: new Date().toISOString(),
      salt: h.salt,
      passwordHash: h.hash
    };
    setUsers([user]);
    writeUsers();
    const token = await createSession(user.id);
    send(res, 200, { ok: true, user: cleanUser(user), token });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/login') {
    const attempt = authAttempt(req);
    if (!attempt.allowed) {
      send(res, 429, { error: 'Too many sign-in attempts. Try again later.' }, { 'retry-after': String(attempt.retryAfter) });
      return true;
    }
    const b = await body(req);
    const user = getUsers().find(x => norm(x.username) === norm(b.username));
    if (!user || user.active === false || !verify(String(b.password || ''), user)) {
      authFailed(attempt);
      send(res, 401, { error: 'Invalid username or password, or account disabled.' });
      return true;
    }
    authSucceeded(attempt);
    const token = await createSession(user.id);
    send(res, 200, { ok: true, user: cleanUser(user), token });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/sso/exchange') {
    const b = await body(req);
    const code = String(b.code || '');
    const entry = ssoExchangeCodes.get(code);
    ssoExchangeCodes.delete(code);
    if (!entry || entry.expiresAt < Date.now()) {
      send(res, 400, { error: 'Google sign-in code is invalid or expired. Please try again.' });
      return true;
    }
    const user = getUsers().find(x => x.id === entry.userId && x.active !== false);
    if (!user) {
      send(res, 403, { error: 'This account is no longer active.' });
      return true;
    }
    const token = await createSession(user.id);
    send(res, 200, { ok: true, user: cleanUser(user), token });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/auth/config') {
    send(res, 200, {
      googleSsoEnabled: googleSsoIsConfigured(),
      emailRecoveryEnabled: smtpIsConfigured(),
      sessionTtlDays,
      sessionIdleTimeoutMinutes
    });
    return true;
  }

  return false;
}

module.exports = { handleAuthenticationRoute };
