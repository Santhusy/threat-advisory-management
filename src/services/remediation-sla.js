'use strict';

const DEFAULT_SLA_POLICY = Object.freeze({
  Critical: 1,
  High: 7,
  Medium: 30,
  Low: 90
});

const TERMINAL_STATUSES = new Set([
  'Verified Patched', 'Not Affected', 'False positive', 'N/A', 'Closed'
]);

function validateSlaPolicy(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'SLA policy must be an object.' };
  }
  const policy = {};
  for (const severity of Object.keys(DEFAULT_SLA_POLICY)) {
    const value = Number(input[severity]);
    if (!Number.isInteger(value) || value < 1 || value > 365) {
      return { ok: false, error: severity + ' SLA must be a whole number between 1 and 365 days.' };
    }
    policy[severity] = value;
  }
  return { ok: true, policy };
}

function validDate(value) {
  const timestamp = Date.parse(value || '');
  return Number.isFinite(timestamp) ? timestamp : null;
}

function calculateSlaDueAt(result, policy = DEFAULT_SLA_POLICY) {
  if (result && result.slaDueAt && validDate(result.slaDueAt) !== null) return new Date(validDate(result.slaDueAt)).toISOString();
  const severityText = String(result?.severity || 'Medium').trim().toLowerCase();
  const severity = Object.keys(DEFAULT_SLA_POLICY).find(key => key.toLowerCase() === severityText) || 'Medium';
  const days = Number(policy[severity] ?? policy.Medium ?? DEFAULT_SLA_POLICY.Medium);
  const start = validDate(result?.slaStartedAt || result?.identifiedAt || result?.createdAt || result?.firstSeenAt);
  if (start === null || !Number.isInteger(days) || days < 1 || days > 365) return null;
  return new Date(start + days * 86400000).toISOString();
}

function getRemediationSla(result, options = {}) {
  const now = validDate(options.now) ?? Date.now();
  const policy = options.policy || DEFAULT_SLA_POLICY;
  const status = String(result?.status || 'Open');
  const dueAt = calculateSlaDueAt(result, policy);
  const due = validDate(dueAt);
  const exception = result?.slaException || null;
  const exceptionExpiry = validDate(exception?.expiresAt);
  const exceptionActive = exception?.status === 'Approved' && exceptionExpiry !== null && exceptionExpiry > now;
  const terminal = TERMINAL_STATUSES.has(status) || (status === 'Accepted risk' && exception?.status === 'Approved' && exceptionExpiry !== null && exceptionExpiry > now);

  let state = 'On Track';
  if (terminal) state = 'Completed';
  else if (exceptionActive) state = 'Paused';
  else if (due === null) state = 'Unconfigured';
  else if (due <= now) state = 'Overdue';
  else if (due - now <= 86400000) state = 'Due Soon';

  return {
    dueAt,
    state,
    daysRemaining: due === null || terminal || exceptionActive ? null : Math.ceil((due - now) / 86400000),
    exceptionStatus: exception?.status || '',
    exceptionExpiresAt: exception?.expiresAt || ''
  };
}

function createSlaEscalationKey(result, snapshot) {
  if (!result?.id || !snapshot || !['Due Soon', 'Overdue'].includes(snapshot.state)) return '';
  return [result.id, snapshot.state, snapshot.dueAt || ''].join(':');
}

function shouldEscalate(result, snapshot) {
  const key = createSlaEscalationKey(result, snapshot);
  return Boolean(key && result.slaLastEscalationKey !== key);
}

function applySlaDefaults(result, policy = DEFAULT_SLA_POLICY) {
  if (!result || typeof result !== 'object') return result;
  if (!result.slaStartedAt) {
    const start = result.identifiedAt || result.createdAt || result.firstSeenAt;
    if (validDate(start) !== null) result.slaStartedAt = new Date(validDate(start)).toISOString();
  }
  if (!result.slaDueAt) result.slaDueAt = calculateSlaDueAt(result, policy);
  return result;
}

module.exports = {
  DEFAULT_SLA_POLICY,
  TERMINAL_STATUSES,
  validateSlaPolicy,
  calculateSlaDueAt,
  getRemediationSla,
  createSlaEscalationKey,
  shouldEscalate,
  applySlaDefaults
};
