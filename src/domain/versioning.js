'use strict';

function norm(value) {
  return String(value ?? '').trim().toLowerCase();
}

function versionParts(value) {
  let input = String(value ?? '').trim().replace(/^v(?=\d)/i, '');
  if (!input) return null;
  input = input.split('+', 1)[0];
  const match = input.match(/^([0-9]+(?:\.[0-9]+)*)(?:-([0-9A-Za-z.-]+))?$/);
  if (!match) return null;
  return {
    core: match[1].split('.').map(part => Number(part)),
    prerelease: match[2] ? match[2].split('.') : []
  };
}

function compareIdentifier(left, right) {
  const leftNumeric = /^\d+$/.test(left);
  const rightNumeric = /^\d+$/.test(right);
  if (leftNumeric && rightNumeric) return Number(left) === Number(right) ? 0 : Number(left) < Number(right) ? -1 : 1;
  if (leftNumeric !== rightNumeric) return leftNumeric ? -1 : 1;
  return left.localeCompare(right, undefined, { sensitivity: 'base', numeric: true });
}

function verCmp(left, right) {
  const a = versionParts(left);
  const b = versionParts(right);
  if (a && b) {
    for (let index = 0; index < Math.max(a.core.length, b.core.length); index++) {
      const av = a.core[index] ?? 0;
      const bv = b.core[index] ?? 0;
      if (av !== bv) return av < bv ? -1 : 1;
    }
    if (!a.prerelease.length || !b.prerelease.length) {
      if (a.prerelease.length === b.prerelease.length) return 0;
      return a.prerelease.length ? -1 : 1;
    }
    for (let index = 0; index < Math.max(a.prerelease.length, b.prerelease.length); index++) {
      if (a.prerelease[index] === undefined) return -1;
      if (b.prerelease[index] === undefined) return 1;
      const compared = compareIdentifier(a.prerelease[index], b.prerelease[index]);
      if (compared) return compared;
    }
    return 0;
  }

  const tokenize = value => String(value ?? '').replace(/^v/i, '').match(/\d+|[A-Za-z]+/g) || [];
  const aa = tokenize(left), bb = tokenize(right);
  for (let index = 0; index < Math.max(aa.length, bb.length); index++) {
    if (aa[index] === undefined) return bb[index] === undefined ? 0 : -1;
    if (bb[index] === undefined) return 1;
    const compared = compareIdentifier(aa[index], bb[index]);
    if (compared) return compared;
  }
  return 0;
}

function compareVersion(version, operator, boundary) {
  const compared = verCmp(version, boundary);
  if (operator === '>=') return compared >= 0;
  if (operator === '<=') return compared <= 0;
  if (operator === '>') return compared > 0;
  if (operator === '<') return compared < 0;
  return compared === 0;
}

function wildcardMatch(version, pattern) {
  const parts = String(pattern || '').replace(/^v/i, '').split('.');
  const actual = String(version || '').replace(/^v/i, '').split('.');
  let matched = false;
  for (let index = 0; index < parts.length; index++) {
    const part = parts[index].toLowerCase();
    if (part === 'x' || part === '*') return matched || index === 0;
    if (actual[index] === undefined || verCmp(actual[index], part) !== 0) return false;
    matched = true;
  }
  return matched && actual.length >= parts.length;
}

function assess(advisory, inventory, match) {
  const version = String(inventory?.version || '').trim();
  const affected = String(advisory?.affected || '').trim();
  const fixed = String(advisory?.fixed || '').trim();
  let verdict = 'VERIFY MATCH';
  let versionCheck = 'Affected-version details not sufficient';

  if (!affected && !fixed) versionCheck = 'Affected versions / fixed version not provided';
  else if (!version) versionCheck = 'Inventory version missing';
  else if (fixed && verCmp(version, fixed) >= 0) {
    verdict = 'NOT AFFECTED';
    versionCheck = 'Version is at or above fixed version';
  } else if (affected.toLowerCase() === 'all') {
    verdict = 'IMPACTED';
    versionCheck = 'All versions are affected';
  } else if (affected) {
    const ranges = affected.split(';').map(value => value.trim()).filter(Boolean);
    let evaluated = false;
    let hit = false;
    for (const range of ranges) {
      if (range.toLowerCase() === 'all') { evaluated = true; hit = true; break; }
      const wildcard = range.match(/^=?\s*([0-9]+(?:\.(?:[0-9]+|x|\*)){0,5})$/i);
      if (wildcard && /[x*]/i.test(wildcard[1])) {
        evaluated = true;
        if (wildcardMatch(version, wildcard[1])) { hit = true; break; }
        continue;
      }
      const tokens = range.match(/(>=|<=|>|<|=)\s*([\w.+*-]+)/g) || [];
      if (!tokens.length) continue;
      let rangeMatches = true;
      for (const token of tokens) {
        const parsed = token.match(/(>=|<=|>|<|=)\s*([\w.+*-]+)/);
        if (parsed && !compareVersion(version, parsed[1], parsed[2])) rangeMatches = false;
      }
      evaluated = true;
      if (rangeMatches) { hit = true; break; }
    }
    if (evaluated) {
      verdict = hit ? 'IMPACTED' : 'NOT AFFECTED';
      versionCheck = hit ? 'Version matches affected-version range' : 'Version is outside affected-version ranges';
    } else versionCheck = 'Affected-version statement requires manual verification';
  }

  if (match === 'Partial' && verdict === 'IMPACTED') verdict = 'LIKELY IMPACTED';
  return { verdict, versionCheck };
}

module.exports = { norm, verCmp, assess, versionParts, wildcardMatch };
