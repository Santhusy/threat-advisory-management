'use strict';

function identityKeys(record, norm = value => String(value || '').trim().toLowerCase()) {
  if (!record || typeof record !== 'object') return [];
  const values = [];
  const add = value => {
    const key = norm(value);
    if (key && !values.includes(key)) values.push(key);
  };
  const addAlias = value => {
    for (const part of String(value || '').split(/[,;\n]+/)) add(part);
  };

  add(record.component);
  add(record.name);
  add(record.product);
  addAlias(record.aliases);
  if (record.vendor && record.product) {
    add(String(record.vendor) + ' ' + String(record.product));
    add(String(record.vendor) + '/' + String(record.product));
  }

  const cpes = [
    record.cpe,
    record.cpes,
    record.cpeCriteria,
    ...(Array.isArray(record.cpeCriteriaList) ? record.cpeCriteriaList : [])
  ].flat(Infinity);
  for (const cpe of cpes) {
    const value = String(cpe || '').trim();
    if (!value) continue;
    add(value);
    const parts = value.split(':');
    if (parts[0] === 'cpe' && parts.length > 4) {
      const vendor = parts[3];
      const product = parts[4];
      if (vendor && product) {
        add(vendor + ' ' + product);
        add(vendor + '/' + product);
        add(product.replace(/_/g, '-'));
      }
    }
  }

  const purls = [record.purl, record.packageUrl, record.packageURL].flat(Infinity);
  for (const purl of purls) {
    const value = String(purl || '').trim();
    if (!value) continue;
    add(value);
    const withoutVersion = value.split('@').slice(0, value.startsWith('pkg:') ? 1 : -1).join('@');
    if (withoutVersion) add(withoutVersion);
    const packagePath = value.replace(/^pkg:[^/]+\//i, '').split('@')[0];
    if (packagePath) {
      add(packagePath);
      add(packagePath.split('/').pop());
    }
  }

  return values;
}

function createAdvisoryIndex({getAdvisories, getVersion, norm = value => String(value || '').trim().toLowerCase()}) {
  if (typeof getAdvisories !== 'function') throw new TypeError('Advisory index requires an advisory provider.');

  let indexedAdvisories = null;
  let indexedVersion;
  let byIdentity = new Map();
  let byReference = new Map();

  function ensureIndex() {
    const advisories = getAdvisories() || [];
    const version = typeof getVersion === 'function' ? getVersion() : advisories;
    if (advisories === indexedAdvisories && version === indexedVersion) return;

    byIdentity = new Map();
    byReference = new Map();
    for (const advisory of advisories) {
      for (const key of identityKeys(advisory, norm)) {
        let rows = byIdentity.get(key);
        if (!rows) {
          rows = new Set();
          byIdentity.set(key, rows);
        }
        rows.add(advisory);
      }
      for (const value of [advisory.id, advisory.cve, advisory.advisoryId]) {
        const key = String(value || '').trim().toUpperCase();
        if (!key) continue;
        let rows = byReference.get(key);
        if (!rows) {
          rows = new Set();
          byReference.set(key, rows);
        }
        rows.add(advisory);
      }
    }
    indexedAdvisories = advisories;
    indexedVersion = version;
  }

  function select({components = [], advisoryIds = [], fullScan = false} = {}) {
    ensureIndex();
    const advisories = indexedAdvisories || [];
    if (fullScan || (!components.length && !advisoryIds.length)) return advisories;

    const selected = new Set();
    for (const component of components) {
      for (const advisory of byIdentity.get(norm(component)) || []) selected.add(advisory);
    }
    for (const id of advisoryIds) {
      for (const advisory of byReference.get(String(id || '').trim().toUpperCase()) || []) {
        selected.add(advisory);
      }
    }
    return [...selected];
  }

  return {
    select,
    invalidate() {
      indexedAdvisories = null;
      indexedVersion = undefined;
    }
  };
}

module.exports = {createAdvisoryIndex, identityKeys};
