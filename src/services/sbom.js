'use strict';

const { createHash } = require('node:crypto');

function clean(value, max = 500) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

function normalizePurl(value) {
  const purl = clean(value, 2000);
  return /^pkg:[a-z0-9.+-]+\//i.test(purl) ? purl : '';
}

function normalizeCpe(value) {
  const cpe = clean(value, 2000).toLowerCase();
  return cpe.startsWith('cpe:2.3:') || cpe.startsWith('cpe:/') ? cpe : '';
}

function normalizeHashes(values) {
  return (Array.isArray(values) ? values : []).map(item => {
    const rawAlgorithm = clean(item?.alg || item?.algorithm, 30).toUpperCase();
    const algorithm = ({ SHA1: 'SHA-1', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512' })[rawAlgorithm] || rawAlgorithm;
    const content = clean(item?.content || item?.checksumValue, 256).toLowerCase();
    if (!/^(MD5|SHA-1|SHA-256|SHA-384|SHA-512|SHA3-256|SHA3-384|SHA3-512)$/.test(algorithm)) return null;
    if (!/^[a-f0-9]{32,128}$/.test(content)) return null;
    return { algorithm, content };
  }).filter(Boolean).slice(0, 12);
}

function parseSbomDocument(document) {
  const source = typeof document === 'string' ? JSON.parse(document) : document;
  if (!source || typeof source !== 'object' || Array.isArray(source)) throw new Error('SBOM must be a JSON object.');
  let format = '', components = [], metadata = {};
  if (String(source.bomFormat || '').toLowerCase() === 'cyclonedx' || Array.isArray(source.components)) {
    format = 'CycloneDX';
    metadata = { name: clean(source.metadata?.component?.name || source.metadata?.component?.bomRef || source.serialNumber, 250), version: clean(source.metadata?.component?.version, 120), specVersion: clean(source.specVersion, 40) };
    components = (Array.isArray(source.components) ? source.components : []).map(item => {
      const properties = Array.isArray(item.properties) ? item.properties : [];
      const property = name => properties.find(entry => String(entry.name || '').toLowerCase() === name)?.value;
      const purl = normalizePurl(item.purl || '');
      const cpe = normalizeCpe(item.cpe || '');
      return {
        component: clean(item.name, 250), version: clean(item.version, 120),
        componentVendor: clean(item.group || item.publisher || item.supplier?.name, 200),
        purl, cpe, componentAliases: clean(item.bomRef, 300), hashes: normalizeHashes(item.hashes),
        assetCriticality: clean(property('threavise:asset-criticality') || property('asset-criticality'), 40),
        internetFacing: (property('threavise:internet-facing') ?? property('internet-facing')) === undefined ? null : /^(true|yes|1)$/i.test(String(property('threavise:internet-facing') ?? property('internet-facing'))),
        sbomType: clean(item.type, 40), licenses: (item.licenses || []).slice(0, 10).map(x => clean(x.license?.id || x.license?.name || x.expression, 120)).filter(Boolean)
      };
    });
  } else if (String(source.spdxVersion || '').startsWith('SPDX-') || Array.isArray(source.packages)) {
    format = 'SPDX';
    metadata = { name: clean(source.name, 250), version: '', specVersion: clean(source.spdxVersion, 40) };
    components = (Array.isArray(source.packages) ? source.packages : []).map(item => {
      const refs = Array.isArray(item.externalRefs) ? item.externalRefs : [];
      const purlRef = refs.find(ref => /PACKAGE-MANAGER/i.test(ref.referenceCategory || '') && /purl/i.test(ref.referenceType || ''));
      const cpeRef = refs.find(ref => /SECURITY/i.test(ref.referenceCategory || '') && /cpe/i.test(ref.referenceType || ''));
      const annotations = (Array.isArray(source.annotations) ? source.annotations : []).filter(annotation => String(annotation.annotator || '').includes(clean(item.name, 100)));
      const purl = normalizePurl(purlRef?.referenceLocator || '');
      const cpe = normalizeCpe(cpeRef?.referenceLocator || '');
      return {
        component: clean(item.name, 250), version: clean(item.versionInfo, 120),
        componentVendor: clean(item.originator || item.supplier, 200), purl, cpe,
        componentAliases: clean(item.SPDXID, 300), hashes: normalizeHashes(item.checksums),
        assetCriticality: '', internetFacing: null, sbomType: 'library',
        licenses: [clean(item.licenseConcluded || item.licenseDeclared, 120)].filter(Boolean)
      };
    });
  } else {
    throw new Error('Unsupported SBOM format. Upload CycloneDX JSON or SPDX JSON.');
  }
  const seen = new Set(), unique = [];
  for (const item of components) {
    if (!item.component) continue;
    const key = (item.purl || item.cpe || [item.component, item.version].join('@')).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key); unique.push(item);
  }
  if (!unique.length) throw new Error('The SBOM does not contain importable named components.');
  if (unique.length > 5000) throw new Error('SBOM contains more than 5,000 unique components. Split it into smaller files.');
  const raw = JSON.stringify(source);
  return {
    format, metadata, components: unique,
    fingerprint: createHash('sha256').update(raw).digest('hex'),
    sourceComponentCount: components.length, uniqueComponentCount: unique.length
  };
}

function summarizeAttackSurface(inventory = []) {
  const rows = Array.isArray(inventory) ? inventory : [];
  const facing = rows.filter(row => row.internetFacing === true || /^(true|yes|1)$/i.test(String(row.internetFacing || '')));
  const critical = facing.filter(row => /critical|tier\s*1/i.test(String(row.assetCriticality || '')));
  return {
    totalAssets: rows.length,
    internetFacingAssets: facing.length,
    criticalInternetFacingAssets: critical.length,
    exposureUnknown: rows.filter(row => row.internetFacing === undefined || row.internetFacing === null || row.internetFacing === '').length,
    assetsWithCriticality: rows.filter(row => clean(row.assetCriticality)).length
  };
}

function extractAttackTechniques(records = []) {
  const counts = new Map();
  for (const record of Array.isArray(records) ? records : []) {
    const values = [record.attackTechniques, record.mitreAttack, record.mitreTechniques, record.attackTechnique];
    const text = values.flatMap(value => Array.isArray(value) ? value : [value]).map(value => value && typeof value === 'object' ? (value.id || value.techniqueId || '') : value).join(' ');
    for (const match of text.matchAll(/\bT\d{4}(?:\.\d{3})?\b/gi)) {
      const id = match[0].toUpperCase();
      counts.set(id, (counts.get(id) || 0) + 1);
    }
  }
  return [...counts.entries()].map(([id, count]) => ({ id, count })).sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
}

module.exports = { parseSbomDocument, summarizeAttackSurface, extractAttackTechniques, normalizeHashes };
