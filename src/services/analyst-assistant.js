'use strict';

const CVE_PATTERN = /\bCVE-\d{4}-\d{4,7}\b/gi;
const STOP_WORDS = new Set(['the','and','for','with','from','that','this','what','which','show','find','about','please','does','have','been','into','are','was','were','our','your','how','can']);

function termsOf(question) {
  return String(question || '').toLowerCase().match(/[a-z0-9._-]{3,}/g)?.filter(term => !STOP_WORDS.has(term)) || [];
}

function createAnalystAssistantService({ getDb, teamScopedResults, getVisibleInventory, env = process.env, fetchImpl = globalThis.fetch } = {}) {
  if (typeof getDb !== 'function' || typeof teamScopedResults !== 'function' || typeof getVisibleInventory !== 'function') {
    throw new TypeError('Analyst assistant requires team-scoped workspace access.');
  }
  const requestTimes = new Map();
  const providerEnabled = () => env.THREAVISE_AI_DATA_SHARING === 'true' &&
    /^https:\/\//i.test(String(env.THREAVISE_AI_API_URL || '')) &&
    !!String(env.THREAVISE_AI_API_KEY || '') && !!String(env.THREAVISE_AI_MODEL || '');

  function buildEvidence(question, user) {
    const db = getDb() || {};
    const query = String(question || '').trim().slice(0, 1200);
    const terms = termsOf(query);
    const cves = [...new Set(query.toUpperCase().match(/CVE-[0-9]{4}-[0-9]{4,7}/g) || [])];
    const techniques = [...new Set(query.toUpperCase().match(/\\bT\\d{4}(?:\\.\\d{3})?\\b/g) || [])];
    const matches = (record, fields) => {
      const haystack = fields.map(field => record?.[field]).filter(Boolean).join(' ').toLowerCase();
      const recordCves = [record?.cve, record?.advisoryId, record?.id].map(value => String(value || '').toUpperCase());
      if (cves.length || techniques.length) {
        const techniqueValues = [record?.attackTechniques, record?.mitreAttack, record?.mitreTechniques, record?.attackTechnique]
          .flatMap(value => Array.isArray(value) ? value : [value])
          .map(value => value && typeof value === 'object' ? value.id || value.techniqueId || '' : value)
          .join(' ').toUpperCase();
        return cves.some(cve => recordCves.includes(cve) || haystack.includes(cve.toLowerCase())) ||
          techniques.some(id => techniqueValues.includes(id) || haystack.includes(id.toLowerCase()));
      }
      return terms.some(term => haystack.includes(term));
    };
    const advisories = (Array.isArray(db.advisories) ? db.advisories : [])
      .filter(row => matches(row, ['cve','advisoryId','id','title','description','component','product','source']))
      .slice(0, 30);
    const findings = (teamScopedResults(user) || [])
      .filter(row => matches(row, ['cve','advisoryId','id','product','component','matched','severity','status']))
      .slice(0, 30);
    const visibleInventory = getVisibleInventory(user) || [];
    const directInventory = visibleInventory.filter(row => matches(row, ['product','productId','component','version','purl','cpe','environment']));
    const linkedInventory = visibleInventory.filter(item => findings.some(finding => {
      const productMatch = String(item.product || item.productId || '').trim().toLowerCase() === String(finding.product || finding.productId || '').trim().toLowerCase();
      const componentMatch = String(item.component || '').trim().toLowerCase() === String(finding.component || finding.matched || '').trim().toLowerCase();
      const versionMatch = !finding.version || !item.version || String(item.version).trim() === String(finding.version).trim();
      return productMatch && componentMatch && versionMatch;
    }));
    const inventory = [...new Map([...directInventory, ...linkedInventory].map(row => [String(row.id || [row.product,row.component,row.version].join('|')), row])).values()].slice(0, 30);
    const articles = (Array.isArray(db.threatIntelligenceArticles) ? db.threatIntelligenceArticles : [])
      .filter(row => matches(row, ['title','summary','source','url','cves','attackTechniques']))
      .slice(0, 15);
    return {
      query, cves, techniques, advisories, findings, inventory, articles,
      totals: {
        trackedAdvisories: advisories.length,
        impactFindings: findings.length,
        inventoryComponents: inventory.length,
        relatedThreatArticles: articles.length,
        criticalFindings: findings.filter(row => /critical/i.test(String(row.severity || '')) || Number(row.cvss) >= 9).length,
        highFindings: findings.filter(row => /high/i.test(String(row.severity || '')) || (Number(row.cvss) >= 7 && Number(row.cvss) < 9)).length,
        openFindings: findings.filter(row => !['verified patched','not affected','false positive','closed','n/a'].includes(String(row.status || '').toLowerCase())).length
      }
    };
  }

  function localAnswer(evidence) {
    const { totals, cves, techniques } = evidence;
    if (!totals.trackedAdvisories && !totals.impactFindings && !totals.inventoryComponents && !totals.relatedThreatArticles) {
      return {
        mode: 'Local evidence search',
        answer: 'No matching records were found in the data visible to your team.' + (cves.length ? ' Requested CVE(s): ' + cves.join(', ') + '.' : '') + ' This does not prove that the product or vulnerability is unaffected. Check the CVE identifier, product/component naming and inventory coverage.',
        findings: ['No matching tracked advisory, impact finding or inventory component was returned.', 'A missing match may indicate incomplete inventory identifiers or a feed that has not yet been ingested.'],
        evidence: { advisories: [], findings: [], inventory: [], threatArticles: [] }
      };
    }
    const lines = [
      'The current team-visible workspace contains ' + totals.trackedAdvisories + ' matching advisory record(s), ' +
      totals.impactFindings + ' impact finding(s) and ' + totals.inventoryComponents + ' inventory component(s).',
      totals.criticalFindings + ' matching findings are Critical and ' + totals.highFindings + ' are High by recorded severity/CVSS.',
      totals.openFindings + ' matching findings are not recorded in a terminal remediation state.'
    ];
    if (cves.length) lines.unshift('CVE scope: ' + cves.join(', ') + '.');
    if (techniques.length) lines.unshift('MITRE ATT&CK technique scope: ' + techniques.join(', ') + '.');
    if (totals.relatedThreatArticles) lines.push(totals.relatedThreatArticles + ' related threat-intelligence article(s) provide external context; validate their claims against tracked advisories and findings.');
    return {
      mode: 'Local evidence search',
      answer: lines.join(' '),
      findings: [
        'Use the Impact Results record as the source of truth for verdict, assignment, remediation status and SLA.',
        'Confirm component identity and version before treating a likely or verification-required match as confirmed impact.',
        'Review source advisory affected/fixed-version ranges and the latest inventory analysis timestamp before remediation.'
      ],
      evidence: {
        advisories: evidence.advisories.map(row => ({ cve: row.cve || row.advisoryId || row.id, title: row.title || row.description || '', severity: row.severity || '', cvss: row.cvss ?? null, source: row.source || '' })),
        findings: evidence.findings.map(row => ({ cve: row.cve || row.advisoryId, product: row.product || '', component: row.component || row.matched || '', version: row.version || '', severity: row.severity || '', verdict: row.verdict || '', status: row.status || '', slaDueAt: row.slaDueAt || '' })),
        inventory: evidence.inventory.map(row => ({ product: row.product || row.productId || '', component: row.component || '', version: row.version || '', environment: row.environment || '', purl: row.purl || '', cpe: row.cpe || '' })),
        threatArticles: evidence.articles.map(row => ({ title: row.title || '', source: row.source || '', url: row.url || '', publishedAt: row.publishedAt || '', cves: row.cves || [], attackTechniques: row.attackTechniques || [] }))
      }
    };
  }

  async function query(question, user) {
    const normalized = String(question || '').trim();
    if (normalized.length < 3) throw new Error('Enter a question of at least 3 characters.');
    if (normalized.length > 1200) throw new Error('Question must be 1,200 characters or fewer.');
    const now = Date.now(), key = String(user?.id || 'unknown');
    const recent = (requestTimes.get(key) || []).filter(stamp => now - stamp < 60000);
    if (recent.length >= 20) throw new Error('Assistant request limit reached. Wait one minute and try again.');
    recent.push(now); requestTimes.set(key, recent);

    const evidence = buildEvidence(normalized, user);
    const local = localAnswer(evidence);
    if (!providerEnabled()) return { ...local, provider: 'Local', externalProcessing: false };

    const promptContext = {
      query: evidence.query, cves: evidence.cves, totals: evidence.totals,
      advisories: evidence.advisories.slice(0, 15).map(row => ({ cve: row.cve || row.advisoryId || row.id, title: row.title || '', description: String(row.description || '').slice(0, 1600), severity: row.severity || '', cvss: row.cvss ?? null, source: row.source || '' })),
      findings: evidence.findings.slice(0, 15).map(row => ({ cve: row.cve || row.advisoryId, product: row.product || '', component: row.component || row.matched || '', version: row.version || '', severity: row.severity || '', verdict: row.verdict || '', status: row.status || '', slaDueAt: row.slaDueAt || '' })),
      inventory: evidence.inventory.slice(0, 15).map(row => ({ product: row.product || '', component: row.component || '', version: row.version || '', purl: row.purl || '', cpe: row.cpe || '', environment: row.environment || '' })),
      threatArticles: evidence.articles.slice(0, 10).map(row => ({ title: row.title || '', source: row.source || '', publishedAt: row.publishedAt || '', summary: String(row.summary || '').slice(0, 800), cves: row.cves || [], attackTechniques: row.attackTechniques || [] }))
    };
    try {
      const response = await fetchImpl(String(env.THREAVISE_AI_API_URL), {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer ' + String(env.THREAVISE_AI_API_KEY) },
        body: JSON.stringify({
          model: String(env.THREAVISE_AI_MODEL),
          temperature: 0.1,
          messages: [
            { role: 'system', content: 'You are a security vulnerability analyst. Use only supplied evidence. Distinguish confirmed facts from hypotheses, never claim an asset is vulnerable without a matching finding, identify missing evidence, and provide concise next steps. Do not expose secrets.' },
            { role: 'user', content: JSON.stringify(promptContext) }
          ]
        }),
        signal: AbortSignal.timeout(20000)
      });
      if (!response.ok) throw new Error('Configured AI provider returned HTTP ' + response.status);
      const payload = await response.json();
      const answer = String(payload.choices?.[0]?.message?.content || '').trim();
      if (!answer) throw new Error('Configured AI provider returned an empty response.');
      return { mode: 'AI-assisted analysis', answer, findings: local.findings, evidence: local.evidence, provider: 'Configured provider', externalProcessing: true };
    } catch {
      return { ...local, provider: 'Local fallback', externalProcessing: false, warning: 'The configured AI provider was unavailable. The response uses local evidence only.' };
    }
  }

  return {
    status: () => ({ enabled: providerEnabled(), mode: providerEnabled() ? 'AI-assisted with explicit data-sharing opt-in' : 'Local evidence search', externalProcessing: providerEnabled() }),
    query
  };
}

module.exports = { createAnalystAssistantService, termsOf };
