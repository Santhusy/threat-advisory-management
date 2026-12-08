'use strict';

const CVE_PATTERN = /\bCVE-\d{4}-\d{4,7}\b/gi;
const ATTACK_TECHNIQUE_PATTERN = /\bT\d{4}(?:\.\d{3})?\b/gi;

function normalizeCve(value) {
  const match = String(value || '').toUpperCase().match(/^CVE-\d{4}-\d{4,7}$/);
  return match ? match[0] : '';
}

function correlateThreatArticle(article, db = {}) {
  const cves = [...new Set((Array.isArray(article?.cves) ? article.cves : []).map(normalizeCve).filter(Boolean))];
  const advisories = Array.isArray(db.advisories) ? db.advisories : [];
  const results = Array.isArray(db.results) ? db.results : [];
  const matches = cves.map(cve => {
    const advisoryRows = advisories.filter(row => normalizeCve(row.cve || row.advisoryId || row.id) === cve);
    const resultRows = results.filter(row => normalizeCve(row.cve || row.advisoryId || row.id) === cve);
    const source = [...new Set(advisoryRows.flatMap(row => [row.source, ...(Array.isArray(row.discoverySources) ? row.discoverySources : [])]).filter(Boolean))];
    const scores = [...advisoryRows, ...resultRows].map(row => Number(row.cvss)).filter(Number.isFinite);
    const epss = [...advisoryRows, ...resultRows].map(row => Number(row.epss)).filter(Number.isFinite);
    const severity = [...advisoryRows, ...resultRows].map(row => String(row.severity || '')).find(Boolean) || '';
    const exploited = advisoryRows.some(row => row.knownExploited === true || row.kev === true || /cisa kev/i.test(String(row.source || '') + ' ' + String(row.discoverySources || '')));
    return {
      cve,
      advisoryCount: advisoryRows.length,
      findingCount: resultRows.length,
      severity,
      cvss: scores.length ? Math.max(...scores) : null,
      epss: epss.length ? Math.max(...epss) : null,
      knownExploited: exploited,
      sources: source.slice(0, 8)
    };
  });
  return {
    cves,
    correlations: matches,
    correlatedCveCount: matches.filter(row => row.advisoryCount || row.findingCount).length,
    matchedAdvisoryCount: matches.reduce((sum, row) => sum + row.advisoryCount, 0),
    matchedFindingCount: matches.reduce((sum, row) => sum + row.findingCount, 0),
    knownExploited: matches.some(row => row.knownExploited),
    maxCvss: matches.reduce((max, row) => row.cvss === null ? max : Math.max(max, row.cvss), null),
    maxEpss: matches.reduce((max, row) => row.epss === null ? max : Math.max(max, row.epss), null)
  };
}

function extractThreatArticleIndicators(article, cvesIn) {
  const content = [article?.title, article?.text, article?.summary, article?.description]
    .filter(Boolean).join(' ').slice(0, 20000);
  const extracted = typeof cvesIn === 'function' ? cvesIn(content) : (content.match(CVE_PATTERN) || []);
  const cves = [...new Set((Array.isArray(extracted) ? extracted : []).map(normalizeCve).filter(Boolean))];
  const attackTechniques = [...new Set((content.match(ATTACK_TECHNIQUE_PATTERN) || []).map(value => value.toUpperCase()))];
  return { cves, attackTechniques };
}

function extractThreatArticleCves(article, cvesIn) {
  return extractThreatArticleIndicators(article, cvesIn).cves;
}

module.exports = { normalizeCve, correlateThreatArticle, extractThreatArticleCves, extractThreatArticleIndicators };
