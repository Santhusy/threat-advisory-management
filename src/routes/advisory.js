'use strict';

function buildCertInLatestResponse(db, settings) {
  const items = (db.advisories || [])
    .filter(x => String(x.source || '').toLowerCase().includes('cert-in') || String(x.source || '').toLowerCase().includes('certin'))
    .sort((a, b) => Date.parse(b.publishedDate || 0) - Date.parse(a.publishedDate || 0))
    .slice(0, 6)
    .map(x => ({
      id: x.advisoryId || x.id || x.cve,
      title: x.description || x.component || x.cve,
      date: x.publishedDate || '',
      url: x.url || 'https://www.cert-in.org.in/'
    }));
  const meta = settings.sourceMeta?.certin || {};
  return { items, lastChecked: meta.lastChecked || null, status: meta.lastStatus || 'Not run', error: meta.lastError || '' };
}

function handleAdvisoryRoute({ req, res, u, db, settings, send }) {
  if (req.method !== 'GET' || u.pathname !== '/api/certin-latest') return false;
  send(res, 200, buildCertInLatestResponse(db, settings));
  return true;
}

module.exports = { buildCertInLatestResponse, handleAdvisoryRoute };
