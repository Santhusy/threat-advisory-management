'use strict';

const { correlateThreatArticle, extractThreatArticleIndicators } = require('../services/threat-intelligence');

function redactFeedRefreshStatus(status, user) {
  if (['admin', 'superadmin'].includes(String(user?.role || '').toLowerCase())) return status;
  const { startedBy, lastResult, lastError, ...visible } = status || {};
  return {
    ...visible,
    lastError: lastError ? 'One or more feed sources could not be refreshed. Contact an administrator for details.' : ''
  };
}

async function handleFeedRoutes(context = {}) {
  const {
    req, res, u, a, requireRole, body, send, settings, db,
    saveSettings, saveDb, flushPersistence, feedIngestion, feedRefreshScheduler,
    feedRefreshState, impactScanScheduler, crypto, feedItems,
    priorityFor, exploitationSignal
  } = context;
  const {
    URLS, syncEpssScores, runAllFeeds, certInAdvisoryRows
  } = feedIngestion || {};

  if (req.method === 'GET' && u.pathname === '/api/schedule') {
    if (!requireRole(a, res, ['admin'])) return true;
    return send(res, 200, {
      autoRefresh: !!settings.autoRefresh,
      refreshMinutes: Number(settings.refreshMinutes) || 15,
      lastRun: settings.lastFeedRun || null,
      nextRun: settings.nextFeedRun || null
    }), true;
  }

  if (req.method === 'POST' && u.pathname === '/api/schedule') {
    if (!requireRole(a, res, ['admin'])) return true;
    const values = await body(req);
    const minutes = Number(values.refreshMinutes);
    if (!Number.isInteger(minutes) || minutes < 15 || minutes > 1440) {
      send(res, 400, {error: 'Refresh interval must be a whole number between 15 and 1440 minutes.'});
      return true;
    }
    settings.refreshMinutes = minutes;
    settings.autoRefresh = !!values.autoRefresh;
    feedRefreshScheduler.configureAutoRefresh();
    send(res, 200, {
      ok: true,
      autoRefresh: settings.autoRefresh,
      refreshMinutes: settings.refreshMinutes,
      nextRun: settings.nextFeedRun || null
    });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/config') {
    if (!requireRole(a, res, ['admin'])) return true;
    const safe = {...settings, nvdApiKey: settings.nvdApiKey ? '********' : ''};
    send(res, 200, {settings: safe});
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/config') {
    if (!requireRole(a, res, ['admin'])) return true;
    const values = await body(req);
    if (values.refreshMinutes !== undefined &&
        (!Number.isInteger(Number(values.refreshMinutes)) ||
         Number(values.refreshMinutes) < 15 || Number(values.refreshMinutes) > 1440)) {
      send(res, 400, {error: 'Refresh interval must be a whole number between 15 and 1440 minutes.'});
      return true;
    }
    for (const key of [
      'minCvss', 'lookbackDays', 'useKev', 'useEuvd', 'includeAllKev',
      'autoPromote', 'autoScan', 'autoRefresh', 'refreshMinutes', 'watchMin',
      'majorMin', 'newsNeeded', 'majorList', 'rssFeeds', 'sourceEnabled',
      'priorityRules', 'notifyPriorities'
    ]) {
      if (values[key] !== undefined) settings[key] = values[key];
    }
    if (values.nvdApiKey !== undefined && values.nvdApiKey !== '********') {
      settings.nvdApiKey = values.nvdApiKey;
    }
    settings.refreshMinutes = Number(settings.refreshMinutes) || 15;
    settings.rssFeeds = (settings.rssFeeds || [])
      .filter(item => item && /^https?:\/\//i.test(item.url || ''))
      .map(item => ({
        name: String(item.name || new URL(item.url).hostname).slice(0, 80),
        url: item.url,
        enabled: item.enabled !== false
      }));
    saveSettings();
    feedRefreshScheduler.configureAutoRefresh();
    send(res, 200, {ok: true, settings: {...settings, nvdApiKey: settings.nvdApiKey ? '********' : ''}});
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/epss/status') {
    if (!requireRole(a, res, ['admin'])) return true;
    send(res, 200, {
      enabled: settings.sourceEnabled?.epss !== false,
      autoDaily: true,
      intervalHours: 24,
      nextSync: settings.epssNextSync || null,
      lastSync: settings.epssLastSync || null,
      scoreDate: settings.epssScoreDate || null,
      lastStatus: settings.epssLastStatus || 'Not run',
      lastError: settings.epssLastError || '',
      scoresDownloaded: settings.epssScoresDownloaded || 0,
      advisoriesUpdated: settings.epssAdvisoriesUpdated || 0,
      resultsUpdated: settings.epssResultsUpdated || 0
    });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/epss/refresh') {
    if (!requireRole(a, res, ['admin', 'superadmin'])) return true;
    if (feedRefreshState.isBusy()) {
      if (!feedRefreshState.snapshot().running) {
        feedRefreshState.begin('Another user', 'Refreshing EPSS dataset');
      }
      send(res, 200, {
        ok: true, running: true, alreadyRunning: true,
        message: 'A feed refresh is already running.',
        feedStatus: feedRefreshState.snapshot()
      });
      return true;
    }
    feedRefreshState.setBusy(true);
    feedRefreshState.begin(a.user, 'Downloading FIRST EPSS dataset');
    settings.epssLastStatus = 'Running';
    settings.epssLastError = '';
    saveSettings();
    try {
      const result = await syncEpssScores(true);
      settings.epssLastStatus = 'Successful';
      settings.epssLastError = '';
      saveSettings();
      feedRefreshState.setBusy(false);
      feedRefreshState.finish();
      send(res, 200, {...result, running: false, feedStatus: feedRefreshState.snapshot()});
    } catch (error) {
      settings.epssLastStatus = 'Failed';
      settings.epssLastError = error.message;
      saveSettings();
      feedRefreshState.setBusy(false);
      feedRefreshState.finish(error);
      send(res, 502, {
        error: error.message,
        lastSync: settings.epssLastSync || null,
        feedStatus: feedRefreshState.snapshot()
      });
    } finally {
      if (feedRefreshState.isBusy()) {
        feedRefreshState.setBusy(false);
        feedRefreshState.finish();
      }
    }
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/threat-intelligence/news') {
    const articles = Array.isArray(db.threatIntelligenceArticles) ? db.threatIntelligenceArticles : [];
    const search = String(u.searchParams.get('q') || '').trim().toLowerCase().slice(0, 200);
    const source = String(u.searchParams.get('source') || '').trim().toLowerCase();
    const severity = String(u.searchParams.get('severity') || '').trim().toLowerCase();
    const technique = String(u.searchParams.get('technique') || '').trim().toUpperCase().slice(0, 12);
    const exploitedOnly = u.searchParams.get('exploited') === 'true';
    const correlatedOnly = u.searchParams.get('correlated') === 'true';
    const rawDays = u.searchParams.get('days');
    const parsedDays = rawDays === null ? 30 : Number(rawDays);
    const days = Number.isFinite(parsedDays) ? Math.max(0, Math.min(90, parsedDays)) : 30;
    const page = Math.max(1, Number(u.searchParams.get('page')) || 1);
    const pageSize = Math.max(10, Math.min(100, Number(u.searchParams.get('pageSize')) || 25));
    const cutoff = days ? Date.now() - days * 86400000 : 0;
    const enriched = articles.map(item => ({...item, ...extractThreatArticleIndicators(item), ...correlateThreatArticle(item, db)}));
    const filtered = enriched.filter(item => {
      if (source && String(item.source || '').toLowerCase() !== source) return false;
      const published = Date.parse(item.publishedAt || item.updatedAt || '') || 0;
      if (cutoff && published && published < cutoff) return false;
      if (search && ![item.title, item.summary, item.source, ...(item.cves || [])].join(' ').toLowerCase().includes(search)) return false;
      if (severity && !item.correlations.some(match => String(match.severity || '').toLowerCase() === severity)) return false;
      if (technique && !(item.attackTechniques || []).includes(technique)) return false;
      if (exploitedOnly && !item.knownExploited) return false;
      if (correlatedOnly && !item.correlatedCveCount) return false;
      return true;
    }).sort((x,y) => Date.parse(y.publishedAt || y.updatedAt || 0) - Date.parse(x.publishedAt || x.updatedAt || 0));
    const userId = String(a.user.id);
    const items = filtered.slice((page - 1) * pageSize, page * pageSize).map(item => ({
      ...item, isRead: Array.isArray(item.readBy) && item.readBy.includes(userId), readBy: undefined
    }));
    const sources = [...new Set(articles.map(item => String(item.source || '')).filter(Boolean))].sort();
    const articleCorrelations = enriched.filter(item => item.correlatedCveCount > 0);
    send(res, 200, {
      items, total: filtered.length, page, pageSize, sources,
      unread: articles.filter(item => !(item.readBy || []).includes(userId)).length,
      intelligence: {
        correlatedArticles: articleCorrelations.length,
        articlesWithKnownExploits: enriched.filter(item => item.knownExploited).length,
        articlesWithAttackTechniques: enriched.filter(item => item.attackTechniques.length).length,
        distinctAttackTechniques: [...new Set(enriched.flatMap(item => item.attackTechniques))].length,
        linkedAdvisories: articleCorrelations.reduce((sum, item) => sum + item.matchedAdvisoryCount, 0),
        linkedFindings: articleCorrelations.reduce((sum, item) => sum + item.matchedFindingCount, 0)
      }
    });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/threat-intelligence/news/read') {
    const values = await body(req);
    const ids = new Set((Array.isArray(values.ids) ? values.ids : [values.id]).map(String).filter(Boolean).slice(0, 200));
    const userId = String(a.user.id);
    let updated = 0;
    for (const item of (Array.isArray(db.threatIntelligenceArticles) ? db.threatIntelligenceArticles : [])) {
      if (!ids.has(String(item.id))) continue;
      item.readBy = Array.isArray(item.readBy) ? item.readBy : [];
      if (!item.readBy.includes(userId)) { item.readBy.push(userId); updated++; }
    }
    if (updated) saveDb();
    send(res, 200, { ok: true, updated });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/feeds/status') {
    send(res, 200, redactFeedRefreshStatus(feedRefreshState.snapshot(), a?.user));
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/feeds/refresh') {
    if (!requireRole(a, res, ['admin', 'analyst', 'superadmin'])) return true;
    if (impactScanScheduler.isActive()) {
      send(res, 409, {error: 'An impact scan is running. Retry feed refresh after it completes.'});
      return true;
    }
    if (impactScanScheduler.status().running) {
      send(res, 409, {error: 'An impact scan is running. Wait for it to finish before refreshing threat feeds.'});
      return true;
    }
    if (feedRefreshState.isBusy()) {
      send(res, 202, {
        ok: true, running: true, alreadyRunning: true,
        message: 'A feed refresh is already running.',
        feedStatus: feedRefreshState.snapshot()
      });
      return true;
    }

    feedRefreshState.setBusy(true);
    feedRefreshState.begin(a.user, 'Starting threat feed refresh');
    setImmediate(() => {
      void (async () => {
        let failure = null;
        let result = null;
        try {
          feedRefreshState.setPhase('Fetching CISA KEV, CVE Program, NVD, EUVD and configured feeds');
          result = await runAllFeeds(true);
          feedRefreshState.setPhase('Updating EPSS scores');
          try {
            result.epss = await syncEpssScores(false);
          } catch (error) {
            settings.epssLastStatus = 'Failed';
            settings.epssLastError = error.message || 'EPSS synchronization failed';
            if (!Array.isArray(result.log)) result.log = [];
            result.log.push('EPSS synchronization warning: ' + settings.epssLastError);
          }
          settings.lastFeedRun = new Date().toISOString();
          settings.lastFeedRunStatus = 'Successful';
          settings.lastFeedRunError = '';
          settings.nextFeedRun = settings.autoRefresh
            ? new Date(Date.now() + Math.max(15, Number(settings.refreshMinutes) || 15) * 60000).toISOString()
            : null;
          feedRefreshState.setLastResult({
            candidates: Number(result.candidates) || 0,
            added: Number(result.added) || 0,
            updated: Number(result.updated) || 0,
            log: Array.isArray(result.log) ? result.log.slice(-100) : []
          });
          console.log('Manual threat-feed refresh completed:', JSON.stringify(feedRefreshState.snapshot().lastResult));
        } catch (error) {
          failure = error;
          settings.lastFeedRunStatus = 'Failed';
          settings.lastFeedRunError = String(error.message || error).slice(0, 1000);
          console.error('Manual threat-feed refresh failed:', error.message || error);
        } finally {
          try {
            saveSettings();
            if (typeof flushPersistence === 'function') await flushPersistence();
          } catch (saveError) {
            failure = failure || saveError;
            console.error('Could not persist feed-refresh completion state:', saveError.message);
          }
          feedRefreshState.setBusy(false);
          feedRefreshState.finish(failure);
        }
      })();
    });
    send(res, 202, {
      ok: true, running: true, started: true,
      message: 'Threat feed refresh started in the background.',
      feedStatus: feedRefreshState.snapshot()
    });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/feeds/test-rss') {
    if (!requireRole(a, res, ['admin'])) return true;
    const values = await body(req);
    const response = await fetch(values.url, {headers: {'user-agent': 'ThreatAdvisoryImpactScanner/2.1'}, signal: AbortSignal.timeout(15000)});
    if (!response.ok) throw Error('HTTP ' + response.status);
    const items = feedItems(await response.text());
    send(res, 200, {ok: true, items: items.length, examples: items.slice(0, 3).map(item => ({title: item.title, link: item.link}))});
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/source-test') {
    if (!requireRole(a, res, ['admin'])) return true;
    const values = await body(req);
    if (!values.url) {
      send(res, 400, {error: 'Source URL is required'});
      return true;
    }
    const response = await fetch(values.url, {
      headers: {
        'user-agent': 'Mozilla/5.0 ThreatAdvisoryManagement/3.0',
        'accept': 'application/rss+xml,application/atom+xml,application/json,text/html,*/*'
      },
      signal: AbortSignal.timeout(15000)
    });
    if (!response.ok) throw Error('HTTP ' + response.status);
    const contentType = response.headers.get('content-type') || '';
    const content = await response.text();
    let recordsFound = 0;
    if (values.type === 'RSS / Atom') recordsFound = feedItems(content).length;
    else if (values.type === 'Website Monitoring') {
      recordsFound = (values.parser === 'certin'
        ? certInAdvisoryRows(content, values.listingUrl || values.url)
        : certInAdvisoryRows(content, values.url)).length;
    } else {
      try {
        const parsed = JSON.parse(content);
        recordsFound = Array.isArray(parsed) ? parsed.length : (parsed.advisories || parsed.items || parsed.vulnerabilities || []).length;
      } catch {
        recordsFound = 0;
      }
    }
    send(res, 200, {ok: true, status: response.status, contentType, recordsFound});
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/feed-history') {
    if (!requireRole(a, res, ['admin'])) return true;
    const items = (Array.isArray(db.feedLog) ? db.feedLog : []).slice(0, 25).map(entry => ({
      source: String(entry.source || 'Threat feed refresh'),
      time: entry.time || null,
      candidates: Number(entry.candidates) || 0,
      added: Number(entry.added) || 0,
      updated: Number(entry.updated) || 0,
      removed: Number(entry.removed) || 0,
      log: Array.isArray(entry.log) ? entry.log.slice(-30).map(line => String(line)) : []
    }));
    send(res, 200, {items});
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/source-catalog') {
    if (!requireRole(a, res, ['admin'])) return true;
    send(res, 200, {sources: [
      {
        id: 'certin', name: 'CERT-In', type: 'Website Monitoring',
        url: 'https://www.cert-in.org.in/',
        listingUrl: 'https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST',
        parser: 'certin',
        enabled: (settings.customSources || []).some(item => item.id === 'certin')
          ? (settings.customSources || []).find(item => item.id === 'certin').enabled
          : true,
        intervalMinutes: 30, ...(settings.sourceMeta?.certin || {}), builtIn: true
      },
      {
        id: 'cisaKev', name: 'CISA Known Exploited Vulnerabilities', type: 'JSON feed',
        url: URLS.kev, enabled: settings.sourceEnabled?.cisaKev !== false,
        ...(settings.sourceMeta?.cisaKev || {}), builtIn: true
      },
      {
        id: 'cveProgram', name: 'CVE Program', type: 'JSON API',
        url: 'https://github.com/CVEProject/cvelistV5',
        enabled: settings.sourceEnabled?.cveProgram !== false,
        ...(settings.sourceMeta?.cveProgram || {}), builtIn: true
      },
      {
        id: 'nvd', name: 'NIST NVD', type: 'REST API',
        url: URLS.nvd, enabled: settings.sourceEnabled?.nvd !== false,
        ...(settings.sourceMeta?.nvd || {}), builtIn: true
      },
      {
        id: 'euvd', name: 'ENISA EUVD', type: 'REST API',
        url: URLS.euvd, enabled: settings.sourceEnabled?.euvd !== false,
        ...(settings.sourceMeta?.euvd || {}), builtIn: true
      },
      {
        id: 'epss', name: 'FIRST EPSS', type: 'REST API',
        url: URLS.epss, enabled: settings.sourceEnabled?.epss !== false,
        ...(settings.sourceMeta?.epss || {}), builtIn: true
      },
      ...(settings.rssFeeds || []).map((item, index) => ({...item, id: item.id || 'custom-' + index, type: 'RSS / Atom', builtIn: false})),
      ...(settings.customSources || []).filter(item => item.id !== 'certin')
        .map((item, index) => ({...item, id: item.id || 'custom-source-' + index, builtIn: false}))
    ]});
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/source-catalog') {
    if (!requireRole(a, res, ['admin'])) return true;
    const values = await body(req);
    if (values.sourceEnabled) {
      settings.sourceEnabled = {
        ...settings.sourceEnabled,
        ...Object.fromEntries(Object.entries(values.sourceEnabled)
          .filter(([key]) => ['cisaKev', 'cveProgram', 'nvd', 'euvd', 'epss'].includes(key))
          .map(([key, value]) => [key, !!value]))
      };
    }
    if (values.customSources) {
      const legacy = (settings.rssFeeds || []).map(item => ({
        ...item, type: 'RSS / Atom', parser: 'generic-rss',
        intervalMinutes: Number(settings.refreshMinutes) || 15
      }));
      settings.customSources = [
        ...values.customSources.filter(item => item && item.name && item.url),
        ...legacy.filter(item => !values.customSources.some(candidate => candidate.url === item.url))
      ].map(item => ({...item, enabled: item.enabled !== false}));
      settings.rssFeeds = [];
    }
    if (values.rssFeeds) {
      settings.rssFeeds = values.rssFeeds
        .filter(item => item && /^https?:\/\//i.test(item.url || ''))
        .map(item => ({
          id: item.id || crypto.randomUUID(),
          name: String(item.name || new URL(item.url).hostname).slice(0, 80),
          url: item.url,
          enabled: item.enabled !== false
        }));
    }
    saveSettings();
    send(res, 200, {ok: true, sourceEnabled: settings.sourceEnabled});
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/priority-rules') {
    if (!requireRole(a, res, ['admin'])) return true;
    send(res, 200, {priorityRules: settings.priorityRules, notifyPriorities: settings.notifyPriorities || ['Critical', 'High']});
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/priority-rules') {
    if (!requireRole(a, res, ['admin'])) return true;
    const values = await body(req);
    const rules = values.priorityRules || settings.priorityRules || {};
    const threshold = Number(rules.epssThreshold ?? 0.1);
    if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
      send(res, 400, {error: 'EPSS threshold must be between 0 and 1 (0% to 100%).'});
      return true;
    }
    for (const [key, fallback] of [['critical', 9], ['high', 7], ['medium', 4], ['low', 0.1]]) {
      const value = Number(rules[key]?.cvss ?? fallback);
      if (!Number.isFinite(value) || value < 0 || value > 10) {
        send(res, 400, {error: 'CVSS thresholds must be between 0 and 10.'});
        return true;
      }
      rules[key] = {cvss: value};
    }
    rules.epssThreshold = threshold;
    settings.priorityRules = rules;
    settings.notifyPriorities = values.notifyPriorities || settings.notifyPriorities;
    for (const advisory of db.advisories) {
      advisory.priority = priorityFor(advisory);
      advisory.exploitationSignal = exploitationSignal(advisory);
    }
    for (const result of db.results) {
      result.priority = priorityFor(result);
      result.exploitationSignal = exploitationSignal(result);
    }
    for (const item of (db.notificationQueue || [])) {
      const linked = db.results.find(result => result.id === item.resultId);
      if (linked) item.priority = linked.priority;
    }
    saveSettings();
    saveDb();
    send(res, 200, {ok: true, updatedAdvisories: db.advisories.length, updatedResults: db.results.length});
    return true;
  }

  if (req.method === 'POST' &&
      ['/api/feeds/kev', '/api/feeds/cve-delta', '/api/feeds/epss'].includes(u.pathname)) {
    if (!requireRole(a, res, ['admin', 'analyst'])) return true;
    if (feedRefreshState.isBusy()) {
      send(res, 409, {error: 'A threat-feed refresh is already running.'});
      return true;
    }
    if (impactScanScheduler.isActive() || impactScanScheduler.status().running) {
      send(res, 409, {error: 'An impact scan is running. Retry after it completes.'});
      return true;
    }
    feedRefreshState.setBusy(true);
    feedRefreshState.begin(a.user, 'Legacy feed refresh');
    let failure = null;
    try {
      const result = await runAllFeeds(true);
      send(res, 200, result);
    } catch (error) {
      failure = error;
      throw error;
    } finally {
      feedRefreshState.setBusy(false);
      feedRefreshState.finish(failure);
    }
    return true;
  }

  return false;
}

module.exports = { handleFeedRoutes, redactFeedRefreshStatus };
