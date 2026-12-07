'use strict';

const crypto = require('node:crypto');
const { norm } = require('../domain/versioning');

/* threavise-coordinated-scan-debounce-v1 */

function createImpactScanScheduler({ getSettings, saveSettings, isFeedRunBusy, scan }) {
  if (typeof getSettings !== 'function' || typeof saveSettings !== 'function' ||
      typeof isFeedRunBusy !== 'function' || typeof scan !== 'function') {
    throw new TypeError('Impact scan scheduler requires settings, persistence, feed state and scan dependencies.');
  }

  const settings = getSettings();
  let impactScanActive = false;
  let impactScanScheduled = false;
  let impactScanPending = false;
  let impactScanTimer = null;
  const impactScanWaiters = [];

  const restored = settings.impactScanJobStatus && typeof settings.impactScanJobStatus === 'object'
    ? settings.impactScanJobStatus
    : null;

  function normalizeImpactScanComponents(value) {
    return Array.isArray(value) && value.length
      ? [...new Set(value.map(norm).filter(Boolean))]
      : [];
  }

  function normalizeImpactScanAdvisoryIds(value) {
    return Array.isArray(value) && value.length
      ? [...new Set(value.map(item => String(item || '').trim().toUpperCase()).filter(Boolean))]
      : [];
  }

  function mergeImpactScanComponents(current, incoming) {
    return [...new Set([
      ...normalizeImpactScanComponents(current),
      ...normalizeImpactScanComponents(incoming)
    ])];
  }

  function mergeImpactScanAdvisoryIds(current, incoming) {
    return [...new Set([
      ...normalizeImpactScanAdvisoryIds(current),
      ...normalizeImpactScanAdvisoryIds(incoming)
    ])];
  }

  function restoredSelection(job) {
    const components = normalizeImpactScanComponents(job.components);
    const advisoryIds = normalizeImpactScanAdvisoryIds(job.advisoryIds);
    return {
      components,
      advisoryIds,
      fullScan: job.fullScan === true || (!components.length && !advisoryIds.length)
    };
  }

  const recovered = restored ? restoredSelection(restored) : {
    components: [], advisoryIds: [], fullScan: false
  };

  let impactScanJobStatus = restored ? {
    ...restored,
    status: ['Queued', 'Running'].includes(restored.status) ? 'Queued' : restored.status,
    queued: ['Queued', 'Running'].includes(restored.status),
    running: false,
    ...recovered,
    pendingComponents: [],
    pendingAdvisoryIds: [],
    pendingFullScan: false,
    pendingDueAt: null,
    waitingForFeeds: false,
    dueAt: restored.pendingDueAt || restored.dueAt || new Date().toISOString(),
    progress: ['Queued', 'Running'].includes(restored.status) ? 0 : Number(restored.progress) || 0,
    scanned: ['Queued', 'Running'].includes(restored.status) ? 0 : Number(restored.scanned) || 0,
    lastError: ['Queued', 'Running'].includes(restored.status)
      ? 'Resuming an interrupted impact scan.'
      : ''
  } : {
    jobId: null,
    status: 'Idle',
    queued: false,
    running: false,
    progress: 0,
    scanned: 0,
    total: 0,
    matches: 0,
    components: [],
    advisoryIds: [],
    fullScan: false,
    pendingComponents: [],
    pendingAdvisoryIds: [],
    pendingFullScan: false,
    pendingDueAt: null,
    dueAt: null,
    waitingForFeeds: false,
    source: '',
    imported: 0,
    product: '',
    startedAt: null,
    lastCompletedAt: null,
    lastError: ''
  };

  function impactScanStatusSnapshot() {
    return {...impactScanJobStatus};
  }

  function persistImpactScanStatus() {
    settings.impactScanJobStatus = impactScanStatusSnapshot();
    try {
      saveSettings();
    } catch (error) {
      console.error('Could not persist impact scan status:', error.message);
    }
  }

  function updateImpactScanProgress(scanned, total, matches) {
    if (!impactScanActive) return;
    impactScanJobStatus = {
      ...impactScanJobStatus,
      scanned: Number(scanned) || 0,
      total: Number(total) || 0,
      matches: Number(matches) || 0,
      progress: total
        ? Math.min(99, Math.floor(Number(scanned || 0) / Number(total) * 100))
        : 0
    };
  }

  function settleImpactScanWaiters(error) {
    const waiters = impactScanWaiters.splice(0);
    for (const waiter of waiters) {
      if (error) waiter.reject(error);
      else waiter.resolve(impactScanStatusSnapshot());
    }
  }

  function waitForImpactScanJob(jobId) {
    if (impactScanJobStatus.jobId === jobId && impactScanJobStatus.status === 'Completed') {
      return Promise.resolve(impactScanStatusSnapshot());
    }
    if (impactScanJobStatus.jobId === jobId && impactScanJobStatus.status === 'Failed') {
      return Promise.resolve(impactScanStatusSnapshot());
    }
    return new Promise((resolve, reject) => impactScanWaiters.push({jobId, resolve, reject}));
  }

  function inventoryChangeDebounceMs() {
    return process.env.TREAVISE_SCAN_TEST_MODE === '1' ? 25 : 300000;
  }

  function normalizeSelection(meta = {}) {
    const components = normalizeImpactScanComponents(meta.components);
    const advisoryIds = normalizeImpactScanAdvisoryIds(meta.advisoryIds);
    return {
      components,
      advisoryIds,
      fullScan: meta.fullScan === true || (!components.length && !advisoryIds.length)
    };
  }

  function mergeSelection(current, incoming) {
    if (current.fullScan || incoming.fullScan) {
      return {components: [], advisoryIds: [], fullScan: true};
    }
    return {
      components: mergeImpactScanComponents(current.components, incoming.components),
      advisoryIds: mergeImpactScanAdvisoryIds(current.advisoryIds, incoming.advisoryIds),
      fullScan: false
    };
  }

  function queueInventoryChangeScan(productName, components, source = 'inventory-change', imported = 0) {
    return queueImpactScanJob({
      source,
      imported: Number(imported) || 0,
      product: String(productName || ''),
      components: normalizeImpactScanComponents(components),
      debounceMs: inventoryChangeDebounceMs(),
      resetDebounce: true
    });
  }

  function queueInventoryUploadScan(imported, productName, components) {
    return queueInventoryChangeScan(productName, components, 'inventory-upload', imported);
  }

  function queueFeedAdvisoryScan(advisoryIds) {
    const ids = normalizeImpactScanAdvisoryIds(advisoryIds);
    if (!ids.length) return impactScanStatusSnapshot();
    return queueImpactScanJob({
      source: 'feed-ingestion',
      advisoryIds: ids,
      debounceMs: 0,
      resetDebounce: false
    });
  }

  function queueImpactScanJob(meta = {}) {
    const incoming = normalizeSelection(meta);
    const dueAt = new Date(Date.now() + Math.max(0, Number(meta.debounceMs) || 0)).toISOString();

    if (impactScanActive) {
      const pending = impactScanPending
        ? {
            components: impactScanJobStatus.pendingComponents,
            advisoryIds: impactScanJobStatus.pendingAdvisoryIds,
            fullScan: impactScanJobStatus.pendingFullScan === true
          }
        : {components: [], advisoryIds: [], fullScan: false};
      const merged = mergeSelection(pending, incoming);
      impactScanPending = true;
      impactScanJobStatus = {
        ...impactScanJobStatus,
        queued: true,
        pendingComponents: merged.components,
        pendingAdvisoryIds: merged.advisoryIds,
        pendingFullScan: merged.fullScan,
        pendingDueAt: impactScanJobStatus.pendingDueAt && !meta.resetDebounce
          ? new Date(Math.min(Date.parse(impactScanJobStatus.pendingDueAt), Date.parse(dueAt))).toISOString()
          : dueAt,
        pendingImported: (Number(impactScanJobStatus.pendingImported) || 0) + (Number(meta.imported) || 0),
        pendingProduct: String(meta.product || impactScanJobStatus.pendingProduct || '')
      };
      persistImpactScanStatus();
      return impactScanStatusSnapshot();
    }

    if (impactScanScheduled || impactScanJobStatus.status === 'Queued') {
      const merged = mergeSelection(impactScanJobStatus, incoming);
      const currentDueAt = Date.parse(impactScanJobStatus.dueAt || '') || Date.now();
      const incomingDueAt = Date.parse(dueAt) || Date.now();
      const nextDueAt = meta.resetDebounce
        ? dueAt
        : new Date(Math.min(currentDueAt, incomingDueAt)).toISOString();
      impactScanJobStatus = {
        ...impactScanJobStatus,
        ...meta,
        ...merged,
        advisoryIds: merged.advisoryIds,
        components: merged.components,
        dueAt: nextDueAt,
        queued: true,
        running: false,
        waitingForFeeds: false,
        lastError: ''
      };
      persistImpactScanStatus();
      scheduleImpactScanJob();
      return impactScanStatusSnapshot();
    }

    impactScanPending = false;
    impactScanJobStatus = {
      ...meta,
      jobId: crypto.randomUUID(),
      status: 'Queued',
      queued: true,
      running: false,
      progress: 0,
      scanned: 0,
      total: 0,
      matches: 0,
      ...incoming,
      pendingComponents: [],
      pendingAdvisoryIds: [],
      pendingFullScan: false,
      pendingDueAt: null,
      dueAt,
      waitingForFeeds: false,
      source: meta.source || 'manual',
      imported: Number(meta.imported) || 0,
      product: String(meta.product || ''),
      startedAt: null,
      lastError: ''
    };
    persistImpactScanStatus();
    scheduleImpactScanJob();
    return impactScanStatusSnapshot();
  }

  function scheduleImpactScanJob() {
    if (impactScanActive || impactScanJobStatus.status !== 'Queued') return;
    if (impactScanTimer) {
      clearTimeout(impactScanTimer);
      impactScanTimer = null;
    }
    impactScanScheduled = false;

    if (isFeedRunBusy()) {
      impactScanJobStatus = {...impactScanJobStatus, waitingForFeeds: true, queued: true};
      persistImpactScanStatus();
      return;
    }

    const due = Date.parse(impactScanJobStatus.dueAt || '') || Date.now();
    const delay = Math.max(0, due - Date.now());
    impactScanJobStatus = {...impactScanJobStatus, waitingForFeeds: false, queued: true};
    impactScanScheduled = true;
    persistImpactScanStatus();
    impactScanTimer = setTimeout(() => {
      impactScanTimer = null;
      impactScanScheduled = false;
      if (isFeedRunBusy()) {
        impactScanJobStatus = {...impactScanJobStatus, waitingForFeeds: true, queued: true};
        persistImpactScanStatus();
        return;
      }
      void runImpactScanJob();
    }, delay);
    if (impactScanTimer && typeof impactScanTimer.unref === 'function') impactScanTimer.unref();
  }

  async function runImpactScanJob() {
    if (impactScanActive || isFeedRunBusy() || impactScanJobStatus.status !== 'Queued') return;
    impactScanActive = true;
    impactScanScheduled = false;
    impactScanJobStatus = {
      ...impactScanJobStatus,
      status: 'Running',
      queued: false,
      running: true,
      waitingForFeeds: false,
      progress: 0,
      scanned: 0,
      total: 0,
      matches: 0,
      startedAt: new Date().toISOString(),
      lastError: ''
    };
    persistImpactScanStatus();

    try {
      let passes = 0;
      while (true) {
        impactScanPending = false;
        const options = {};
        if (impactScanJobStatus.fullScan) options.fullScan = true;
        if (impactScanJobStatus.components.length) options.components = impactScanJobStatus.components;
        if (impactScanJobStatus.advisoryIds.length) options.advisoryIds = impactScanJobStatus.advisoryIds;
        impactScanJobStatus = {
          ...impactScanJobStatus,
          queued: false,
          running: true,
          progress: 0,
          scanned: 0,
          total: 0,
          matches: 0
        };
        persistImpactScanStatus();
        await scan(options);

        if (!impactScanPending) break;
        passes++;
        if (passes >= 8) {
          throw new Error('Inventory is changing repeatedly. Wait for uploads to finish and run the scan again.');
        }

        const pendingDueAt = impactScanJobStatus.pendingDueAt || new Date().toISOString();
        impactScanJobStatus = {
          ...impactScanJobStatus,
          components: normalizeImpactScanComponents(impactScanJobStatus.pendingComponents),
          advisoryIds: normalizeImpactScanAdvisoryIds(impactScanJobStatus.pendingAdvisoryIds),
          fullScan: impactScanJobStatus.pendingFullScan === true,
          pendingComponents: [],
          pendingAdvisoryIds: [],
          pendingFullScan: false,
          pendingDueAt: null,
          imported: Number(impactScanJobStatus.pendingImported) || impactScanJobStatus.imported,
          product: String(impactScanJobStatus.pendingProduct || impactScanJobStatus.product),
          pendingImported: 0,
          pendingProduct: '',
          status: 'Queued',
          queued: true,
          running: false,
          progress: 0,
          scanned: 0,
          total: 0,
          matches: 0,
          dueAt: pendingDueAt
        };
        impactScanPending = false;
        persistImpactScanStatus();
        break;
      }

      if (!impactScanPending && impactScanJobStatus.status === 'Running') {
        impactScanJobStatus = {
          ...impactScanJobStatus,
          status: 'Completed',
          queued: false,
          running: false,
          waitingForFeeds: false,
          progress: 100,
          lastCompletedAt: new Date().toISOString(),
          dueAt: null,
          lastError: ''
        };
        persistImpactScanStatus();
        settleImpactScanWaiters(null);
      }
    } catch (error) {
      impactScanJobStatus = {
        ...impactScanJobStatus,
        status: 'Failed',
        queued: false,
        running: false,
        waitingForFeeds: false,
        lastError: String(error && error.message || error || 'Impact scan failed.'),
        lastCompletedAt: new Date().toISOString(),
        dueAt: null
      };
      persistImpactScanStatus();
      settleImpactScanWaiters(new Error(impactScanJobStatus.lastError));
    } finally {
      impactScanActive = false;
      if (impactScanJobStatus.status === 'Queued') scheduleImpactScanJob();
    }
  }

  function resume() {
    if (impactScanJobStatus.status === 'Queued') scheduleImpactScanJob();
  }

  return {
    snapshot: impactScanStatusSnapshot,
    status: impactScanStatusSnapshot,
    isActive: () => impactScanActive,
    updateProgress: updateImpactScanProgress,
    queueInventoryUploadScan,
    queueInventoryChangeScan,
    queueFeedAdvisoryScan,
    queueImpactScanJob,
    waitForJob: waitForImpactScanJob,
    schedule: scheduleImpactScanJob,
    resume
  };
}

module.exports = { createImpactScanScheduler };
