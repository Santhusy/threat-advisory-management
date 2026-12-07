'use strict';

function createInventoryImpactWorker({
  queue,
  getDb,
  scan,
  saveDb,
  canRun = () => true,
  onIdle = () => {},
  workerId = 'inventory-impact-worker',
  retryIntervalMs = 15 * 1000,
  failedJobRetryIntervalMs = 60 * 1000,
  leaseMs = 600000,
  heartbeatIntervalMs = 30000,
  logger = console
} = {}) {
  if (!queue || typeof queue.claimImpactJob !== 'function' ||
      typeof queue.completeImpactJob !== 'function' || typeof queue.failImpactJob !== 'function' ||
      typeof getDb !== 'function' || typeof scan !== 'function' || typeof saveDb !== 'function') {
    throw new TypeError('Inventory impact worker requires a queue, workspace, scanner and persistence callback.');
  }

  let active = false;
  let started = false;
  let stopped = false;
  let timer = null;
  let activeJobId = '';

  function findItem(job, db = getDb()) {
    const list = job.scope === 'onprem' ? (db.onPremInventory || []) : (db.inventory || []);
    return list.find(item => String(item.id || '') === String(job.componentId || '')) ||
      (db.inventory || []).find(item => String(item.id || '') === String(job.componentId || '')) ||
      (db.onPremInventory || []).find(item => String(item.id || '') === String(job.componentId || ''));
  }

  async function flushWorkspace() {
    saveDb();
    if (typeof queue.flush === 'function') await queue.flush();
  }

  async function processJob(job) {
    const db = getDb();
    const item = findItem(job, db);
    if (!item) {
      await queue.completeImpactJob(job.jobId, workerId);
      return 'completed';
    }

    if (String(item.updatedAt || '') !== String(job.inventoryRevision || '')) {
      // A newer component revision already has its own queue entry.
      await queue.completeImpactJob(job.jobId, workerId);
      return 'completed';
    }

    activeJobId = String(job.jobId);
    const heartbeat = setInterval(() => {
      Promise.resolve(queue.heartbeatImpactJob?.(job.jobId, workerId)).catch(error => {
        logger.error?.('Inventory impact job heartbeat failed:', error.message || error);
      });
    }, heartbeatIntervalMs);
    if (heartbeat && typeof heartbeat.unref === 'function') heartbeat.unref();

    try {
      item.analysisStatus = 'Processing';
      item.analysisStartedAt = new Date().toISOString();
      item.analysisError = '';
      await flushWorkspace();
      await scan({ inventoryItemIds: [String(job.componentId)] });
      const latest = findItem(job);
      if (latest && String(latest.updatedAt || '') === String(job.inventoryRevision || '')) {
        latest.analysisStatus = 'Completed';
        latest.analysisCompletedAt = new Date().toISOString();
        latest.analysisError = '';
        latest.analysisMatchCount = (getDb().results || []).filter(
          result => String(result.inventoryItemId || '') === String(job.componentId)
        ).length;
      }
      await flushWorkspace();
      const completed = await queue.completeImpactJob(job.jobId, workerId);
      if (!completed) {
        logger.warn?.('Inventory impact job completion was not confirmed; the queue will recover it after its lease expires.', job.jobId);
      }
      return 'completed';
    } catch (error) {
      const failed = await queue.failImpactJob(job.jobId, workerId, error);
      const latest = findItem(job);
      if (latest && String(latest.updatedAt || '') === String(job.inventoryRevision || '')) {
        latest.analysisStatus = failed?.status === 'Pending' ? 'Pending' : 'Failed';
        latest.analysisError = String(error && error.message || error || 'Impact analysis failed.').slice(0, 500);
        latest.analysisFailedAt = new Date().toISOString();
      }
      await flushWorkspace();
      logger.error?.('Inventory impact analysis failed:', error.message || error);
      return failed?.status === 'Pending' ? 'retry' : 'failed';
    } finally {
      clearInterval(heartbeat);
      activeJobId = '';
    }
  }

  async function runOnce() {
    if (active || stopped || !canRun()) return false;
    active = true;
    let retryPendingJob = false;
    let cycleFailed = false;
    let nextAvailableDelay = null;
    try {
      while (!stopped && canRun()) {
        const job = await queue.claimImpactJob(workerId, leaseMs);
        if (!job) {
          if (typeof queue.getNextImpactJobDelay === 'function') {
            nextAvailableDelay = await queue.getNextImpactJobDelay(leaseMs);
          }
          break;
        }
        const outcome = await processJob(job);
        if (outcome === 'retry') retryPendingJob = true;
      }
      return true;
    } catch (error) {
      cycleFailed = true;
      logger.error?.('Inventory impact worker cycle failed:', error.message || error);
      return false;
    } finally {
      active = false;
      try { onIdle(); } catch (error) {
        logger.error?.('Inventory impact worker idle callback failed:', error.message || error);
      }
      if (started && !stopped) {
        if (cycleFailed) schedule(retryIntervalMs);
        else if (retryPendingJob) schedule(failedJobRetryIntervalMs);
        else if (nextAvailableDelay !== null) schedule(Math.max(1000, nextAvailableDelay));
        // No durable job means no polling. A new inventory write or the end of
        // a feed/scan gate calls wake(), so an empty queue lets Neon scale to zero.
      }
    }
  }

  function schedule(delay = 0) {
    if (stopped || timer) return;
    timer = setTimeout(() => {
      timer = null;
      void runOnce();
    }, Math.max(0, Number(delay) || 0));
    if (timer && typeof timer.unref === 'function') timer.unref();
  }

  function start() {
    if (started) return;
    started = true;
    stopped = false;
    schedule(0);
  }

  function wake() {
    if (!started || stopped) return;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    schedule(0);
  }

  function stop() {
    stopped = true;
    started = false;
    if (timer) clearTimeout(timer);
    timer = null;
  }

  return {
    start,
    stop,
    wake,
    runOnce,
    isActive: () => active,
    activeJobId: () => activeJobId
  };
}

module.exports = { createInventoryImpactWorker };
