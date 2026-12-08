'use strict';

function createFeedRefreshScheduler(dependencies = {}) {
  const {
    getSettings, saveSettings, isFeedRunBusy, setFeedRunBusy,
    beginFeedRefreshStatus, finishFeedRefreshStatus, setFeedRefreshPhase,
    runAllFeeds, syncEpssScores, getImpactScanScheduler,
    setIntervalImpl = setInterval, clearIntervalImpl = clearInterval,
    setTimeoutImpl = setTimeout, clearTimeoutImpl = clearTimeout
  } = dependencies;

  if (typeof getSettings !== 'function' || typeof saveSettings !== 'function' ||
      typeof runAllFeeds !== 'function' || typeof syncEpssScores !== 'function') {
    throw new TypeError('Feed refresh scheduler dependencies are incomplete.');
  }

  const MIN_REFRESH_MS = 15 * 60 * 1000;
  const BUSY_RETRY_MS = 60 * 1000;
  const FAILURE_RETRY_MS = 5 * 60 * 1000;
  let feedTimer = null;
  let dailyEpssTimer = null;
  let feedRunActive = false;

  const refreshIntervalMs = () => Math.max(15, Number(getSettings().refreshMinutes) || 15) * 60000;

  function scheduleFeedRefresh(delayMs) {
    if (feedTimer) clearTimeoutImpl(feedTimer);
    const settings = getSettings();
    if (!settings.autoRefresh) {
      feedTimer = null;
      settings.nextFeedRun = null;
      saveSettings();
      return;
    }
    const delay = Math.max(0, Number(delayMs) || 0);
    settings.nextFeedRun = new Date(Date.now() + delay).toISOString();
    saveSettings();
    feedTimer = setTimeoutImpl(() => {
      feedTimer = null;
      return runScheduledRefresh();
    }, delay);
    if (feedTimer?.unref) feedTimer.unref();
  }

  async function runScheduledRefresh() {
    const settings = getSettings();
    if (!settings.autoRefresh) {
      settings.nextFeedRun = null;
      saveSettings();
      return;
    }
    const impact = getImpactScanScheduler?.();
    const impactStatus = impact?.status?.() || {};
    if (feedRunActive || isFeedRunBusy() || impactStatus.running || impactStatus.queued || impact?.isActive?.()) {
      scheduleFeedRefresh(BUSY_RETRY_MS);
      return;
    }

    feedRunActive = true;
    setFeedRunBusy(true);
    beginFeedRefreshStatus('Automatic scheduler', 'Refreshing enabled threat sources');
    let failure = null;
    try {
      const result = await runAllFeeds();
      if (result?.partial) {
        throw Error('Threat-feed collection was incomplete. Failed core sources: ' +
          (result.failedCoreSources || []).join(', '));
      }
      setFeedRefreshPhase('Synchronizing EPSS scores');
      try {
        await syncEpssScores(false);
      } catch (error) {
        settings.epssLastStatus = 'Failed';
        settings.epssLastError = error.message || 'EPSS synchronization failed';
        saveSettings();
        console.error('Scheduled EPSS synchronization:', settings.epssLastError);
      }
      settings.lastFeedRun = new Date().toISOString();
      settings.lastFeedRunStatus = 'Successful';
      settings.lastFeedRunError = '';
      saveSettings();
      console.log('Scheduled threat-feed refresh completed:', JSON.stringify({
        candidates: result?.candidates || 0, added: result?.added || 0, updated: result?.updated || 0
      }));
    } catch (error) {
      failure = error;
      settings.lastFeedRunStatus = 'Failed';
      settings.lastFeedRunError = String(error.message || error).slice(0, 1000);
      saveSettings();
      console.error('Scheduled feed refresh failed:', settings.lastFeedRunError);
    } finally {
      setFeedRunBusy(false);
      feedRunActive = false;
      finishFeedRefreshStatus(failure);
      scheduleFeedRefresh(failure ? FAILURE_RETRY_MS : refreshIntervalMs());
    }
  }

  function configureDailyEpssSync() {
    const dayMs = 24 * 60 * 60 * 1000;
    const runIfDue = async () => {
      const settings = getSettings();
      if (settings.sourceEnabled?.epss === false) return;
      const last = Date.parse(settings.epssLastSync || '');
      const next = Date.parse(settings.epssNextSync || '');
      if ((Number.isFinite(last) && Date.now() - last < dayMs) ||
          (Number.isFinite(next) && Date.now() < next)) return;
      const impact = getImpactScanScheduler?.();
      const impactStatus = impact?.status?.() || {};
      if (feedRunActive || isFeedRunBusy() || impactStatus.running || impactStatus.queued || impact?.isActive?.()) return;

      setFeedRunBusy(true);
      beginFeedRefreshStatus('Automatic scheduler', 'Refreshing FIRST EPSS dataset');
      settings.epssLastStatus = 'Running';
      settings.epssLastError = '';
      saveSettings();
      let failure = null;
      try {
        const result = await syncEpssScores(true);
        settings.epssLastStatus = 'Successful';
        settings.epssLastError = '';
        settings.epssNextSync = new Date(Date.now() + dayMs).toISOString();
        settings.epssLastAutoSync = result;
        saveSettings();
        console.log('Daily FIRST EPSS synchronization completed:', JSON.stringify(result));
      } catch (error) {
        failure = error;
        settings.epssLastStatus = 'Failed';
        settings.epssLastError = error.message || 'Unknown EPSS synchronization error';
        settings.epssNextSync = new Date(Date.now() + 60 * 60 * 1000).toISOString();
        saveSettings();
        console.error('Daily FIRST EPSS synchronization failed:', settings.epssLastError);
      } finally {
        setFeedRunBusy(false);
        finishFeedRefreshStatus(failure);
      }
    };

    const settings = getSettings();
    const last = Date.parse(settings.epssLastSync || '');
    const scheduled = Date.parse(settings.epssNextSync || '');
    settings.epssNextSync = Number.isFinite(scheduled) && scheduled > Date.now()
      ? new Date(scheduled).toISOString()
      : (last && Date.now() - last < dayMs
        ? new Date(last + dayMs).toISOString()
        : new Date().toISOString());
    saveSettings();
    if (dailyEpssTimer) clearIntervalImpl(dailyEpssTimer);
    runIfDue().catch(error => console.error('Initial daily EPSS check:', error.message));
    dailyEpssTimer = setIntervalImpl(
      () => runIfDue().catch(error => console.error('Daily EPSS check:', error.message)), 60 * 1000
    );
    if (dailyEpssTimer?.unref) dailyEpssTimer.unref();
  }

  function configureAutoRefresh({ runImmediately = false } = {}) {
    if (feedTimer) clearTimeoutImpl(feedTimer);
    feedTimer = null;
    const settings = getSettings();
    if (!settings.autoRefresh) {
      settings.nextFeedRun = null;
      saveSettings();
      return;
    }
    scheduleFeedRefresh(runImmediately ? 0 : refreshIntervalMs());
  }

  return { configureAutoRefresh, configureDailyEpssSync };
}

module.exports = { createFeedRefreshScheduler };
