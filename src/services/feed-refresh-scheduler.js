'use strict';

function createFeedRefreshScheduler(dependencies = {}) {
  const {
    getSettings,
    saveSettings,
    isFeedRunBusy,
    setFeedRunBusy,
    beginFeedRefreshStatus,
    finishFeedRefreshStatus,
    setFeedRefreshPhase,
    runAllFeeds,
    syncEpssScores,
    getImpactScanScheduler,
    setIntervalImpl = setInterval,
    clearIntervalImpl = clearInterval,
    setTimeoutImpl = setTimeout,
    clearTimeoutImpl = clearTimeout
  } = dependencies;

  if (typeof getSettings !== 'function' || typeof saveSettings !== 'function' ||
      typeof runAllFeeds !== 'function' || typeof syncEpssScores !== 'function') {
    throw new TypeError('Feed refresh scheduler dependencies are incomplete.');
  }

  let feedTimer = null;
  let feedRetryTimer = null;
  let dailyEpssTimer = null;

  function configureDailyEpssSync() {
    const dayMs = 24 * 60 * 60 * 1000;
    const runIfDue = async () => {
      const settings = getSettings();
      if (settings.sourceEnabled?.epss === false) return;
      const last = Date.parse(settings.epssLastSync || '');
      const next = Date.parse(settings.epssNextSync || '');
      if ((Number.isFinite(last) && Date.now() - last < dayMs) ||
          (Number.isFinite(next) && Date.now() < next)) return;
      const impactScanScheduler = getImpactScanScheduler?.();
      const impactScanStatus = impactScanScheduler?.status?.() || {};
      if (isFeedRunBusy() || impactScanStatus.running || impactScanStatus.queued || impactScanScheduler?.isActive?.()) return;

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
      () => runIfDue().catch(error => console.error('Daily EPSS check:', error.message)),
      60 * 1000
    );
    if (dailyEpssTimer?.unref) dailyEpssTimer.unref();
  }

  function configureAutoRefresh() {
    if (feedTimer) clearIntervalImpl(feedTimer);
    if (feedRetryTimer) clearTimeoutImpl(feedRetryTimer);
    feedTimer = null;
    feedRetryTimer = null;
    const settings = getSettings();
    settings.nextFeedRun = settings.autoRefresh
      ? new Date(Date.now() + Math.max(15, Number(settings.refreshMinutes) || 15) * 60000).toISOString()
      : null;
    saveSettings();

    if (!settings.autoRefresh) return;
    feedTimer = setIntervalImpl(async () => {
      const currentSettings = getSettings();
      const impactScanScheduler = getImpactScanScheduler();
      if (isFeedRunBusy() || impactScanScheduler.status().running) return;
      if (impactScanScheduler.isActive()) {
        if (!feedRetryTimer) {
          feedRetryTimer = setTimeoutImpl(() => {
            feedRetryTimer = null;
            configureAutoRefresh();
          }, 60000);
          if (feedRetryTimer?.unref) feedRetryTimer.unref();
        }
        return;
      }

      setFeedRunBusy(true);
      beginFeedRefreshStatus('Automatic scheduler', 'Refreshing enabled threat sources');
      let failure = null;
      try {
        await runAllFeeds();
        setFeedRefreshPhase('Synchronizing EPSS scores');
        try {
          await syncEpssScores(false);
        } catch (error) {
          currentSettings.epssLastStatus = 'Failed';
          currentSettings.epssLastError = error.message;
          saveSettings();
          console.error('Scheduled EPSS synchronization:', error.message);
        }
        currentSettings.lastFeedRun = new Date().toISOString();
        currentSettings.nextFeedRun = new Date(
          Date.now() + Math.max(15, Number(currentSettings.refreshMinutes) || 15) * 60000
        ).toISOString();
        saveSettings();
      } catch (error) {
        failure = error;
        console.error('Scheduled feed refresh:', error.message);
      } finally {
        currentSettings.nextFeedRun = new Date(
          Date.now() + Math.max(15, Number(currentSettings.refreshMinutes) || 15) * 60000
        ).toISOString();
        saveSettings();
        setFeedRunBusy(false);
        finishFeedRefreshStatus(failure);
      }
    }, Math.max(15, Number(settings.refreshMinutes) || 15) * 60000);
    if (feedTimer?.unref) feedTimer.unref();
  }

  return {
    configureAutoRefresh,
    configureDailyEpssSync
  };
}

module.exports = { createFeedRefreshScheduler };
