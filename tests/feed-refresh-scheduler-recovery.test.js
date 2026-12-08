'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createFeedRefreshScheduler } = require('../src/services/feed-refresh-scheduler');

function harness(overrides = {}) {
  const timers = [];
  const settings = { autoRefresh: true, refreshMinutes: 15 };
  const calls = { run: 0, phases: [], finished: [], busy: false, saves: 0 };
  const impact = { status: () => ({ running: false, queued: false }), isActive: () => false };
  const scheduler = createFeedRefreshScheduler({
    getSettings: () => settings,
    saveSettings: () => { calls.saves++; },
    isFeedRunBusy: () => calls.busy,
    setFeedRunBusy: value => { calls.busy = value; },
    beginFeedRefreshStatus: () => {},
    finishFeedRefreshStatus: error => calls.finished.push(error || null),
    setFeedRefreshPhase: phase => calls.phases.push(phase),
    runAllFeeds: async () => { calls.run++; return {}; },
    syncEpssScores: async () => ({ ok: true }),
    getImpactScanScheduler: () => impact,
    setTimeoutImpl: (fn, delay) => { const timer = { fn, delay, cleared: false, unref() {} }; timers.push(timer); return timer; },
    clearTimeoutImpl: timer => { if (timer) timer.cleared = true; },
    setIntervalImpl: () => ({ unref() {} }),
    clearIntervalImpl: () => {},
    ...overrides
  });
  return { scheduler, timers, settings, calls };
}

test('startup can immediately run an overdue automatic feed collection', async () => {
  const h = harness();
  h.scheduler.configureAutoRefresh({ runImmediately: true });
  assert.equal(h.timers[0].delay, 0);
  await h.timers[0].fn();
  assert.equal(h.calls.run, 1);
  assert.equal(h.settings.lastFeedRunStatus, 'Successful');
  assert.equal(h.timers.at(-1).delay, 15 * 60 * 1000);
  assert.equal(h.calls.busy, false);
});

test('busy impact or inventory work defers the feed cycle by one minute instead of skipping it', async () => {
  let active = true;
  const h = harness({ getImpactScanScheduler: () => ({
    status: () => ({ running: active, queued: false }),
    isActive: () => active
  }) });
  h.scheduler.configureAutoRefresh({ runImmediately: true });
  await h.timers[0].fn();
  assert.equal(h.calls.run, 0);
  assert.equal(h.timers.at(-1).delay, 60 * 1000);
  active = false;
});

test('failed feed collection records failure and retries in five minutes', async () => {
  const h = harness({ runAllFeeds: async () => { throw Error('upstream unavailable'); } });
  h.scheduler.configureAutoRefresh({ runImmediately: true });
  await h.timers[0].fn();
  assert.equal(h.settings.lastFeedRunStatus, 'Failed');
  assert.match(h.settings.lastFeedRunError, /upstream unavailable/);
  assert.equal(h.timers.at(-1).delay, 5 * 60 * 1000);
  assert.equal(h.calls.finished.length, 1);
  assert.match(String(h.calls.finished[0]?.message || ''), /upstream unavailable/);
});

test('disabling automatic refresh clears the next-run time and timer', () => {
  const h = harness();
  h.scheduler.configureAutoRefresh({ runImmediately: true });
  h.settings.autoRefresh = false;
  h.scheduler.configureAutoRefresh();
  assert.equal(h.settings.nextFeedRun, null);
  assert.equal(h.timers[0].cleared, true);
});
