'use strict';

function milestoneOwnerIds(item, milestone) {
  const assignments = item.approvalAssignments || {};
  const ids = [];
  const add = value => { if (value) ids.push(String(value)); };
  switch (milestone.id) {
    case 'engineering-assessment':
      add(assignments.engineeringSPOCHead); add(item.assignedTo); break;
    case 'under-investigation':
    case 'impact-status':
      add(assignments.productOwner); add(assignments.marketing); add(item.assignedTo); break;
    case 'onprem-patch-ready':
    case 'customer-managed-compatibility':
    case 'classify-onprem-component':
      add(assignments.onPremSender); add(assignments.engineeringSPOCHead); add(item.assignedTo); break;
    default:
      add(item.assignedTo);
  }
  return [...new Set(ids)];
}

function queueCriticalAdvisoryReminders({ db, users = [], queueEmail, now = new Date() }) {
  if (!db || typeof queueEmail !== 'function') return { queued: 0, cases: 0 };
  const timestamp = now instanceof Date ? now : new Date(now);
  const nowMs = timestamp.getTime();
  const queuedCases = new Set();
  let queued = 0;
  for (const item of db.criticalAdvisories || []) {
    for (const milestone of item.milestones || []) {
      if (milestone.status !== 'Pending' || milestone.reminderQueuedAt) continue;
      const dueAt = Date.parse(milestone.dueAt);
      if (!Number.isFinite(dueAt) || dueAt > nowMs) continue;
      const recipients = milestoneOwnerIds(item, milestone)
        .map(id => users.find(user => String(user.id) === id && user.active !== false))
        .filter(user => user && String(user.email || '').trim());
      let milestoneQueued = 0;
      for (const user of recipients) {
        const eventKey = 'critical-reminder:' + item.id + ':' + milestone.id + ':' + user.id;
        const subject = 'Critical advisory milestone overdue: ' + item.cve;
        const message = [
          'A Critical Advisory Management milestone is overdue.',
          '',
          'Advisory: ' + item.cve,
          'Component: ' + (item.component || 'Not specified'),
          'Product(s): ' + (item.products || []).map(product => product.product).filter(Boolean).join(', '),
          'Milestone: ' + milestone.label,
          'Owner: ' + milestone.owner,
          'Due: ' + milestone.dueAt,
          'Critical Clock start: ' + item.clockStartAt,
          'T0: ' + item.t0At,
          '',
          'Please update the milestone and record the response in Threavise.'
        ].join('\\n');
        if (queueEmail(user, 'critical-reminder', subject, message, eventKey)) {
          milestoneQueued++;
          queued++;
        }
      }
      if (milestoneQueued) {
        milestone.reminderQueuedAt = timestamp.toISOString();
        milestone.reminderQueuedFor = recipients.map(user => user.id);
        item.updatedAt = timestamp.toISOString();
        item.events = Array.isArray(item.events) ? item.events : [];
        item.events.unshift({
          id: 'critical-reminder-' + item.id + '-' + milestone.id,
          type: milestone.id === 'engineering-assessment' ? 'Engineering assessment escalation queued' : 'Milestone reminder queued',
          message: 'Overdue reminder queued for ' + milestone.label + ' (' + milestoneQueued + ' recipient(s)).',
          createdAt: timestamp.toISOString(),
          actor: 'System'
        });
        if (milestone.id === 'engineering-assessment') {
          item.escalationStatus = 'Escalation queued';
          item.escalatedAt = timestamp.toISOString();
        }
        queuedCases.add(item.id);
      }
    }
  }
  return { queued, cases: queuedCases.size };
}

module.exports = { milestoneOwnerIds, queueCriticalAdvisoryReminders };
