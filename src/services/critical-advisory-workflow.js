'use strict';

const clean = value => String(value ?? '').trim();
const slug = value => clean(value).toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');

function normalizeCriticalProducts(products = []) {
  const seen = new Set();
  return (Array.isArray(products) ? products : []).map(row => ({
    id: clean(row?.id) || 'product-' + slug(row?.name),
    name: clean(row?.name).slice(0,160),
    active: row?.active !== false,
    createdAt: clean(row?.createdAt),
    updatedAt: clean(row?.updatedAt)
  })).filter(row => {
    const key = row.name.toLowerCase();
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function upsertCriticalProduct(products, payload, { id, now, crypto }) {
  const name = clean(payload?.name).slice(0,160);
  if (!name) throw new Error('Product name is required.');
  const rows = normalizeCriticalProducts(products);
  const existing = rows.find(row => (id && row.id === id) || row.name.toLowerCase() === name.toLowerCase());
  if (existing && existing.id !== id) throw new Error('A product with this name already exists.');
  if (id && !existing) throw new Error('Product not found.');
  if (existing) {
    existing.name = name;
    if (payload.active !== undefined) existing.active = payload.active !== false;
    existing.updatedAt = now;
    return { products: rows, item: existing, created: false };
  }
  const item = { id: crypto.randomUUID(), name, active: true, createdAt: now, updatedAt: now };
  rows.push(item);
  return { products: rows, item, created: true };
}

function buildOnPremEmailDraft({ item, track, payload = {}, now, advisoryContact = 'security-advisories@example.com' }) {
  if (!track || track.deployment !== 'On-premise') throw new Error('Customer email drafts are available only for an On-premise deployment track.');
  const impact = clean(track.impactStatus);
  if (!['Affected','Confirmed used'].includes(impact)) throw new Error('Confirm that the On-premise deployment is affected before drafting customer communication.');
  const fixed = clean(payload.fixedVersion || track.fixedVersion || item.fixedVersionOnPrem);
  if (!fixed) throw new Error('A tested fixed On-premise product version is required before drafting the customer email.');
  const product = clean(payload.productName || (track.products || []).map(row => row.product).find(Boolean) || item.productName || 'the affected product');
  const versions = clean(payload.affectedVersions || track.affectedVersions || item.affectedVersions || 'the affected versions');
  const download = clean(payload.downloadLink);
  const advisoryUrl = clean(payload.advisoryUrl || item.publicAdvisoryUrl || '');
  const impactSummary = clean(payload.impactSummary || track.impactSummary || 'The affected component may impact the security of the identified On-premise deployment.');
  const workaround = clean(payload.workaround || track.workaround || 'Restrict access to the affected server to trusted networks until the upgrade is completed.');
  const restart = clean(payload.restartVerification || 'Restart the affected services and verify that the updated version is running.');
  const cloudConfirmedSafe = ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(String(item.saasStatus || item.cloudStatus || ''));
  const subject = 'Security Advisory ' + clean(item.publicAdvisoryId || item.cve) + ': action required for ' + product + ' On-premise';
  const body = [
    'Dear Customer,','',
    'A critical vulnerability, ' + clean(item.cve) + ' (CVSS ' + (item.cvss ?? 'not available') + '), has been reported in ' + clean(item.component || 'a component') + ', which is used by ' + product + ' On-premise versions ' + versions + '.','',
    'What this means for you', impactSummary,'',
    'What you need to do',
    '1. Upgrade ' + clean(item.component || 'the affected component') + ' to tested version ' + fixed + '.',
    '2. Apply the compatible On-premise product release' + (download ? ' available at ' + download : '') + '.',
    '3. ' + restart,'',
    'Until you upgrade', workaround,
    ...(cloudConfirmedSafe ? ['', 'Cloud customers do not need to take any action.'] : []),
    '',
    'Full advisory: ' + (advisoryUrl || clean(item.publicAdvisoryId || 'To be published')),
    'Questions: ' + advisoryContact + ' or your product support contact.','',
    'Regards,','Security Advisory Team'
  ].join('\n');
  return {
    subject, body, product, affectedVersions: versions, fixedVersion: fixed,
    downloadLink: download, impactSummary, workaround, restartVerification: restart,
    advisoryUrl, draftedAt: now, draftedBy: '', status: 'Draft Prepared',
    sentAt: null, sentBy: '', evidence: '', comments: ''
  };
}

function updateManualCommunication(track, payload, actor, now) {
  if (!track || track.deployment !== 'On-premise') throw new Error('Communication tracking is available only for On-premise tracks.');
  if (!track.communicationDraft) throw new Error('Generate the customer email draft before recording communication.');
  if (payload?.status !== 'Completed') throw new Error('Communication can only be marked Completed after it has been sent manually.');
  track.communicationDraft.status = 'Completed';
  track.communicationDraft.sentAt = now;
  track.communicationDraft.sentBy = actor;
  track.communicationDraft.evidence = clean(payload.evidence).slice(0,2000);
  track.communicationDraft.comments = clean(payload.comments).slice(0,4000);
  track.communicationStatus = 'Completed';
  track.communicationCompletedAt = now;
  track.communicationCompletedBy = actor;
  return track;
}

function parentWorkflowStatus(tracks = []) {
  const active = tracks.filter(track => ['SaaS','On-premise'].includes(track.deployment));
  if (!active.length) return 'Under Investigation';
  const done = active.map(track => ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(track.status));
  if (done.every(Boolean)) return active.every(track => track.status === 'Not Affected') ? 'Not Affected' : 'Resolved';
  if (done.some(Boolean)) return 'Partially Resolved';
  if (active.some(track => track.impactStatus === 'Affected' || track.status === 'Affected')) return 'Affected';
  return 'Under Investigation';
}

module.exports = { normalizeCriticalProducts, upsertCriticalProduct, buildOnPremEmailDraft, updateManualCommunication, parentWorkflowStatus };
