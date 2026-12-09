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

function buildOnPremEmailDraft({ item, track, payload = {}, now, advisoryContact = 'security-advisories@42gears.com' }) {
  if (!track || track.deployment !== 'On-premise') throw new Error('Customer email drafts are available only for an On-premise deployment track.');
  const impact = clean(track.impactStatus);
  if (!['Affected','Confirmed used'].includes(impact) || ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(clean(track.status))) throw new Error('Confirm that the On-premise deployment is currently affected before drafting customer communication.');
  const fixed = clean(payload.fixedVersion || track.fixedVersion || item.fixedVersionOnPrem);
  const fixedComponent = clean(payload.fixedComponentVersion || track.fixedComponentVersion);
  if (!fixed) throw new Error('A tested fixed On-premise product version is required before drafting the customer email.');
  if (item.onPremComponentType === 'customer-managed' && !fixedComponent) throw new Error('A tested fixed component version is required for customer-managed components.');
  const product = clean(payload.productName || (track.products || []).map(row => row.product).find(Boolean) || item.productName || 'the affected product');
  const versions = clean(payload.affectedVersions || track.affectedVersions || item.affectedVersions || 'the affected versions');
  const download = clean(payload.downloadLink);
  const advisoryUrl = clean(payload.advisoryUrl || item.publicAdvisoryUrl || '');
  const impactSummary = clean(payload.impactSummary || track.impactSummary || 'The affected component may impact the security of the identified On-premise deployment.');
  const workaround = clean(payload.workaround || track.workaround || 'Restrict access to the affected server to trusted networks until the upgrade is completed.');
  const restart = clean(payload.restartVerification || 'Restart the affected services and verify that the updated version is running.');
  const upgradeSteps = fixedComponent
    ? ['1. Upgrade ' + clean(item.component || 'the affected component') + ' to tested version ' + fixedComponent + '.', '2. Upgrade ' + product + ' On-premise to fixed version ' + fixed + (download ? ' available at ' + download : '') + '.', '3. ' + restart]
    : item.onPremComponentType === 'bundled'
      ? ['1. Upgrade ' + product + ' On-premise to fixed version ' + fixed + (download ? ' available at ' + download : '') + '.', '2. ' + restart]
      : ['1. If the component is customer-managed, upgrade it to the compatible fixed component version specified by your support team.', '2. Upgrade ' + product + ' On-premise to fixed version ' + fixed + (download ? ' available at ' + download : '') + '.', '3. ' + restart];
  const cloudConfirmedSafe = ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(String(item.saasStatus || item.cloudStatus || ''));
  const subject = 'Security Advisory ' + clean(item.publicAdvisoryId || item.cve) + ': action required for ' + product + ' On-premise';
  const body = [
    'Dear Customer,','',
    'A critical vulnerability, ' + clean(item.cve) + ' (CVSS ' + (item.cvss ?? 'not available') + '), has been reported in ' + clean(item.component || 'a component') + ', which is used by ' + product + ' On-premise versions ' + versions + '.','',
    'What this means for you', impactSummary,'',
    'What you need to do',
    ...upgradeSteps,'',
    'Until you upgrade', workaround,
    ...(cloudConfirmedSafe ? ['', 'Cloud customers do not need to take any action.'] : []),
    '',
    'Full advisory: ' + (advisoryUrl || clean(item.publicAdvisoryId || 'To be published')),
    'Questions: ' + advisoryContact + ' or your product support contact.','',
    'Regards,','42Gears Security Team'
  ].join('\n');
  return {
    subject, body, product, affectedVersions: versions, fixedVersion: fixed, fixedComponentVersion: fixedComponent, from: advisoryContact,
    downloadLink: download, impactSummary, workaround, restartVerification: restart,
    advisoryUrl, toGuidance: 'On-premises customer security and administrator contacts', bccGuidance: 'Use Bcc for customer recipients', draftedAt: now, draftedBy: '', status: 'Draft Prepared',
    playbookSteps: [
      { id: 'prepare-draft', label: 'Prepare and validate the customer draft', status: 'Completed', completedAt: now, completedBy: '' },
      { id: 'send-manually', label: 'Copy the draft and send through the approved external channel', status: 'Pending', completedAt: null, completedBy: '' },
      { id: 'record-evidence', label: 'Record send evidence and close communication tracking', status: 'Pending', completedAt: null, completedBy: '' }
    ],
    sentAt: null, sentBy: '', evidence: '', comments: ''
  };
}

function updateManualCommunication(track, payload, actor, now) {
  if (!track || track.deployment !== 'On-premise') throw new Error('Communication tracking is available only for On-premise tracks.');
  if (!track.communicationDraft) throw new Error('Generate the customer email draft before recording communication.');
  if (payload?.status !== 'Completed') throw new Error('Communication can only be marked Completed after it has been sent manually.');
  if (payload?.manualSendConfirmed !== true) throw new Error('Confirm that the email was manually sent through the approved external channel.');
  const evidence = clean(payload.evidence).slice(0,2000);
  if (!evidence) throw new Error('A ticket, message reference, or other send evidence is required.');
  track.communicationDraft.playbookSteps = Array.isArray(track.communicationDraft.playbookSteps) ? track.communicationDraft.playbookSteps : [
    { id: 'prepare-draft', label: 'Prepare and validate the customer draft', status: 'Completed', completedAt: track.communicationDraft.draftedAt || now, completedBy: track.communicationDraft.draftedBy || '' },
    { id: 'send-manually', label: 'Copy the draft and send through the approved external channel', status: 'Pending', completedAt: null, completedBy: '' },
    { id: 'record-evidence', label: 'Record send evidence and close communication tracking', status: 'Pending', completedAt: null, completedBy: '' }
  ];
  track.communicationDraft.playbookSteps = track.communicationDraft.playbookSteps.map(step => ({
    ...step,
    status: 'Completed',
    completedAt: now,
    completedBy: actor
  }));
  track.communicationDraft.status = 'Completed';
  track.communicationDraft.sentAt = now;
  track.communicationDraft.sentBy = actor;
  track.communicationDraft.evidence = evidence;
  track.communicationDraft.comments = clean(payload.comments).slice(0,4000);
  track.communicationStatus = 'Completed';
  track.communicationCompletedAt = now;
  track.communicationCompletedBy = actor;
  return track;
}

function advisoryDate(value, timeZone = 'Asia/Kolkata') {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return new Intl.DateTimeFormat('en-US', { timeZone, month:'2-digit', day:'2-digit', year:'numeric' }).format(date);
}

function buildPublicAdvisoryStage({ item, tracks = [], productName = '', now, timeZone = 'Asia/Kolkata', contact = 'security-advisories@42gears.com' }) {
  const saas = tracks.find(track => track.deployment === 'SaaS');
  const onPrem = tracks.find(track => track.deployment === 'On-premise');
  const product = clean(productName || (onPrem?.products || saas?.products || []).map(row => row.product).find(Boolean) || 'the affected product');
  const saasResolved = Boolean(saas && ['Resolved','Resolved (Cloud)','Resolved (SaaS)'].includes(saas.status));
  const terminalStatuses = ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'];
  const onPremAffected = Boolean(onPrem && !terminalStatuses.includes(onPrem.status) && (onPrem.impactStatus === 'Affected' || ['Affected','Fix Available (On-premise)','Fix available','Fix in progress','Mitigation in progress'].includes(onPrem.status)));
  const saasAffected = Boolean(saas && !terminalStatuses.includes(saas.status) && (saas.impactStatus === 'Affected' || ['Affected','Fix in progress','Mitigation in progress'].includes(saas.status)));
  const onPremFix = Boolean(onPrem && ['Fix Available (On-premise)','Fix available'].includes(onPrem.status) && clean(onPrem.fixedVersion));
  let status = 'Under Investigation';
  let explanation = 'A vulnerability has been reported in ' + clean(item.component || 'a component') + '. The security team is investigating whether ' + product + ' is affected. We will update this page when the impact is confirmed.';
  let affectedProductsVersions = 'Under investigation';
  let fixedVersion = 'Not yet available';
  let customerAction = 'None at this time';
  const allTracksSafe = tracks.length > 0 && tracks.every(track => ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(track.status));
  const allTracksNotAffected = allTracksSafe && tracks.every(track => track.status === 'Not Affected');
  if (allTracksNotAffected) {
    status = 'Not Affected';
    explanation = 'The assessment confirmed that ' + product + ' is not affected by this vulnerability.';
    affectedProductsVersions = product + ': no affected SaaS or On-premise versions identified';
    fixedVersion = 'Not required';
    customerAction = 'None';
  } else if (allTracksSafe) {
    status = 'Resolved';
    explanation = 'The affected deployment tracks for ' + product + ' have been resolved. Refer to the deployment-specific remediation records for details.';
    affectedProductsVersions = product + ': affected deployment tracks remediated or confirmed not affected';
    fixedVersion = [saas?.fixedVersion ? 'Cloud: ' + saas.fixedVersion : '', onPrem?.fixedVersion ? 'On-premise: ' + onPrem.fixedVersion : ''].filter(Boolean).join('; ') || 'See deployment remediation records';
    customerAction = onPrem?.communicationStatus === 'Completed' ? 'On-premise upgrade instructions were sent manually.' : 'No further action for resolved tracks.';
  } else if (onPremFix && saasAffected) {
    status = 'Affected';
    const communicationComplete = onPrem.communicationStatus === 'Completed';
    explanation = clean(item.component || 'The component') + ' remains affected in ' + product + ' SaaS / Cloud. The On-premises deployment is also affected, but a fixed On-premises version is available.';
    affectedProductsVersions = product + ' SaaS / Cloud: affected; On-premise: ' + clean(onPrem.affectedVersions || 'affected versions');
    fixedVersion = product + ' On-premise: ' + clean(onPrem.fixedVersion) + '; SaaS / Cloud: remediation still in progress';
    customerAction = communicationComplete ? 'On-premises customers should upgrade to ' + clean(onPrem.fixedVersion) + ' as instructed; SaaS remediation remains in progress.' : 'On-premises customers should follow the upgrade instructions for ' + clean(onPrem.fixedVersion) + '; SaaS remediation remains in progress.';
  } else if (onPremFix) {
    status = 'Fix Available (On-premise)';
    const communicationComplete = onPrem.communicationStatus === 'Completed';
    explanation = clean(item.component || 'The component') + ' in ' + product + ' On-premise versions ' + clean(onPrem.affectedVersions || 'under investigation') + ' is affected. A fixed version is available.' + (communicationComplete ? ' Customers have been sent upgrade instructions.' : ' Customer upgrade instructions are ready for manual communication.');
    affectedProductsVersions = product + ' On-premise ' + clean(onPrem.affectedVersions || 'affected versions');
    fixedVersion = product + ' On-premise: ' + clean(onPrem.fixedVersion);
    customerAction = communicationComplete ? 'Upgrade to ' + clean(onPrem.fixedVersion) + ' as instructed in the email sent.' : 'Upgrade to ' + clean(onPrem.fixedVersion) + ' after receiving the customer instructions.';
  } else if (saasResolved && onPremAffected) {
    status = 'Affected / Resolved (Cloud)';
    explanation = clean(item.component || 'The component') + ' is affected in ' + product + ' On-premise. The SaaS deployment has been fixed; no Cloud customer action is required.';
    affectedProductsVersions = product + ' ' + clean(onPrem.affectedVersions || 'affected versions') + '; SaaS / Cloud resolved; On-premise affected';
    fixedVersion = 'Cloud: fixed on ' + advisoryDate(saas.updatedAt || now, timeZone);
    customerAction = 'Cloud: none. On-premise customers should follow the upgrade instructions when the fix is available.';
  } else if (onPremAffected || saasAffected) {
    status = 'Affected';
    const track = onPremAffected ? onPrem : saas;
    explanation = clean(item.component || 'The component') + ' version ' + clean(track.affectedVersions || 'under investigation') + ' used in ' + product + ' is affected. The product team is assessing remediation.';
    affectedProductsVersions = product + ' ' + clean(track.affectedVersions || 'under investigation');
    fixedVersion = 'Not yet available';
    customerAction = 'No customer action until the remediation instructions are confirmed.';
  }
  const t0 = new Date(item.clockStartAt || item.t0At || item.createdAt || now);
  const stage1DueAt = Number.isNaN(t0.getTime()) ? '' : new Date(t0.getTime() + 6 * 60 * 60 * 1000).toISOString();
  return {
    advisoryId: clean(item.publicAdvisoryId) || 'Pending advisory ID allocation',
    cve: clean(item.cve),
    shortenedDescription: clean(item.component || 'Component') + ': security vulnerability',
    status,
    explanation,
    severity: (item.cvss ?? 'Unrated') + ' - ' + clean(item.severity || 'Critical'),
    issueDate: advisoryDate(item.t0At || item.createdAt || now, timeZone),
    updatedOn: advisoryDate(now, timeZone),
    affectedProductsVersions,
    fixedVersion,
    customerAction,
    workaround: clean(onPrem?.workaround || saas?.workaround || item.workaround || 'None'),
    reference: 'https://www.cve.org/CVERecord?id=' + encodeURIComponent(item.cve) + ' ; https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(item.cve),
    contact,
    stage1DueAt,
    stage1TATStatus: stage1DueAt && new Date(now).getTime() > new Date(stage1DueAt).getTime() ? 'Overdue' : 'Within target',
    draftedAt: now,
    draftedBy: ''
  };
}

function parentWorkflowStatus(tracks = []) {
  const active = tracks.filter(track => ['SaaS','On-premise'].includes(track.deployment));
  if (!active.length) return 'Under Investigation';
  const done = active.map(track => ['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(track.status));
  if (done.every(Boolean)) return active.every(track => track.status === 'Not Affected') ? 'Not Affected' : 'Resolved';
  if (done.some(Boolean)) return 'Partially Resolved';
  if (active.some(track => track.impactStatus === 'Affected' || ['Affected','Fix Available (On-premise)','Fix available','Fix in progress','Mitigation in progress'].includes(track.status))) return 'Affected';
  return 'Under Investigation';
}

module.exports = { normalizeCriticalProducts, upsertCriticalProduct, buildOnPremEmailDraft, buildPublicAdvisoryStage, updateManualCommunication, parentWorkflowStatus };
