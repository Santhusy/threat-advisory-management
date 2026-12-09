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


const COMMUNICATION_PLAYBOOK_STEPS = [
  { id:'initial-notification', label:'Initial security advisory notification', purpose:'Notify customers after On-premises impact is confirmed.' },
  { id:'fix-availability', label:'Fix / patch availability notification', purpose:'Notify customers after a tested fix is available.' },
  { id:'final-resolution', label:'Final resolution notification', purpose:'Confirm remediation after the On-premises fix is validated.' }
];

function ensureOnPremCommunicationPlaybook(track, now = new Date().toISOString()) {
  if (!track || track.deployment !== 'On-premise') throw new Error('Customer communication is available only for On-premises tracks.');
  if (track.communicationPlaybook && Array.isArray(track.communicationPlaybook.steps)) return track.communicationPlaybook;
  const legacy = track.communicationDraft || null;
  const steps = COMMUNICATION_PLAYBOOK_STEPS.map(step => ({
    ...step, status:'Not Started', draft:null, draftedAt:null, draftedBy:'',
    sentAt:null, sentBy:'', evidence:'', comments:'', completedAt:null, completedBy:''
  }));
  // Preserve the existing single-draft record as the fix-availability communication.
  if (legacy) {
    const fix = steps.find(step => step.id === 'fix-availability');
    fix.draft = { subject:legacy.subject || '', body:legacy.body || '', from:legacy.from || '', toGuidance:legacy.toGuidance || '', bccGuidance:legacy.bccGuidance || '' };
    fix.status = legacy.status === 'Completed' ? 'Completed' : 'Draft Ready';
    fix.draftedAt = legacy.draftedAt || now;
    fix.draftedBy = legacy.draftedBy || '';
    fix.sentAt = legacy.sentAt || null;
    fix.sentBy = legacy.sentBy || '';
    fix.evidence = legacy.evidence || '';
    fix.comments = legacy.comments || '';
    fix.completedAt = legacy.communicationCompletedAt || legacy.sentAt || null;
    fix.completedBy = legacy.communicationCompletedBy || legacy.sentBy || '';
  }
  track.communicationPlaybook = { version:1, steps, updatedAt:now };
  return track.communicationPlaybook;
}

function communicationStepPrerequisite(stepId, track) {
  const affected = ['Affected','Confirmed used'].includes(clean(track?.impactStatus)) &&
    !['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(clean(track?.status));
  if (stepId === 'initial-notification') return affected
    ? { ready:true, reason:'' }
    : { ready:false, reason:'Confirm that the On-premises deployment is affected before preparing the initial notification.' };
  const steps = track?.communicationPlaybook?.steps || [];
  const initialComplete = steps.find(row => row.id === 'initial-notification')?.status === 'Completed';
  const fixComplete = steps.find(row => row.id === 'fix-availability')?.status === 'Completed';
  if (stepId === 'fix-availability') return initialComplete && affected && clean(track?.fixedVersion)
    ? { ready:true, reason:'' }
    : { ready:false, reason:!initialComplete ? 'Complete the initial customer notification before preparing the fix-availability notification.' : 'A tested On-premises fixed product version is required before preparing the fix-availability notification.' };
  if (stepId === 'final-resolution') return fixComplete && ['Resolved','Resolved (Cloud)','Resolved (SaaS)'].includes(clean(track?.status)) &&
      clean(track?.fixedVersion) && clean(track?.validationEvidence)
    ? { ready:true, reason:'' }
    : { ready:false, reason:!fixComplete ? 'Complete the fix-availability notification before preparing the final resolution notification.' : 'Resolve the On-premises track, record the fixed version and add remediation validation evidence before preparing the final notification.' };
  return { ready:false, reason:'Unknown communication playbook step.' };
}

function buildOnPremCommunicationDraft({ stepId, item, track, payload = {}, now, advisoryContact = 'security-advisories@42gears.com' }) {
  if (!track || track.deployment !== 'On-premise') throw new Error('Customer email drafts are available only for an On-premises deployment track.');
  const step = COMMUNICATION_PLAYBOOK_STEPS.find(row => row.id === stepId);
  if (!step) throw new Error('Select a valid customer communication playbook step.');
  const prerequisite = communicationStepPrerequisite(stepId, track);
  if (!prerequisite.ready) throw new Error(prerequisite.reason);
  const product = clean(payload.productName || (track.products || []).map(row => row.product).find(Boolean) || item.productName || 'the affected product');
  const versions = clean(payload.affectedVersions || track.affectedVersions || item.affectedVersions || 'the affected versions');
  const fixedVersion = clean(payload.fixedVersion || track.fixedVersion || item.fixedVersionOnPrem);
  const fixedComponent = clean(payload.fixedComponentVersion || track.fixedComponentVersion);
  if (stepId !== 'initial-notification' && !fixedVersion) throw new Error('A tested fixed On-premises product version is required.');
  if (item.onPremComponentType === 'customer-managed' && stepId !== 'initial-notification' && !fixedComponent) throw new Error('A tested fixed component version is required for customer-managed components.');
  const impact = clean(payload.impactSummary || track.impactSummary || 'The affected component may impact the security of the identified On-premises deployment.');
  const workaround = clean(payload.workaround || track.workaround || 'No workaround has been confirmed. Follow your organisation’s security guidance while remediation is prepared.');
  const download = clean(payload.downloadLink || track.downloadLink);
  const advisoryUrl = clean(payload.advisoryUrl || item.publicAdvisoryUrl || item.sourceUrl || '');
  const cve = clean(item.cve || item.advisoryId);
  const versionLine = product + ' On-premises versions ' + versions;
  let subject = '';
  let body = [];
  if (stepId === 'initial-notification') {
    subject = 'Security Advisory – ' + cve + ' – ' + product + ' On-premises';
    body = [
      'Dear Customer,','',
      'We are notifying you about a security vulnerability, ' + cve + ', affecting ' + clean(item.component || 'a component') + ' used by ' + versionLine + '.',
      '',
      'Severity: ' + (item.severity || 'Under assessment') + (item.cvss !== null && item.cvss !== undefined ? ' (CVSS ' + item.cvss + ')' : ''),
      'Potential impact', impact,'',
      'Affected versions: ' + versions,
      'Recommended action: Please review your deployment and follow the mitigation guidance below.',
      'Current mitigation / workaround: ' + workaround,'',
      'A tested fix is not yet being communicated as available. We will provide a separate update when remediation is ready.',
      'Advisory reference: ' + (advisoryUrl || 'Refer to ' + cve),
      'Support contact: ' + advisoryContact,'',
      'Regards,','Security Team'
    ];
  } else if (stepId === 'fix-availability') {
    subject = 'Security Update Available – ' + cve + ' – ' + product + ' On-premises';
    body = [
      'Dear Customer,','',
      'A tested remediation is now available for ' + cve + ' affecting ' + versionLine + '.',
      'Fixed product version: ' + fixedVersion,
      ...(fixedComponent ? ['Fixed component version: ' + fixedComponent] : []),
      ...(download ? ['Download / release notes: ' + download] : []),'',
      'Recommended remediation steps:',
      '1. Review the release notes and compatibility prerequisites.',
      '2. Upgrade ' + product + ' On-premises to version ' + fixedVersion + '.',
      ...(fixedComponent ? ['3. Update the customer-managed component to ' + fixedComponent + '.'] : []),
      '4. Restart affected services and verify the deployed version.',
      '',
      'Please schedule and complete the upgrade in accordance with your change-management process.',
      'Advisory reference: ' + (advisoryUrl || cve),
      'Support contact: ' + advisoryContact,'',
      'Regards,','Security Team'
    ];
  } else {
    subject = 'Resolution Confirmation – ' + cve + ' – ' + product + ' On-premises';
    body = [
      'Dear Customer,','',
      'This is the final remediation update for ' + cve + ' affecting ' + versionLine + '.',
      'Resolved product version: ' + fixedVersion,
      ...(fixedComponent ? ['Resolved component version: ' + fixedComponent] : []),
      'Remediation validation: ' + clean(track.validationEvidence),
      '',
      'The On-premises remediation has been completed and validated by the responsible team.',
      'Please retain this communication with your security and change-management records.',
      'Advisory reference: ' + (advisoryUrl || cve),
      'Support contact: ' + advisoryContact,'',
      'Regards,','Security Team'
    ];
  }
  return {
    stepId, subject, body:body.join('\n'), from:advisoryContact,
    toGuidance:'On-premises customer security and administrator contacts',
    bccGuidance:'Use Bcc for customer recipients',
    product, affectedVersions:versions, fixedVersion, fixedComponentVersion:fixedComponent,
    draftedAt:now, draftedBy:'', updatedAt:now, status:'Draft Ready', sentAt:null, sentBy:'', evidence:'', comments:''
  };
}

function updateManualCommunicationStep(track, payload, actor, now) {
  const playbook = ensureOnPremCommunicationPlaybook(track, now);
  const stepId = clean(payload?.stepId);
  const step = playbook.steps.find(row => row.id === stepId);
  if (!step) throw new Error('Select a valid customer communication step.');
  if (!step.draft) throw new Error('Generate and review the email draft before recording it as sent.');
  if (step.status === 'Completed') throw new Error('This communication step is already completed. Its send record is retained in the case history.');
  const prerequisite = communicationStepPrerequisite(stepId, track);
  if (!prerequisite.ready) throw new Error(prerequisite.reason);
  if (payload?.manualSendConfirmed !== true) throw new Error('Confirm that the email was manually sent through the approved external channel.');
  const evidence = clean(payload.evidence).slice(0,2000);
  if (!evidence) throw new Error('A ticket, message reference, or other send evidence is required.');
  step.status = 'Completed';
  step.sentAt = clean(payload.sentAt) || now;
  step.sentBy = actor;
  step.evidence = evidence;
  step.comments = clean(payload.comments).slice(0,4000);
  step.completedAt = now;
  step.completedBy = actor;
  playbook.updatedAt = now;
  const allComplete = playbook.steps.every(row => row.status === 'Completed');
  track.communicationStatus = allComplete ? 'Completed' : 'In Progress';
  track.communicationCompletedAt = allComplete ? now : null;
  track.communicationCompletedBy = allComplete ? actor : '';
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

module.exports = { normalizeCriticalProducts, upsertCriticalProduct, buildOnPremEmailDraft, buildOnPremCommunicationDraft, ensureOnPremCommunicationPlaybook, communicationStepPrerequisite, updateManualCommunicationStep, COMMUNICATION_PLAYBOOK_STEPS, buildPublicAdvisoryStage, updateManualCommunication, parentWorkflowStatus };
