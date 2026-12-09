'use strict';

const CRITICAL_CVSS = 9;
const PUBLICATION_STATUSES = ['Under Investigation','Affected','Not Affected','Resolved (Cloud)','Fix Available (On-premise)','Customer action required (On-premise)'];
const ADVISORY_REVIEWERS = ['productOwner','marketing'];
const EMAIL_REVIEWERS = ['engineeringSPOCHead','productHead','marketing','legal'];
const CASE_OPERATORS = ['onPremSender'];
const DEFAULT_SUBSCRIPTIONS = [
 {id:'cisa',source:'CISA',subscription:'Cybersecurity advisories and KEV catalog updates (email)',owner:'Advisory mailbox',enabled:false,notes:''},
 {id:'cert-in',source:'CERT-In',subscription:'Vulnerability notes and advisories (email)',owner:'Advisory mailbox',enabled:false,notes:''},
 {id:'component-vendors',source:'Component vendors',subscription:'Security announcements for major components in Product Inventory (e.g. Node.js, MongoDB, NGINX, OpenSSL, Java, PHP)',owner:'Advisory mailbox; component owner per inventory',enabled:false,notes:''},
 {id:'os-vendors',source:'OS vendors',subscription:'Ubuntu / Red Hat / Microsoft security notices for OS versions in use',owner:'Advisory mailbox',enabled:false,notes:''},
 {id:'cloud-providers',source:'Cloud providers',subscription:'AWS and GCP security bulletins',owner:'Cloud team; copy advisory mailbox',enabled:false,notes:''},
 {id:'code-dependencies',source:'Code dependencies',subscription:'GitHub / Dependabot security alerts on product repositories',owner:'Product Security',enabled:false,notes:''}
];
const REVIEWER_LABELS = {productOwner:'Product Owner',marketing:'Marketing',engineeringSPOCHead:'Engineering SPOC head',productHead:'Product head',legal:'Legal',onPremSender:'On-prem team / Tech Support'};
const ALLOWED_STATUSES = [
  'Open', 'Impact assessment required', 'Under Investigation', 'Affected',
  'Not Affected', 'Resolved (Cloud)', 'Fix Available (On-premise)',
  'Customer action required (On-premise)', 'Not Applicable', 'Closed'
];
const MILESTONES = [
  { id:'identify-component', label:'Identify component and products', offsetMs:30*60*1000, owner:'ART duty officer' },
  { id:'check-exploitability', label:'Check exploitability', offsetMs:30*60*1000, owner:'ART duty officer' },
  { id:'start-response', label:'Start response and impact analysis', offsetMs:60*60*1000, owner:'ART duty officer' },
  { id:'engineering-assessment', label:'Engineering impact assessment', offsetMs:3*60*60*1000, owner:'Engineering SPOC' },
  { id:'under-investigation', label:'Advisory: Under Investigation', offsetMs:6*60*60*1000, owner:'ART / Marketing' },
  { id:'impact-status', label:'Update impact status', offsetMs:8*60*60*1000, owner:'ART / Marketing' },
  { id:'saas-mitigation', label:'SaaS mitigation confirmed', offsetMs:24*60*60*1000, owner:'Cloud team', deployment:'Cloud' },
  { id:'saas-fix', label:'SaaS fix deployed and verified', offsetMs:3*24*60*60*1000, owner:'Cloud team / Release', deployment:'Cloud' }
];

const text = value => String(value ?? '').trim();
const numberOrNull = value => value === '' || value === null || value === undefined || !Number.isFinite(Number(value)) ? null : Number(value);
const normalized = value => text(value).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();

function localParts(date, timeZone) {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone, year:'numeric', month:'2-digit', day:'2-digit',
    hour:'2-digit', minute:'2-digit', second:'2-digit', hourCycle:'h23'
  }).formatToParts(date);
  return Object.fromEntries(parts.filter(part => part.type !== 'literal').map(part => [part.type, Number(part.value)]));
}

function localDateTimeToUtc(year, month, day, hour, minute, second, timeZone) {
  const desired = Date.UTC(year, month-1, day, hour, minute, second);
  let guess = desired;
  for (let i=0;i<3;i++) {
    const parts = localParts(new Date(guess), timeZone);
    const represented = Date.UTC(parts.year, parts.month-1, parts.day, parts.hour, parts.minute, parts.second);
    guess += desired - represented;
  }
  return new Date(guess);
}

function normalizeClockStart(value, timeZone='Asia/Kolkata') {
  const date = value instanceof Date ? value : new Date(value || Date.now());
  if (Number.isNaN(date.getTime())) throw new Error('A valid T0 timestamp is required.');
  const parts = localParts(date, timeZone);
  if (parts.hour >= 0 && parts.hour < 8) {
    return localDateTimeToUtc(parts.year, parts.month, parts.day, 8, 0, 0, timeZone).toISOString();
  }
  return date.toISOString();
}

function resolveT0({ publishedAt, firstSeenAt, reportedAt, now, timeZone }) {
  const candidates = [reportedAt, firstSeenAt, publishedAt].map(value => value ? new Date(value) : null)
    .filter(value => value && !Number.isNaN(value.getTime()));
  const t0 = candidates.length ? new Date(Math.min(...candidates.map(value => value.getTime()))) : new Date(now || Date.now());
  return { t0At:t0.toISOString(), clockStartAt:normalizeClockStart(t0, timeZone) };
}

function nextMondayAtNine(clockStartAt,timeZone='Asia/Kolkata') {
  const parts=localParts(new Date(clockStartAt),timeZone);
  const localDate=new Date(Date.UTC(parts.year,parts.month-1,parts.day));
  const days=((8-localDate.getUTCDay())%7)||7;
  localDate.setUTCDate(localDate.getUTCDate()+days);
  return localDateTimeToUtc(localDate.getUTCFullYear(),localDate.getUTCMonth()+1,localDate.getUTCDate(),9,0,0,timeZone).toISOString();
}
function buildMilestones(clockStartAt,includeSaas=true,options={highExploitability:true}) {
  const start=new Date(clockStartAt).getTime(),timeZone=options.timeZone||'Asia/Kolkata';
  const base=MILESTONES.map(item=>({
    ...item,
    label:item.id==='start-response'&&!options.highExploitability?'Start standard response (P2 priority; no war room)':item.label,
    dueAt:new Date(start+item.offsetMs).toISOString(),
    status:item.deployment==='Cloud'&&!includeSaas?'Not applicable':'Pending',
    completedAt:null,completedBy:'',notes:''
  }));
  if(!options.highExploitability){
    for(const step of base)if(['under-investigation','impact-status','saas-mitigation','saas-fix'].includes(step.id))step.status='Not applicable';
    base.push({id:'low-exploitability-fix',label:'Fix in next hotfix / maintenance release',owner:'Product Engineering',dueAt:new Date(start+14*24*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
    base.push({id:'kev-weekly-recheck',label:'Re-check CISA KEV listing (weekly Monday review)',owner:'ART duty officer',dueAt:nextMondayAtNine(clockStartAt,timeZone),status:'Pending',completedAt:null,completedBy:'',notes:''});
  }
  if(options.deployment==='On-premise'||options.deployment==='Both'){
    if(options.onPremComponentType==='customer-managed')base.push({id:'customer-managed-compatibility',label:'Confirm supported and tested customer-managed component version',owner:'Engineering SPOC',dueAt:new Date(start+3*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
    else if(options.onPremComponentType==='bundled')base.push({id:'onprem-patch-ready',label:'Prepare and verify patched On-premise build',owner:'Engineering / On-prem team',dueAt:new Date(start+7*24*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
    else base.push({id:'classify-onprem-component',label:'Confirm whether the On-premise component is bundled or customer-managed',owner:'Engineering SPOC',dueAt:new Date(start+3*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
  }
  return base;
}

function normalizeEpss(value) {
  if(value===null||value===undefined||value==='')return null;
  const raw=String(value).trim();
  const percent=raw.endsWith('%');
  let score=Number(percent?raw.slice(0,-1):raw);
  if(!Number.isFinite(score)||score<0)return null;
  if(percent||score>1)score/=100;
  return score<=1?score:null;
}
function exploitabilitySignals(advisory={}) {
  const epss = normalizeEpss(advisory.epss ?? advisory.epssScore);
  const kev = advisory.kev === true || advisory.isKev === true || advisory.inCisaKev === true || advisory.cisaKev === true;
  const vendorExploited = advisory.vendorExploited === true || advisory.exploitedInWild === true;
  const publicExploit = advisory.publicExploit === true || advisory.exploitAvailable === true;
  return { epss, kev, vendorExploited, publicExploit, high:kev || (epss !== null && epss >= 0.1) || vendorExploited || publicExploit };
}

function inventoryMatches(db, advisory) {
  const component = normalized(advisory.component || advisory.packageName || advisory.product || advisory.vendorProduct);
  if (!component) return [];
  const inventory = [...(db.inventory || []), ...(db.onPremInventory || [])];
  return inventory.filter(item => {
    const names = [item.component, ...(Array.isArray(item.componentAliases) ? item.componentAliases : [])].map(normalized).filter(Boolean);
    return names.includes(component);
  });
}

function nextPublicAdvisoryId(db,date=new Date(),timeZone='Asia/Kolkata') {
 const year=localParts(date,timeZone).year,prefix='42G-'+year+'-';
 db.criticalAdvisorySettings=db.criticalAdvisorySettings||{lastIssuedNumberByYear:{}};
 db.criticalAdvisorySettings.lastIssuedNumberByYear=db.criticalAdvisorySettings.lastIssuedNumberByYear||{};
 if(!Object.prototype.hasOwnProperty.call(db.criticalAdvisorySettings.lastIssuedNumberByYear,year))throw new Error('Admin must confirm the existing public advisory sequence before creating the first public draft. Enter the last used number, or 0 if there are no previous advisories.');
 const used=(db.criticalAdvisories||[]).map(item=>String(item.publicAdvisoryId||'')).filter(id=>id.startsWith(prefix)).map(id=>Number(id.slice(prefix.length))).filter(Number.isFinite);
 const last=Math.max(0,Number(db.criticalAdvisorySettings.lastIssuedNumberByYear[year])||0,...used);
 db.criticalAdvisorySettings.lastIssuedNumberByYear[year]=last+1;
 return prefix+String(last+1).padStart(3,'0');
}
function createCriticalCase({ advisory={}, db={}, user={}, crypto, timeZone='Asia/Kolkata', now=new Date().toISOString() }) {
  const cve = text(advisory.cve || advisory.advisoryId || advisory.id).toUpperCase();
  if (!cve) throw new Error('CVE or advisory identifier is required.');
  const cvss = numberOrNull(advisory.cvss ?? advisory.cvssScore ?? advisory.baseScore);
  if (cvss === null || cvss < CRITICAL_CVSS) throw new Error('Only advisories with CVSS 9.0 or higher qualify for this module.');
  const existing = (db.criticalAdvisories || []).find(item => text(item.cve).toUpperCase() === cve);
  if (existing) return { item:existing, created:false };
  const signals = exploitabilitySignals(advisory);
  const matches = inventoryMatches(db, advisory);
  const t0 = resolveT0({
    publishedAt:advisory.publishedDate || advisory.publishedAt || advisory.datePublished,
    firstSeenAt:advisory.firstSeenAt || advisory.ingestedAt || advisory.createdAt,
    reportedAt:advisory.reportedAt,
    now, timeZone
  });
  const teamIds = [...new Set(matches.map(item => text(item.teamId)).filter(Boolean))];
  const productEntries = matches.map(item => ({
    inventoryItemId:item.id || '',
    product:item.product || '',
    component:item.component || advisory.component || '',
    version:item.version || '',
    deployment:item.scope === 'onprem' || /on.?prem/i.test(item.environment || '') ? 'On-premise' : 'Cloud',
    teamId:item.teamId || '',
    spocId:item.spocId || '',
    impactStatus:'Suspected'
  }));
  const derivedDeployment=advisory.deployment&&['Cloud','On-premise','Both','Unknown'].includes(advisory.deployment)?advisory.deployment:(productEntries.some(entry=>entry.deployment==='Cloud')&&productEntries.some(entry=>entry.deployment==='On-premise')?'Both':productEntries.some(entry=>entry.deployment==='Cloud')?'Cloud':productEntries.some(entry=>entry.deployment==='On-premise')?'On-premise':'Unknown');
  const onPremComponentType=['bundled','customer-managed'].includes(advisory.onPremComponentType)?advisory.onPremComponentType:'unknown';
  const item = {
    id:crypto.randomUUID(),
    cve,
    advisoryId:text(advisory.id || advisory.advisoryId || cve),
    publicAdvisoryId:'',
    title:text(advisory.title || advisory.description || advisory.shortDescription || cve),
    component:text(advisory.component || advisory.packageName || advisory.product || ''),
    vendor:text(advisory.vendor || ''),
    cvss,
    severity:'Critical',
    epss:signals.epss,
    kev:signals.kev,
    vendorExploited:signals.vendorExploited,
    publicExploit:signals.publicExploit,
    highExploitability:signals.high,
    exploitabilityReason:[signals.kev?'CISA KEV':null,signals.epss!==null&&signals.epss>=0.1?'EPSS ≥ 10%':null,signals.vendorExploited?'Vendor-confirmed exploitation':null,signals.publicExploit?'Public exploit available':null].filter(Boolean),
    t0At:t0.t0At,
    clockStartAt:t0.clockStartAt,
    clockTimeZone:timeZone,
    status:matches.length?'Impact assessment required':'Impact assessment required',
    impactStatus:matches.length?'Suspected':'Unknown',
    responsePath:signals.high?(matches.length?'Full critical response':'High exploitability - impact unclear'):'Standard response (P2 priority; no war room)',
    warRoomStatus:signals.high?(matches.length?'Required':'Pending impact assessment'):'Not required',
    deployment:derivedDeployment,
    teamIds,
    teamId:teamIds.length===1?teamIds[0]:'',
    assignedTo:matches.find(match=>match.spocId)?.spocId || '',
    products:productEntries,
    cloudStatus:derivedDeployment==='Cloud'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    onPremStatus:derivedDeployment==='On-premise'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    onPremComponentType, approvalAssignments:{}, publication:null, onPremEmail:null,
    engineeringAssessment:'',
    engineeringEta:'',
    escalationStatus:'Not escalated',
    affectedVersions:'',
    reachable:'',
    patchPath:'',
    workaround:'',
    fixedVersionCloud:'',
    fixedVersionOnPrem:'',
    internalNotes:'',
    milestones:buildMilestones(t0.clockStartAt,derivedDeployment==='Cloud'||derivedDeployment==='Both',{deployment:derivedDeployment,highExploitability:signals.high,onPremComponentType,timeZone}),
    events:[{id:crypto.randomUUID(),type:'Created',message:'Critical advisory case created.',createdAt:now,actor:user.displayName||user.username||'System'}],
    createdAt:now,
    updatedAt:now,
    createdBy:user.id || ''
  };
  db.criticalAdvisories = Array.isArray(db.criticalAdvisories) ? db.criticalAdvisories : [];
  db.criticalAdvisories.unshift(item);
  return { item, created:true };
}

function refreshCriticalCase(existing,advisory,{db,crypto,timeZone='Asia/Kolkata',now=new Date().toISOString()}={}) {
  let changed=false;
  const signals=exploitabilitySignals(advisory);
  if(signals.epss!==null&&signals.epss!==existing.epss){existing.epss=signals.epss;changed=true;}
  const kevKeys=['kev','isKev','inCisaKev','cisaKev'];
  if(kevKeys.some(key=>Object.prototype.hasOwnProperty.call(advisory,key))&&existing.kev!==signals.kev){existing.kev=signals.kev;changed=true;}
  const vendorKeys=['vendorExploited','exploitedInWild'];
  if(vendorKeys.some(key=>Object.prototype.hasOwnProperty.call(advisory,key))&&existing.vendorExploited!==signals.vendorExploited){existing.vendorExploited=signals.vendorExploited;changed=true;}
  const exploitKeys=['publicExploit','exploitAvailable'];
  if(exploitKeys.some(key=>Object.prototype.hasOwnProperty.call(advisory,key))&&existing.publicExploit!==signals.publicExploit){existing.publicExploit=signals.publicExploit;changed=true;}
  const wasHigh=existing.highExploitability===true;
  const nowHigh=wasHigh||signals.high;
  if(existing.highExploitability!==nowHigh){existing.highExploitability=nowHigh;changed=true;}
  existing.exploitabilityReason=[existing.kev?'CISA KEV':null,existing.epss!==null&&existing.epss>=0.1?'EPSS ≥ 10%':null,existing.vendorExploited?'Vendor-confirmed exploitation':null,existing.publicExploit?'Public exploit available':null].filter(Boolean);
  const previousDeployment=existing.deployment||'Unknown';
  const matches=inventoryMatches(db,advisory),known=new Set((existing.products||[]).map(item=>String(item.inventoryItemId||'')));
  for(const match of matches){
    const id=String(match.id||'');
    if(known.has(id))continue;
    existing.products=existing.products||[];
    existing.products.push({inventoryItemId:id,product:match.product||'',component:match.component||advisory.component||'',version:match.version||'',deployment:match.scope==='onprem'||/on.?prem/i.test(match.environment||'')?'On-premise':'Cloud',teamId:match.teamId||'',spocId:match.spocId||'',impactStatus:'Suspected'});
    if(match.teamId){existing.teamIds=[...new Set([...(existing.teamIds||[]),String(match.teamId)])];if(!existing.teamId)existing.teamId=String(match.teamId);}
    if(match.spocId&&!existing.assignedTo)existing.assignedTo=match.spocId;
    known.add(id);changed=true;
  }
  const deploymentSet=new Set((existing.products||[]).map(product=>product.deployment).filter(value=>value==='Cloud'||value==='On-premise'));
  const inferredDeployment=deploymentSet.size===2?'Both':deploymentSet.size===1?[...deploymentSet][0]:'Unknown';
  if(inferredDeployment!=='Unknown'&&inferredDeployment!==previousDeployment){
    existing.deployment=previousDeployment==='Unknown'||previousDeployment===inferredDeployment||inferredDeployment==='Both'?inferredDeployment:previousDeployment;
    if(existing.deployment!==previousDeployment){
      if(['Cloud','Both'].includes(existing.deployment)&&(!existing.cloudStatus||existing.cloudStatus==='Not in scope'))existing.cloudStatus='Under Investigation';
      if(['On-premise','Both'].includes(existing.deployment)&&(!existing.onPremStatus||existing.onPremStatus==='Not in scope'))existing.onPremStatus='Under Investigation';
      changed=true;
    }
  }
  if(nowHigh&&existing.impactStatus!=='Not used'&&(matches.length||existing.products?.length)&&existing.warRoomStatus==='Pending impact assessment'){existing.warRoomStatus='Required';changed=true;}
  const deploymentChanged=(existing.deployment||'Unknown')!==previousDeployment;
  if((!wasHigh&&nowHigh||deploymentChanged)&&existing.impactStatus!=='Not used'){
    const deployment=existing.deployment||inferredDeployment||'Unknown';
    const generated=buildMilestones(existing.clockStartAt,deployment==='Cloud'||deployment==='Both',{deployment,highExploitability:nowHigh,onPremComponentType:existing.onPremComponentType||'unknown',timeZone:existing.clockTimeZone||timeZone});
    const prior=new Map((existing.milestones||[]).map(step=>[step.id,step]));
    const activeIds=new Set(generated.map(step=>step.id));
    existing.milestones=generated.map(step=>prior.has(step.id)?{...step,...prior.get(step.id)}:step).concat((existing.milestones||[]).filter(step=>!activeIds.has(step.id)).map(step=>({...step,status:'Not applicable'})));
    if(!wasHigh&&nowHigh){
      existing.responsePath=matches.length||existing.products?.length?'Full critical response':'High exploitability - impact unclear';
      existing.warRoomStatus=matches.length||existing.products?.length?'Required':'Pending impact assessment';
      existing.events=existing.events||[];
      existing.events.unshift({id:crypto.randomUUID(),type:'Exploitability escalated',message:'Exploitability became high based on updated KEV / EPSS / exploit intelligence. Full critical response path activated.',createdAt:now,actor:'System'});
    }
    changed=true;
  }
  if(changed){existing.updatedAt=now;existing.events=existing.events||[];existing.events.unshift({id:crypto.randomUUID(),type:'Feed intelligence refreshed',message:'EPSS, KEV, exploitability or inventory matching was refreshed from threat feed data.',createdAt:now,actor:'System'});}
  return changed;
}

function discoverCriticalCases({ db, crypto, user={id:'system',displayName:'System'}, timeZone='Asia/Kolkata' }) {
  const candidates=(db.advisories||[]).filter(row=>{
    const score=numberOrNull(row.cvss??row.cvssScore??row.baseScore);
    return score!==null&&score>=CRITICAL_CVSS;
  });
  let created=0,existing=0,updated=0,unmatched=0;
  const ids=[];
  for(const advisory of candidates){
    const cve=text(advisory.cve||advisory.advisoryId||advisory.id).toUpperCase();
    const prior=(db.criticalAdvisories||[]).find(item=>text(item.cve).toUpperCase()===cve);
    // New cases are created only when a feed advisory matches an existing inventory component or alias.
    // Previously created cases remain tracked and continue receiving feed intelligence updates.
    if(!prior&&!inventoryMatches(db,advisory).length){unmatched++;continue;}
    const result=createCriticalCase({advisory,db,user,crypto,timeZone});
    if(result.created){created++;ids.push(result.item.id);}
    else {existing++;if(refreshCriticalCase(prior,advisory,{db,crypto,timeZone})){updated++;ids.push(prior.id);}}
  }
  return {created,existing,updated,unmatched,scanned:candidates.length,ids};
}

function visibleToUser(item, user, isCrossTeamUser, userTeamSet) {
  if (isCrossTeamUser(user)) return true;
  const allowed = userTeamSet(user);
  const teams = [...(item.teamIds || []), item.teamId].filter(Boolean).map(String);
  return teams.some(teamId => allowed.has(teamId)) || item.assignedTo === user.id || Object.values(item.approvalAssignments||{}).includes(user.id);
}


function publicProductLine(item,scope){const rows=(item.products||[]).filter(p=>scope==='Both'||!scope||p.deployment===scope).map(p=>[p.product,p.version,p.deployment].filter(Boolean).join(' '));return rows.length?[...new Set(rows)].join('; '):[item.affectedVersions,scope||item.deployment].filter(Boolean).join(' ')}
function playbookDate(value,timeZone='Asia/Kolkata'){const d=new Date(value);if(Number.isNaN(d.getTime()))return '';const parts=new Intl.DateTimeFormat('en-US',{timeZone,month:'2-digit',day:'2-digit',year:'numeric'}).formatToParts(d);const values=Object.fromEntries(parts.filter(part=>part.type!=='literal').map(part=>[part.type,part.value]));return values.month+'/'+values.day+'/'+values.year}
function makeAdvisoryDraft(item,status,payload,now){
 if(!PUBLICATION_STATUSES.includes(status))throw new Error('Select a valid public advisory status.');
 const scope=['Cloud','On-premise','Both'].includes(payload.deploymentScope)?payload.deploymentScope:item.deployment;
 const scopedVersions=[...new Set((item.products||[]).filter(p=>scope==='Both'||!scope||p.deployment===scope).map(p=>text(p.version)).filter(Boolean))].join(', ');
 const product=publicProductLine(item,scope)||'Product under investigation',versions=text(payload.affectedProductsVersions||scopedVersions||item.affectedVersions)||'Under investigation';
 const fixedVersion=text(payload.fixedVersion||(status==='Resolved (Cloud)'?item.fixedVersionCloud:item.fixedVersionOnPrem));
 const explanations={
 'Under Investigation':'A vulnerability has been reported in '+(item.component||'a component')+'. The product team is investigating whether '+product+' is affected. We will update this page once the impact is confirmed.',
 'Affected':(item.component||'The component')+' version '+versions+' used in '+product+' is affected. '+text(payload.impactSummary||'The impact is being assessed by the product and engineering teams.'),
 'Not Affected':'The investigation has confirmed that '+product+' is not affected by this vulnerability.',
 'Resolved (Cloud)':(item.component||'The affected component')+' has been fixed in the Cloud deployment. No customer action is required.',
 'Fix Available (On-premise)':(item.component||'The affected component')+' in '+product+' versions '+versions+' is affected. A fixed version is available. Customers have been sent upgrade instructions by email.',
 'Customer action required (On-premise)':'The customer-managed component requires customer action. Please follow the upgrade instructions sent to on-premise customers.'
 };
 return {advisoryId:item.publicAdvisoryId,cve:item.cve,deploymentScope:scope,shortenedDescription:text(payload.shortenedDescription)||((item.component||'Component')+': '+text(payload.flawType||'security vulnerability')),status,severity:String(item.cvss)+' - Critical',products:text(payload.products)||product,issueDate:item.publication?.issueDate||playbookDate(item.t0At||item.createdAt||now,item.clockTimeZone),updatedOn:playbookDate(now,item.clockTimeZone),explanation:text(payload.explanation)||explanations[status],affectedProductsVersions:versions,fixedVersion,customerAction:text(payload.customerAction)||(status==='Resolved (Cloud)'?'None. No customer action required.':status==='Under Investigation'?'None at this time':status==='Not Affected'?'None.':status==='Affected'?'No customer action required at this time.':status==='Fix Available (On-premise)'?'Upgrade to '+fixedVersion+' as per the customer email sent.':'Upgrade the customer-managed component to '+fixedVersion+' as per the customer email sent.'),workaround:text(payload.workaround??item.workaround)||'None',reference:text(payload.reference)||'https://www.cve.org/CVERecord?id='+encodeURIComponent(item.cve)+' ; https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(item.cve),contact:text(process.env.PUBLIC_ADVISORY_CONTACT)||'Configured security advisory contact',draftedAt:now,draftedBy:''};
}
function cloudFixMilestoneComplete(item){const milestoneId=String(item.responsePath||'').startsWith('Standard response')?'low-exploitability-fix':'saas-fix';return (item.milestones||[]).some(step=>step.id===milestoneId&&step.status==='Completed')}
function approvalIsApproved(item,type,role){const a=type==='advisory'?item.publication?.approvals:item.onPremEmail?.approvals;return a?.[role]?.decision==='Approved'}
function allApprovalsApproved(item,type){const roles=type==='advisory'?ADVISORY_REVIEWERS:EMAIL_REVIEWERS;return roles.every(role=>approvalIsApproved(item,type,role))}
function priorApprovalsComplete(item,type,role){if(type!=='onprem-email')return true;const index=EMAIL_REVIEWERS.indexOf(role);return index<=0||EMAIL_REVIEWERS.slice(0,index).every(previous=>approvalIsApproved(item,type,previous))}
function distinctEmailApprovers(assignments={}){const ids=EMAIL_REVIEWERS.map(role=>text(assignments[role])).filter(Boolean);return new Set(ids).size===ids.length}
function onPremEmailReadyToSend(item){return Boolean(item.onPremEmail?.artCheckedAt)&&distinctEmailApprovers(item.approvalAssignments)&&allApprovalsApproved(item,'onprem-email')}

async function handleCriticalAdvisoryRoutes({ req,res,u,a,body,send,requireRole,db,teams,crypto,saveDb,isCrossTeamUser,userTeamSet, users=[],sendApplicationEmail,smtpIsConfigured }) {
  if(u.pathname==='/api/critical-advisory-settings'&&req.method==='GET'){
    const timeZone=process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata',year=localParts(new Date(),timeZone).year;
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{lastIssuedNumberByYear:{}};
    db.criticalAdvisorySettings.lastIssuedNumberByYear=db.criticalAdvisorySettings.lastIssuedNumberByYear||{};
    const prefix='42G-'+year+'-',used=(db.criticalAdvisories||[]).map(item=>String(item.publicAdvisoryId||'')).filter(id=>id.startsWith(prefix)).map(id=>Number(id.slice(prefix.length))).filter(Number.isFinite);
    const sequenceConfirmed=Object.prototype.hasOwnProperty.call(db.criticalAdvisorySettings.lastIssuedNumberByYear,year);
    const lastIssuedNumber=sequenceConfirmed?Math.max(0,Number(db.criticalAdvisorySettings.lastIssuedNumberByYear[year])||0,...used):0;
    return send(res,200,{year,lastIssuedNumber,sequenceConfirmed,nextAdvisoryId:sequenceConfirmed?prefix+String(lastIssuedNumber+1).padStart(3,'0'):''});
  }
  if(u.pathname==='/api/critical-advisory-settings'&&req.method==='PUT'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req),timeZone=process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata',year=localParts(new Date(),timeZone).year,value=Number(payload.lastIssuedNumber);
    if(!Number.isInteger(value)||value<0||value>9999)return send(res,400,{error:'Last issued advisory number must be an integer between 0 and 9999.'});
    const prefix='42G-'+year+'-',used=(db.criticalAdvisories||[]).map(item=>String(item.publicAdvisoryId||'')).filter(id=>id.startsWith(prefix)).map(id=>Number(id.slice(prefix.length))).filter(Number.isFinite);
    if(value<Math.max(0,...used))return send(res,409,{error:'The last issued number cannot be lower than an advisory ID already allocated in Threavise.'});
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{lastIssuedNumberByYear:{}};
    db.criticalAdvisorySettings.lastIssuedNumberByYear=db.criticalAdvisorySettings.lastIssuedNumberByYear||{};
    db.criticalAdvisorySettings.lastIssuedNumberByYear[year]=value;saveDb();
    return send(res,200,{ok:true,year,lastIssuedNumber:value,nextAdvisoryId:prefix+String(value+1).padStart(3,'0')});
  }
  if(u.pathname==='/api/critical-advisory-subscriptions'&&req.method==='GET'){
    if(!Array.isArray(db.criticalAdvisorySubscriptions)){db.criticalAdvisorySubscriptions=DEFAULT_SUBSCRIPTIONS.map(item=>({...item}));saveDb();}
    const existing=new Set(db.criticalAdvisorySubscriptions.map(item=>item.id));
    for(const item of DEFAULT_SUBSCRIPTIONS)if(!existing.has(item.id))db.criticalAdvisorySubscriptions.push({...item});
    return send(res,200,{items:db.criticalAdvisorySubscriptions});
  }
  if(u.pathname==='/api/critical-advisory-subscriptions'&&req.method==='PUT'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req);
    if(!Array.isArray(payload.items)||payload.items.length!==DEFAULT_SUBSCRIPTIONS.length)return send(res,400,{error:'All six playbook source subscriptions must be provided.'});
    const ids=new Set(DEFAULT_SUBSCRIPTIONS.map(item=>item.id));
    if(new Set(payload.items.map(item=>item.id)).size!==DEFAULT_SUBSCRIPTIONS.length||payload.items.some(item=>!ids.has(item.id)||typeof item.enabled!=='boolean'))return send(res,400,{error:'Invalid source subscription entry.'});
    db.criticalAdvisorySubscriptions=DEFAULT_SUBSCRIPTIONS.map(def=>{
      const item=payload.items.find(value=>value.id===def.id);
      return {...def,owner:text(item.owner).slice(0,200),notes:text(item.notes).slice(0,1000),enabled:item.enabled};
    });
    saveDb();
    return send(res,200,{ok:true,items:db.criticalAdvisorySubscriptions});
  }
  if (u.pathname === '/api/critical-advisories' && req.method === 'GET') {
    const items = (db.criticalAdvisories || []).filter(item => visibleToUser(item,a.user,isCrossTeamUser,userTeamSet)).map(item=>({...item,assignedToName:users.find(person=>person.id===item.assignedTo)?.displayName||users.find(person=>person.id===item.assignedTo)?.username||''}));
    return send(res,200,{items,criticalThreshold:CRITICAL_CVSS});
  }

  if (u.pathname === '/api/critical-advisories/discover' && req.method === 'POST') {
    if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
    const timeZone = process.env.CRITICAL_ADVISORY_TIME_ZONE || 'Asia/Kolkata';
    const result=discoverCriticalCases({db,crypto,user:a.user,timeZone});
    if (result.created||result.updated) saveDb();
    return send(res,200,{ok:true,...result});
  }

  if (u.pathname === '/api/critical-advisories' && req.method === 'POST') {
    if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
    const payload=await body(req);
    const teamId=text(payload.teamId);
    if (teamId && !teams.some(team => String(team.id) === teamId)) return send(res,400,{error:'Selected team does not exist.'});
    if (payload.assignedTo && !users.some(person=>person.id===String(payload.assignedTo)&&person.active!==false)) return send(res,400,{error:'Selected SPOC is not an active user.'});
    const advisory={
      cve:payload.cve,component:payload.component,title:payload.title,cvss:payload.cvss,epss:payload.epss,
      kev:payload.kev===true,vendorExploited:payload.vendorExploited===true,publicExploit:payload.publicExploit===true,
      deployment:payload.deployment,onPremComponentType:payload.onPremComponentType,publishedAt:payload.publishedAt,reportedAt:payload.reportedAt
    };
    try {
      const result=createCriticalCase({advisory,db,user:a.user,crypto,timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'});
      if (!result.created) return send(res,409,{error:'A critical advisory case already exists for this CVE.',item:result.item});
      const item=result.item;
      if (teamId) { item.teamId=teamId; item.teamIds=[...new Set([...(item.teamIds||[]),teamId])]; }
      if (payload.assignedTo) item.assignedTo=text(payload.assignedTo);
      if (payload.onPremComponentType && ['bundled','customer-managed','unknown'].includes(payload.onPremComponentType)) item.onPremComponentType=payload.onPremComponentType;
      if (payload.deployment && ['Cloud','On-premise','Both','Unknown'].includes(payload.deployment)) {
        item.deployment=payload.deployment;
        if (payload.deployment==='Cloud'||payload.deployment==='Both') item.cloudStatus='Under Investigation';
        if (payload.deployment==='On-premise'||payload.deployment==='Both') item.onPremStatus='Under Investigation';
      }
      if (payload.onPremComponentType && ['bundled','customer-managed'].includes(payload.onPremComponentType)) item.onPremComponentType=payload.onPremComponentType;
      if (payload.internalNotes) item.internalNotes=text(payload.internalNotes).slice(0,10000);
      saveDb();
      return send(res,201,{ok:true,item});
    } catch(error) { return send(res,400,{error:error.message}); }
  }


  const actionMatch=u.pathname.match(/^\/api\/critical-advisories\/([^/]+)\/(.+)$/);
  if(actionMatch){
   const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(actionMatch[1]));
   if(!item)return send(res,404,{error:'Critical advisory case not found.'});
   if(!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet))return send(res,403,{error:'You do not have access to this critical advisory case.'});
   const action=actionMatch[2];
   if(req.method==='PUT'&&action==='approver-assignments'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req),assignments=payload.assignments||{},roles=[...ADVISORY_REVIEWERS,...EMAIL_REVIEWERS,...CASE_OPERATORS];
    for(const role of roles){const id=text(assignments[role]);if(id&&!users.some(user=>user.id===id&&user.active!==false))return send(res,400,{error:'An assigned reviewer is not an active user.'})}
    const nextAssignments=Object.fromEntries(roles.filter(role=>text(assignments[role])).map(role=>[role,text(assignments[role])]));
    if(!distinctEmailApprovers(nextAssignments))return send(res,400,{error:'The four On-premise approval roles must be assigned to four different active users.'});
    for(const role of roles)if((item.approvalAssignments||{})[role]!==nextAssignments[role]){if(item.publication?.approvals)delete item.publication.approvals[role];if(item.onPremEmail?.approvals)delete item.onPremEmail.approvals[role];}
    item.approvalAssignments=nextAssignments;
    item.updatedAt=new Date().toISOString();item.events.unshift({id:crypto.randomUUID(),type:'Approver assignments updated',message:'Approval owners were assigned.',createdAt:item.updatedAt,actor:a.user.displayName||a.user.username||'Admin'});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='advisory-draft'){
    if(!requireRole(a,res,['admin','analyst']))return true;
    const payload=await body(req),status=text(payload.status);
    if(!PUBLICATION_STATUSES.includes(status))return send(res,400,{error:'Select a valid public advisory status.'});
    if(status==='Under Investigation'&&!['Confirmed used','Affected'].includes(item.impactStatus))return send(res,409,{error:'Engineering must confirm component usage before drafting an Under Investigation advisory.'});
    if(status==='Affected'&&!['Affected','Confirmed used'].includes(item.impactStatus))return send(res,409,{error:'Confirm affected status with Engineering first.'});
    if(status==='Not Affected'&&!['Not Affected','Not used'].includes(item.impactStatus))return send(res,409,{error:'Record Engineering’s Not Affected / Not used assessment first.'});
    if(status==='Resolved (Cloud)'&&!cloudFixMilestoneComplete(item))return send(res,409,{error:'Verify the Cloud fixed version and complete the SaaS fix milestone first.'});
    if(['Fix Available (On-premise)','Customer action required (On-premise)'].includes(status)&&!item.onPremEmail?.sentAt)return send(res,409,{error:'The on-premise customer email must be approved and marked as sent first.'});
    if(status==='Fix Available (On-premise)'&&item.onPremComponentType==='customer-managed')return send(res,409,{error:'Use Customer action required (On-premise) for a customer-managed component.'});
    if(status==='Customer action required (On-premise)'&&item.onPremComponentType!=='customer-managed')return send(res,409,{error:'Use Fix Available (On-premise) for a bundled component.'});
    if(!item.publicAdvisoryId){try{item.publicAdvisoryId=nextPublicAdvisoryId(db,new Date(),process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata');}catch(error){return send(res,409,{error:error.message});}}
    try{item.publication=makeAdvisoryDraft(item,status,payload,new Date().toISOString());item.publication.draftedBy=a.user.displayName||a.user.username||a.user.id;item.publication.approvals={};item.publication.published=false;item.publication.publishedAt=null;item.updatedAt=new Date().toISOString();item.events.unshift({id:crypto.randomUUID(),type:'Advisory draft created',message:'Public advisory draft created: '+status,createdAt:item.updatedAt,actor:item.publication.draftedBy});saveDb();return send(res,200,{ok:true,item})}catch(error){return send(res,400,{error:error.message})}
   }
   if(req.method==='POST'&&action==='escalate'){
    if(!requireRole(a,res,['admin','analyst']))return true;
    const assignedId=item.approvalAssignments?.engineeringSPOCHead;
    const engineer=users.find(user=>String(user.id)===String(assignedId)&&user.active!==false);
    if(!engineer||!text(engineer.email))return send(res,409,{error:'Assign an active Engineering SPOC head with a valid email address before escalating.'});
    if(typeof smtpIsConfigured!=='function'||!smtpIsConfigured())return send(res,503,{error:'SMTP is not configured. Configure application email before sending an Engineering escalation.'});
    const payload=await body(req),reason=text(payload.reason)||'Engineering impact assessment requires escalation or an updated ETA.';
    const subject='Critical advisory escalation: '+item.cve+' · '+item.component;
    const message=['Hello '+(engineer.displayName||engineer.username||'Engineering SPOC head')+',','', 'The following critical advisory requires Engineering attention.','', 'CVE: '+item.cve,'Component: '+(item.component||'Not specified'),'CVSS: '+item.cvss,'Exploitability: '+(item.highExploitability?'High':'Standard'),'T0: '+item.t0At,'Critical Clock start: '+item.clockStartAt,'Engineering ETA: '+(item.engineeringEta||'Not recorded'),'Reason: '+reason,'', 'Please review the impact assessment and update the Engineering ETA and findings in Threavise.'].join('\\n');
    try{
      await sendApplicationEmail(engineer.email,subject,message);
      item.escalationStatus='Escalated';item.escalatedAt=new Date().toISOString();item.escalatedTo=engineer.email;item.escalationReason=reason;
      item.updatedAt=item.escalatedAt;item.events.unshift({id:crypto.randomUUID(),type:'Engineering escalation sent',message:'Escalation email sent to the assigned Engineering SPOC head.',createdAt:item.updatedAt,actor:a.user.displayName||a.user.username||a.user.id});saveDb();
      return send(res,200,{ok:true,item});
    }catch(error){return send(res,502,{error:'Engineering escalation email failed: '+String(error.message||error).slice(0,300)});}
   }
   if(req.method==='POST'&&action==='onprem-email/draft'){
    if(!['admin','superadmin'].includes(a.user.role)&&item.approvalAssignments?.onPremSender!==a.user.id)return send(res,403,{error:'Only the assigned On-prem team / Tech Support drafter, Admin or Super Admin can create this email.'});
    if(!['On-premise','Both'].includes(item.deployment))return send(res,409,{error:'This case does not include an On-premise deployment.'});
    const payload=await body(req),fixed=text(payload.fixedVersion||item.fixedVersionOnPrem),downloadLink=text(payload.downloadLink);
    if(!fixed)return send(res,400,{error:'A tested fixed On-premise version is required.'});
    if(!['bundled','customer-managed'].includes(item.onPremComponentType))return send(res,409,{error:'Confirm whether the On-premise component is bundled or customer-managed first.'});
    const requiredMilestone=item.onPremComponentType==='customer-managed'?'customer-managed-compatibility':'onprem-patch-ready';
    if(!(item.milestones||[]).some(step=>step.id===requiredMilestone&&step.status==='Completed'))return send(res,409,{error:'Complete the On-premise patch / compatibility milestone before drafting customer communication.'});
    if(!downloadLink)return send(res,400,{error:'The On-premise download link is required.'});
    if(!item.publicAdvisoryId){try{item.publicAdvisoryId=nextPublicAdvisoryId(db,new Date(),process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata');}catch(error){return send(res,409,{error:error.message});}}
    const productNames=[...new Set((item.products||[]).map(product=>text(product.product)).filter(Boolean))];const productLabel=productNames.join(', ')||'the affected product';
    const upgrade=text(payload.upgradeSteps)||('1. Upgrade '+(item.component||'the affected component')+' to tested version '+fixed+'.\n2. Apply the compatible product release ('+productLabel+') as instructed by the product team.\n3. '+(text(payload.restartVerification)||'Restart services and verify the deployment.'));
    const emailBody=['Dear Customer,','', 'A critical vulnerability, '+item.cve+' (CVSS '+item.cvss+'), has been reported in '+(item.component||'a component')+', which is used by '+productLabel+' versions '+(text(payload.affectedVersions||item.affectedVersions)||'under investigation')+'.','','What this means for you',text(payload.impactSummary)||'The affected component may impact the security of the identified On-premise deployment.','','What you need to do',upgrade,'','Download: '+downloadLink,'','Until you upgrade',text(payload.workaround||item.workaround)||'Restrict access to the affected service to trusted networks.','','Cloud deployments do not require customer action once the service-side fix is verified.','Full advisory: '+text(payload.advisoryUrl||item.publicAdvisoryId),'Questions: '+(text(process.env.PUBLIC_ADVISORY_CONTACT)||'your configured support contact')+'.','','Regards,','Security Advisory Team'].join('\n');
    item.fixedVersionOnPrem=fixed;item.onPremEmail={subject:'Security Advisory '+item.publicAdvisoryId+': action required for '+productLabel,to:'On-premise customer security and admin contacts (Bcc)',from:'security-advisories@42gears.com',body:emailBody,affectedVersions:text(payload.affectedVersions||item.affectedVersions),downloadLink,upgradeSteps:upgrade,impactSummary:text(payload.impactSummary),workaround:text(payload.workaround||item.workaround),draftedAt:new Date().toISOString(),draftedBy:a.user.displayName||a.user.username||a.user.id,approvals:{},sentAt:null,sentBy:''};item.updatedAt=new Date().toISOString();item.events.unshift({id:crypto.randomUUID(),type:'On-premise email drafted',message:'On-premise customer email draft created.',createdAt:item.updatedAt,actor:item.onPremEmail.draftedBy});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='onprem-email/art-check'){
    if(!requireRole(a,res,['admin','analyst']))return true;
    if(!item.onPremEmail)return send(res,409,{error:'Create the customer email draft first.'});
    item.onPremEmail.artCheckedAt=new Date().toISOString();item.onPremEmail.artCheckedBy=a.user.displayName||a.user.username||a.user.id;item.updatedAt=item.onPremEmail.artCheckedAt;item.events.unshift({id:crypto.randomUUID(),type:'ART email review completed',message:'ART checked the On-premise customer email draft.',createdAt:item.updatedAt,actor:item.onPremEmail.artCheckedBy});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='approvals'){
    const payload=await body(req),type=text(payload.documentType),role=text(payload.reviewerRole),decision=text(payload.decision),roles=type==='advisory'?ADVISORY_REVIEWERS:type==='onprem-email'?EMAIL_REVIEWERS:null;
    if(!roles||!roles.includes(role))return send(res,400,{error:'Invalid document type or reviewer role.'});
    if(!['Approved','Rejected'].includes(decision))return send(res,400,{error:'Decision must be Approved or Rejected.'});
    const doc=type==='advisory'?item.publication:item.onPremEmail;if(!doc)return send(res,409,{error:'Create the document draft first.'});
    const assigned=item.approvalAssignments?.[role];if(!assigned)return send(res,409,{error:'An Admin must assign this reviewer before approval can be recorded.'});
    if(String(assigned)!==String(a.user.id))return send(res,403,{error:'Only the assigned reviewer can record this approval.'});
    if(!priorApprovalsComplete(item,type,role))return send(res,409,{error:'On-premise approvals must be completed in order: Engineering SPOC head, Product head, Marketing, then Legal.'});
    if(type==='advisory'&&role==='marketing'&&decision==='Approved'&&!approvalIsApproved(item,'advisory','productOwner'))return send(res,409,{error:'Product Owner must approve the advisory facts before Marketing approval.'});
    doc.approvals=doc.approvals||{};doc.approvals[role]={decision,comments:text(payload.comments).slice(0,2000),reviewedAt:new Date().toISOString(),reviewedBy:a.user.displayName||a.user.username||a.user.id,userId:a.user.id};item.updatedAt=doc.approvals[role].reviewedAt;item.events.unshift({id:crypto.randomUUID(),type:'Approval '+decision,message:type+' · '+role+' · '+decision,createdAt:item.updatedAt,actor:doc.approvals[role].reviewedBy});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='advisory/publish'){
    if(!['admin','analyst','superadmin'].includes(a.user.role)&&item.approvalAssignments?.marketing!==a.user.id)return send(res,403,{error:'Only Marketing after approval, Admin or Analyst can publish this advisory.'});
    if(!item.publication)return send(res,409,{error:'Create the advisory draft first.'});
    if(item.publication.status==='Under Investigation'&&item.impactStatus!=='Confirmed used')return send(res,409,{error:'Engineering must confirm that the component is used by the application before an Under Investigation advisory can be published.'});
    if(!allApprovalsApproved(item,'advisory'))return send(res,409,{error:'Product Owner and Marketing approvals are required before publication.'});
    item.publication.published=true;item.publication.publishedAt=new Date().toISOString();item.publication.updatedOn=playbookDate(item.publication.publishedAt,item.clockTimeZone);item.status=item.publication.status;
    const scope=item.publication.deploymentScope||item.deployment;
    if(item.publication.status==='Under Investigation'||item.publication.status==='Affected'||item.publication.status==='Not Affected'){
      if(['Cloud','Both'].includes(scope))item.cloudStatus=item.publication.status;
      if(['On-premise','Both'].includes(scope))item.onPremStatus=item.publication.status;
    }
    if(item.publication.status==='Resolved (Cloud)')item.cloudStatus='Resolved (Cloud)';
    if(['Fix Available (On-premise)','Customer action required (On-premise)'].includes(item.publication.status))item.onPremStatus=item.publication.status;
    item.updatedAt=item.publication.publishedAt;item.events.unshift({id:crypto.randomUUID(),type:'Advisory published',message:item.publication.status+' · '+item.publicAdvisoryId,createdAt:item.updatedAt,actor:a.user.displayName||a.user.username||a.user.id});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='onprem-email/send'){
    return send(res,410,{error:'Automated customer email delivery is disabled. Copy the approved draft and send it through your approved customer communication channel, then record the manual send.'});
    /*
    if(!['admin','superadmin'].includes(a.user.role)&&item.approvalAssignments?.onPremSender!==a.user.id)return send(res,403,{error:'Only the assigned On-prem team / Tech Support sender, Admin or Super Admin can send this email.'});
    if(!item.onPremEmail)return send(res,409,{error:'Create the customer email draft first.'});
    if(!onPremEmailReadyToSend(item))return send(res,409,{error:'ART must complete the email review and four distinct assigned reviewers (Engineering SPOC head, Product head, Marketing and Legal) must approve the customer email.'});
    if(item.onPremEmail.sentAt)return send(res,409,{error:'This customer email has already been sent.'});
    if(typeof smtpIsConfigured!=='function'||!smtpIsConfigured())return send(res,503,{error:'SMTP is not configured. You can copy the approved draft and record manual sending instead.'});
    const payload=await body(req),bcc=[...new Set((Array.isArray(payload.bccRecipients)?payload.bccRecipients:String(payload.bccRecipients||'').split(/[;,\\n]+/)).map(value=>text(value).toLowerCase()).filter(Boolean))];
    if(!bcc.length)return send(res,400,{error:'Add at least one on-premise customer email address in Bcc.'});
    if(bcc.length>500||bcc.some(email=>!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)))return send(res,400,{error:'Check the Bcc addresses. Maximum 500 valid email addresses are allowed.'});
    try{
      await sendApplicationEmail('security-advisories@42gears.com',item.onPremEmail.subject,item.onPremEmail.body,{bcc,from:'security-advisories@42gears.com'});
      item.onPremEmail.sentAt=new Date().toISOString();item.onPremEmail.sentBy=a.user.displayName||a.user.username||a.user.id;item.onPremEmail.bccCount=bcc.length;item.onPremStatus=item.onPremComponentType==='customer-managed'?'Customer action required (On-premise)':'Fix Available (On-premise)';item.updatedAt=item.onPremEmail.sentAt;item.events.unshift({id:crypto.randomUUID(),type:'On-premise email sent',message:'Customer email sent via configured SMTP to '+bcc.length+' Bcc recipient(s).',createdAt:item.updatedAt,actor:item.onPremEmail.sentBy});saveDb();return send(res,200,{ok:true,item});
    }catch(error){return send(res,502,{error:'Customer email delivery failed: '+String(error.message||error).slice(0,300)});}
   }
   */
   if(req.method==='POST'&&action==='onprem-email/mark-sent'){
    if(!['admin','superadmin'].includes(a.user.role)&&item.approvalAssignments?.onPremSender!==a.user.id)return send(res,403,{error:'Only the assigned On-prem team / Tech Support sender, Admin or Super Admin can record manual delivery.'});
    if(!item.onPremEmail)return send(res,409,{error:'Create the customer email draft first.'});
    if(!onPremEmailReadyToSend(item))return send(res,409,{error:'ART must complete the email review and four distinct assigned reviewers (Engineering SPOC head, Product head, Marketing and Legal) must approve the customer email.'});
    const payload=await body(req);if(payload.confirmSent!==true)return send(res,400,{error:'Confirm that the customer email was sent.'});
    item.onPremEmail.sentAt=new Date().toISOString();item.onPremEmail.sentBy=a.user.displayName||a.user.username||a.user.id;item.onPremStatus=item.onPremComponentType==='customer-managed'?'Customer action required (On-premise)':'Fix Available (On-premise)';item.updatedAt=item.onPremEmail.sentAt;item.events.unshift({id:crypto.randomUUID(),type:'On-premise email sent',message:'Customer communication recorded as sent.',createdAt:item.updatedAt,actor:item.onPremEmail.sentBy});saveDb();return send(res,200,{ok:true,item});
   }
  }

  const match=u.pathname.match(/^\/api\/critical-advisories\/([^/]+)(?:\/milestones\/([^/]+)\/complete)?$/);
  if (match) {
    const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(match[1]));
    if (!item) return send(res,404,{error:'Critical advisory case not found.'});
    if (!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet)) return send(res,403,{error:'You do not have access to this critical advisory case.'});
    if (req.method==='PUT' && !match[2]) {
      if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
      const payload=await body(req);
      const allowedFields=['status','impactStatus','teamId','assignedTo','engineeringAssessment','engineeringEta','affectedVersions','reachable','patchPath','workaround','fixedVersionCloud','fixedVersionOnPrem','internalNotes','cloudStatus','onPremStatus','deployment','onPremComponentType','warRoomStatus'];
      const updates={};
      for (const key of allowedFields) if (payload[key]!==undefined) {
        const value=payload[key];
        if (key==='status' && !ALLOWED_STATUSES.includes(String(value))) return send(res,400,{error:'Invalid critical advisory status.'});
        if (key==='status' && value==='Under Investigation' && item.impactStatus!=='Confirmed used') return send(res,409,{error:'Engineering must confirm component usage before the case can move to Under Investigation.'});
        if (key==='impactStatus' && value==='More time required' && !(payload.engineeringEta||item.engineeringEta)) return send(res,400,{error:'A committed Engineering ETA is required when more time is requested.'});
        if (key==='impactStatus' && value==='Confirmed used' && !text(payload.engineeringAssessment||item.engineeringAssessment)) return send(res,400,{error:'Record Engineering assessment evidence before confirming component usage.'});
        if (key==='status' && ['Fix Available (On-premise)','Customer action required (On-premise)'].includes(String(value)) && !item.onPremEmail?.sentAt) return send(res,409,{error:'The approved On-premise customer email must be sent before setting the final customer-facing status.'});
        if (key==='cloudStatus' && !['Not in scope','Under Investigation','Affected','Mitigated','Resolved (Cloud)'].includes(String(value))) return send(res,400,{error:'Invalid Cloud status.'});
        if (key==='cloudStatus' && value==='Resolved (Cloud)' && !cloudFixMilestoneComplete(item)) return send(res,409,{error:'Complete the SaaS fix verification milestone before marking Cloud resolved.'});
        if (key==='onPremStatus' && !['Not in scope','Under Investigation','Affected','Fix Available (On-premise)','Customer action required (On-premise)'].includes(String(value))) return send(res,400,{error:'Invalid On-premise status.'});
        if (key==='onPremStatus' && ['Fix Available (On-premise)','Customer action required (On-premise)'].includes(String(value)) && !item.onPremEmail?.sentAt) return send(res,409,{error:'The approved On-premise customer email must be sent before setting the final customer-facing status.'});
        if (key==='teamId' && value && !teams.some(team=>String(team.id)===String(value))) return send(res,400,{error:'Selected team does not exist.'});
        if (key==='assignedTo' && value && !users.some(person=>person.id===String(value)&&person.active!==false)) return send(res,400,{error:'Selected SPOC is not an active user.'});
        if (key==='deployment' && !['Cloud','On-premise','Both','Unknown'].includes(String(value))) return send(res,400,{error:'Invalid deployment scope.'});
        if (key==='onPremComponentType' && !['bundled','customer-managed','unknown'].includes(String(value))) return send(res,400,{error:'On-premise component type must be bundled, customer-managed or not determined.'});
        if (key==='warRoomStatus' && !['Not required','Pending impact assessment','Required','Started','Closed'].includes(String(value))) return send(res,400,{error:'Invalid internal war room status.'});
        if (key==='warRoomStatus' && value==='Not required' && item.highExploitability && item.impactStatus!=='Not used') return send(res,409,{error:'A high-exploitability case requires an internal war room unless Engineering confirms the component is not used.'});
        updates[key]=typeof value==='string'?value.slice(0,key==='internalNotes'?10000:4000):value;
      }
      const nextItem={...item,...updates};
      if (payload.deployment!==undefined || payload.onPremComponentType!==undefined) {
        const regenerated=buildMilestones(nextItem.clockStartAt,nextItem.deployment==='Cloud'||nextItem.deployment==='Both',{deployment:nextItem.deployment,highExploitability:nextItem.highExploitability,onPremComponentType:nextItem.onPremComponentType,timeZone:nextItem.clockTimeZone});
        const prior=new Map((item.milestones||[]).map(step=>[step.id,step]));
        nextItem.milestones=regenerated.map(step=>prior.has(step.id)?{...step,...prior.get(step.id)}:step);
      }
      if (nextItem.status==='Under Investigation' && !['Confirmed used','Affected'].includes(nextItem.impactStatus)) return send(res,409,{error:'Confirm component usage before moving the advisory to Under Investigation.'});
      if (nextItem.status==='Affected' && !(nextItem.milestones||[]).some(step=>step.id==='under-investigation'&&step.status==='Completed')) return send(res,409,{error:'Complete the Under Investigation milestone before publishing Affected status.'});
      if (nextItem.status==='Not Affected' && !['Not Affected','Not used'].includes(nextItem.impactStatus)) return send(res,409,{error:'Record Engineering’s Not Affected / Not used assessment before updating this status.'});
      if (nextItem.status==='Resolved (Cloud)' && !cloudFixMilestoneComplete(nextItem)) return send(res,409,{error:'Complete the SaaS fix verification milestone before marking Cloud resolved.'});
      if (nextItem.status==='Not Applicable' && nextItem.impactStatus!=='Not used') return send(res,409,{error:'Mark the component as Not used before closing the case as Not Applicable.'});
      if (nextItem.impactStatus==='Not used') nextItem.warRoomStatus='Not required';
      if (nextItem.status==='Closed') {
        if (!['Not required','Closed'].includes(nextItem.warRoomStatus||'Not required')) return send(res,409,{error:'Close the internal war room before closing the critical advisory case.'});
        const cloudDone=['Not in scope','Resolved (Cloud)'].includes(nextItem.cloudStatus);
        const onPremDone=['Not in scope','Fix Available (On-premise)','Customer action required (On-premise)'].includes(nextItem.onPremStatus);
        const cloudMilestonesDone=(nextItem.milestones||[]).filter(step=>step.deployment==='Cloud').every(step=>step.status==='Completed'||step.status==='Not applicable');
        if (!(nextItem.impactStatus==='Not used') && (!cloudDone||!onPremDone||!cloudMilestonesDone)) return send(res,409,{error:'Complete the in-scope Cloud and On-premise response steps before closing this case.'});
      }
      Object.assign(item,updates);
      if (nextItem.warRoomStatus!==item.warRoomStatus) item.warRoomStatus=nextItem.warRoomStatus;
      if (nextItem.milestones!==item.milestones) item.milestones=nextItem.milestones;
      if (payload.teamId!==undefined) item.teamIds=[...new Set([...(item.teamIds||[]).filter(id=>id!==item.teamId),text(item.teamId)].filter(Boolean))];
      const now=new Date().toISOString();
      item.updatedAt=now;
      item.events=Array.isArray(item.events)?item.events:[];
      item.events.unshift({id:crypto.randomUUID(),type:'Updated',message:text(payload.eventMessage)||'Case details updated.',createdAt:now,actor:a.user.displayName||a.user.username||'User'});
      saveDb();
      return send(res,200,{ok:true,item});
    }
    if (req.method==='POST' && match[2]) {
      if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
      const milestone=item.milestones?.find(row=>row.id===decodeURIComponent(match[2]));
      if (!milestone) return send(res,404,{error:'Milestone not found.'});
      if (milestone.status!=='Completed') {
        if (milestone.id==='under-investigation' && !['Confirmed used','Affected'].includes(item.impactStatus)) return send(res,409,{error:'Engineering must confirm that the component is used before the Under Investigation advisory milestone can be completed.'});
        if (milestone.id==='impact-status' && !(item.milestones||[]).some(step=>step.id==='under-investigation'&&step.status==='Completed')) return send(res,409,{error:'Complete the Under Investigation milestone before updating the impact status.'});
        if (milestone.id==='low-exploitability-fix' && !text(item.patchPath||item.fixedVersionCloud||item.fixedVersionOnPrem)) return send(res,409,{error:'Record the fix path or fixed version before completing the low-exploitability fix milestone.'});
        if (milestone.id==='classify-onprem-component' && !['bundled','customer-managed'].includes(item.onPremComponentType)) return send(res,409,{error:'Select whether the component is bundled or customer-managed before completing classification.'});
        if (milestone.id==='customer-managed-compatibility' && !text(item.fixedVersionOnPrem)) return send(res,409,{error:'Record the supported and tested customer-managed version before completing compatibility validation.'});
        if (milestone.id==='onprem-patch-ready' && !text(item.fixedVersionOnPrem)) return send(res,409,{error:'Record the patched On-premise build version before completing this milestone.'});
        if (milestone.id==='saas-mitigation' && !['Mitigated','Resolved (Cloud)'].includes(item.cloudStatus)) return send(res,409,{error:'Record a live Cloud mitigation before completing this milestone.'});
        if (milestone.id==='saas-fix' && !(item.milestones||[]).some(step=>step.id==='saas-mitigation'&&step.status==='Completed')) return send(res,409,{error:'Confirm SaaS mitigation before completing the SaaS fix milestone.'});
        if (milestone.id==='saas-fix' && !text(item.fixedVersionCloud)) return send(res,409,{error:'Enter the fixed Cloud version before completing this milestone.'});
        const payload=await body(req);
        milestone.status='Completed';
        milestone.completedAt=new Date().toISOString();
        milestone.completedBy=a.user.displayName||a.user.username||a.user.id;
        milestone.notes=text(payload.notes).slice(0,2000);
        if(milestone.id.startsWith('kev-weekly-recheck')){const nextDue=nextMondayAtNine(milestone.completedAt,item.clockTimeZone||'Asia/Kolkata');item.milestones.push({...milestone,id:'kev-weekly-recheck-'+nextDue.slice(0,10),dueAt:nextDue,status:'Pending',completedAt:null,completedBy:'',notes:''});}
        item.updatedAt=milestone.completedAt;
        item.events=Array.isArray(item.events)?item.events:[];
        item.events.unshift({id:crypto.randomUUID(),type:'Milestone completed',message:milestone.label,createdAt:milestone.completedAt,actor:milestone.completedBy});
        saveDb();
      }
      return send(res,200,{ok:true,item});
    }
  }
  return false;
}

module.exports = {
  CRITICAL_CVSS, MILESTONES, DEFAULT_SUBSCRIPTIONS, normalizeClockStart, resolveT0, buildMilestones, nextMondayAtNine, nextPublicAdvisoryId,
  normalizeEpss, exploitabilitySignals, inventoryMatches, createCriticalCase, discoverCriticalCases, refreshCriticalCase, makeAdvisoryDraft, approvalIsApproved, allApprovalsApproved, priorApprovalsComplete, distinctEmailApprovers, onPremEmailReadyToSend, cloudFixMilestoneComplete, handleCriticalAdvisoryRoutes
};
