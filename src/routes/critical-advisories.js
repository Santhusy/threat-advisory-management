'use strict';

const { impactIdentityKeys } = require('../services/impact-scanner');
const { normalizeCriticalProducts, upsertCriticalProduct, buildOnPremEmailDraft, buildOnPremCommunicationDraft, ensureOnPremCommunicationPlaybook, updateManualCommunicationStep, buildPublicAdvisoryStage, updateManualCommunication } = require('../services/critical-advisory-workflow');

const CRITICAL_CVSS = 0; // Advisory eligibility is determined by matching SaaS / On-premise inventory, not CVSS.
const PUBLICATION_STATUSES = ['Under Investigation','Affected','Not Affected','Resolved (SaaS)','Resolved (Cloud)','Fix Available (On-premise)','Customer action required (On-premise)'];
const ADVISORY_REVIEWERS = ['productOwner','marketing'];
const EMAIL_REVIEWERS = ['engineeringSPOCHead','productHead','marketing','legal'];
const CASE_OPERATORS = ['onPremSender'];

const REVIEWER_LABELS = {productOwner:'Product Owner',marketing:'Marketing',engineeringSPOCHead:'Engineering SPOC head',productHead:'Product head',legal:'Legal',onPremSender:'On-prem team / Tech Support'};
const ALLOWED_STATUSES = [
  'Open', 'Impact assessment required', 'Under Investigation', 'Affected',
  'Not Affected', 'Resolved', 'Resolved (SaaS)', 'Resolved (Cloud)', 'Partially Affected', 'Partially Resolved', 'Fix Available (On-premise)',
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
function severityFromCvss(score,fallback='') {
  if(score===null||score===undefined||!Number.isFinite(Number(score)))return text(fallback)||'Unrated';
  const value=Number(score);
  if(value>=9)return 'Critical';
  if(value>=7)return 'High';
  if(value>=4)return 'Medium';
  if(value>0)return 'Low';
  return 'None';
}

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
    label:item.id==='start-response'&&!options.highExploitability?'Start standard response (P2 priority)':item.label,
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
    if(options.onPremComponentType==='customer-managed')base.push({id:'customer-managed-compatibility',deployment:'On-premise',label:'Confirm supported and tested customer-managed component version',owner:'Engineering SPOC',dueAt:new Date(start+3*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
    else if(options.onPremComponentType==='bundled')base.push({id:'onprem-patch-ready',deployment:'On-premise',label:'Prepare and verify patched On-premise build',owner:'Engineering / On-prem team',dueAt:new Date(start+7*24*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
    else base.push({id:'classify-onprem-component',deployment:'On-premise',label:'Confirm whether the On-premise component is bundled or customer-managed',owner:'Engineering SPOC',dueAt:new Date(start+3*60*60*1000).toISOString(),status:'Pending',completedAt:null,completedBy:'',notes:''});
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

function inventoryDeploymentScopes(item, source='inventory') {
  const raw=text(item.deployment || item.deploymentType || item.scope || item.environment);
  const value=normalized(raw);
  if(['saas','cloud','cloud hosted','software as a service'].includes(value))return ['SaaS'];
  if(['on premise','onpremise','on prem','onprem','on premises'].includes(value))return ['On-premise'];
  if(value==='both')return ['SaaS','On-premise'];
  // The dedicated On-prem inventory collection is itself an explicit On-premise declaration.
  if(source==='onPremInventory'&&!raw)return ['On-premise'];
  return [];
}

function inventoryOwnersForScope(item, scope) {
  const teamId=text(scope==='SaaS'?(item.saasTeamId||item.teamId):(item.onPremTeamId||item.teamId));
  const spocId=text(scope==='SaaS'?(item.saasSpocId||item.spocId):(item.onPremSpocId||item.spocId));
  return {teamId,spocId};
}
function inventoryMatches(db, advisory) {
  const advisoryRecord={...advisory,component:advisory.component||advisory.packageName||advisory.product||advisory.vendorProduct};
  const advisoryKeys=new Set(impactIdentityKeys(advisoryRecord,normalized));
  if(!advisoryKeys.size)return [];
  const inventory = [
    ...(db.inventory || []).map(item=>({item,source:'inventory'})),
    ...(db.onPremInventory || []).map(item=>({item,source:'onPremInventory'}))
  ];
  const matches=[];
  for(const {item,source} of inventory){
    const inventoryKeys=impactIdentityKeys(item,normalized,true);
    if(!inventoryKeys.some(key=>advisoryKeys.has(key)))continue;
    for(const scope of inventoryDeploymentScopes(item,source)){
      const owner=inventoryOwnersForScope(item,scope);
      if(!owner.teamId)continue;
      matches.push({...item,...owner,criticalDeploymentScopes:[scope],criticalSource:source});
    }
  }
  return matches;
}

function eligibleInventoryTeamIds(db={}) {
  const ids=new Set();
  for(const [items,source] of [[db.inventory||[],'inventory'],[db.onPremInventory||[],'onPremInventory']]){
    for(const item of items)for(const scope of inventoryDeploymentScopes(item,source)){
      const owner=inventoryOwnersForScope(item,scope);
      if(owner.teamId)ids.add(owner.teamId);
    }
  }
  return ids;
}

function nextPublicAdvisoryId(db,date=new Date(),timeZone='Asia/Kolkata') {
 const year=localParts(date,timeZone).year,prefix=(text(process.env.PUBLIC_ADVISORY_ID_PREFIX)||'42G')+'-'+year+'-';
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
  const existing = (db.criticalAdvisories || []).find(item => text(item.cve).toUpperCase() === cve);
  if (existing) return { item:existing, created:false };
  const signals = exploitabilitySignals(advisory);
  const matches = inventoryMatches(db, advisory);
  if(!matches.length)return {item:null,created:false,unmatched:true};
  const t0 = resolveT0({
    publishedAt:advisory.publishedDate || advisory.publishedAt || advisory.datePublished,
    firstSeenAt:advisory.firstSeenAt || advisory.ingestedAt || advisory.createdAt,
    reportedAt:advisory.reportedAt,
    now, timeZone
  });
  const teamIds = [...new Set(matches.map(item => text(item.teamId)).filter(Boolean))];
  const productEntries = matches.flatMap(item => (item.criticalDeploymentScopes||[]).map(deployment=>({inventoryItemId:item.id||'',product:item.product||'',component:item.component||advisory.component||'',version:item.version||'',deployment,teamId:item.teamId||'',spocId:item.spocId||'',impactStatus:'Suspected',assessmentStatus:'Pending',assessmentNotes:'',assessmentEvidence:'',assessedBy:'',assessedAt:'',source:'inventory'})));
  const hasSaasInventory=productEntries.some(entry=>entry.deployment==='SaaS');
  const hasOnPremInventory=productEntries.some(entry=>entry.deployment==='On-premise');
  const derivedDeployment=hasSaasInventory&&hasOnPremInventory?'Both':hasSaasInventory?'SaaS':hasOnPremInventory?'On-premise':'Unknown';
  const deploymentTracks=[...new Map(productEntries.map(row=>[row.deployment+'::'+row.teamId,{deployment:row.deployment,teamId:row.teamId,assignedTo:row.spocId||'',inventoryItemIds:[],products:[],impactStatus:'Suspected',assessmentStatus:'Pending',status:'Under Investigation',affectedVersions:'',fixedVersion:'',workaround:'',engineeringAssessment:'',engineeringEta:'',updatedAt:now}])).values()].map(track=>{
    const rows=productEntries.filter(row=>row.deployment===track.deployment&&String(row.teamId)===String(track.teamId));
    track.inventoryItemIds=rows.map(row=>row.inventoryItemId).filter(Boolean);
    track.products=rows.map(row=>({...row}));
    track.affectedVersions=[...new Set(rows.map(row=>text(row.version)).filter(Boolean))].join(', ');
    track.id=track.deployment+'::'+track.teamId;
    return track;
  });
  const onPremComponentType=['bundled','customer-managed'].includes(advisory.onPremComponentType)?advisory.onPremComponentType:'unknown';
  const item = {
    id:crypto.randomUUID(),
    cve,
    advisoryId:text(advisory.id || advisory.advisoryId || cve),
    publicAdvisoryId:(()=>{const year=localParts(new Date(now),timeZone).year;const sequence=db.criticalAdvisorySettings?.lastIssuedNumberByYear;if(!sequence||!Object.prototype.hasOwnProperty.call(sequence,year))return '';return nextPublicAdvisoryId(db,new Date(now),timeZone);})(),
    title:text(advisory.title || advisory.description || advisory.shortDescription || cve),
    component:text(advisory.component || advisory.packageName || advisory.product || ''),
    vendor:text(advisory.vendor || ''),
    cvss,
    severity:severityFromCvss(cvss,advisory.severity),
    reportedSeverity:text(advisory.severity||severityFromCvss(cvss,advisory.severity)),
    epss:signals.epss,
    kev:signals.kev,
    vendorExploited:signals.vendorExploited,
    publicExploit:signals.publicExploit,
    highExploitability:signals.high,
    exploitabilityReason:[signals.kev?'CISA KEV':null,signals.epss!==null&&signals.epss>=0.1?'EPSS ≥ 10%':null,signals.vendorExploited?'Vendor-confirmed exploitation':null,signals.publicExploit?'Public exploit available':null].filter(Boolean),
    reportedAt:text(advisory.reportedAt||advisory.publishedDate||advisory.publishedAt||advisory.datePublished||t0.t0At),
    publishedDate:text(advisory.publishedDate||advisory.publishedAt||advisory.datePublished||''),
    t0At:t0.t0At,
    clockStartAt:t0.clockStartAt,
    clockTimeZone:timeZone,
    status:matches.length?'Impact assessment required':'Impact assessment required',
    impactStatus:matches.length?'Suspected':'Unknown',
    responsePath:signals.high?(matches.length?'Full critical response':'High exploitability - impact unclear'):'Standard response (P2 priority)',

    deployment:derivedDeployment,
    teamIds,
    teamId:teamIds.length===1?teamIds[0]:'',
    assignedTo:matches.find(match=>match.spocId)?.spocId || '',
    products:productEntries,
    deploymentTracks,
    milestones:buildMilestones(t0.clockStartAt,hasSaasInventory,{highExploitability:signals.high,deployment:derivedDeployment,onPremComponentType,timeZone}),
    cloudStatus:derivedDeployment==='SaaS'||derivedDeployment==='Cloud'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    saasStatus:derivedDeployment==='SaaS'||derivedDeployment==='Cloud'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    onPremStatus:derivedDeployment==='On-premise'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    onPremComponentType, approvalAssignments:{}, publication:null, onPremEmail:null,
    engineeringAssessment:'',
    engineeringEta:'',

    affectedVersions:'',
    reachable:'',
    patchPath:'',
    workaround:'',
    fixedVersionCloud:'',
    fixedVersionOnPrem:'',
    internalNotes:'',

    events:[{id:crypto.randomUUID(),type:'Created',message:'Critical advisory case created.',createdAt:now,actor:user.displayName||user.username||'System'}],
    createdAt:now,
    updatedAt:now,
    createdBy:user.id || ''
  };
  syncParentStatus(item);
  item.playbookAdvisoryDraft=buildPublicAdvisoryStage({item,tracks:item.deploymentTracks||[],now,timeZone,contact:process.env.PUBLIC_ADVISORY_CONTACT||'security-advisories@42gears.com'});
  item.playbookAdvisoryDraft.draftedBy=user.displayName||user.username||'System';
  item.publicationStage=item.playbookAdvisoryDraft.status;
  db.criticalAdvisories = Array.isArray(db.criticalAdvisories) ? db.criticalAdvisories : [];
  db.criticalAdvisories.unshift(item);
  return { item, created:true };
}

function refreshCriticalCase(existing,advisory,{db,crypto,timeZone='Asia/Kolkata',now=new Date().toISOString()}={}) {
  let changed=false;
  const signals=exploitabilitySignals(advisory);
  if(advisory.severity!==undefined&&advisory.severity!==null&&text(advisory.severity)){existing.reportedSeverity=text(advisory.severity);changed=true;}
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
  const matches=inventoryMatches(db,advisory);
  existing.products=Array.isArray(existing.products)?existing.products:[];
  const eligibleIds=eligibleInventoryItemIds(db),previousProductCount=existing.products.length;
  existing.products=existing.products.filter(row=>row.source==='manual'||!row.inventoryItemId||eligibleIds.has(String(row.inventoryItemId)));
  if(existing.products.length!==previousProductCount)changed=true;
  const known=new Set(existing.products.map(row=>String(row.inventoryItemId||'')+':'+(row.deployment==='Cloud'?'SaaS':row.deployment||'')));
  for(const match of matches){
    for(const scope of match.criticalDeploymentScopes||[]){
      const id=String(match.id||''),key=id+':'+scope;
      const current=existing.products.find(row=>String(row.inventoryItemId||'')===id&&(row.deployment==='Cloud'?'SaaS':row.deployment)===scope);
      if(current){
        const nextTeam=String(match.teamId||''),nextSpoc=String(match.spocId||'');
        if(String(current.teamId||'')!==nextTeam||String(current.spocId||'')!==nextSpoc){
          current.teamId=nextTeam;current.spocId=nextSpoc;changed=true;
        }
        current.product=match.product||current.product||'';
        current.component=match.component||current.component||advisory.component||'';
        current.version=match.version||current.version||'';
        known.add(key);
        continue;
      }
      if(known.has(key))continue;
      const product={inventoryItemId:id,product:match.product||'',component:match.component||advisory.component||'',version:match.version||'',deployment:scope,teamId:String(match.teamId||''),spocId:match.spocId||'',impactStatus:'Suspected',assessmentStatus:'Pending',assessmentNotes:'',assessmentEvidence:'',assessedBy:'',assessedAt:'',source:'inventory'};
      existing.products.push(product);
      existing.teamIds=[...new Set([...(existing.teamIds||[]),String(match.teamId||'')].filter(Boolean))];
      if(!existing.teamId)existing.teamId=String(match.teamId||'');
      if(match.spocId&&!existing.assignedTo)existing.assignedTo=match.spocId;
      known.add(key);changed=true;
    }
  }
  const deploymentSet=new Set(existing.products.map(product=>product.deployment==='Cloud'?'SaaS':product.deployment).filter(value=>value==='SaaS'||value==='On-premise'));
  const inferredDeployment=deploymentSet.size===2?'Both':deploymentSet.size===1?[...deploymentSet][0]:'Unknown';
  if(inferredDeployment!=='Unknown'&&inferredDeployment!==previousDeployment){
    existing.deployment=previousDeployment==='Unknown'||previousDeployment===inferredDeployment||inferredDeployment==='Both'?inferredDeployment:previousDeployment;
    if(existing.deployment!==previousDeployment){
      if(['SaaS','Both'].includes(existing.deployment)&&(!existing.saasStatus||existing.saasStatus==='Not in scope'))existing.saasStatus='Under Investigation';
      if(['On-premise','Both'].includes(existing.deployment)&&(!existing.onPremStatus||existing.onPremStatus==='Not in scope'))existing.onPremStatus='Under Investigation';
      changed=true;
    }
  }
  existing.deploymentTracks=Array.isArray(existing.deploymentTracks)?existing.deploymentTracks:[];
  const ownershipGroups=new Map();
  for(const row of existing.products){
    const scope=row.deployment==='Cloud'?'SaaS':row.deployment;
    if(!['SaaS','On-premise'].includes(scope)||!row.teamId)continue;
    const key=scope+'::'+String(row.teamId);
    if(!ownershipGroups.has(key))ownershipGroups.set(key,{scope,teamId:String(row.teamId),rows:[]});
    ownershipGroups.get(key).rows.push(row);
  }
  // Drop obsolete inventory-owned tracks when a component's team or SPOC changes.
  // Each current team/deployment ownership group gets its own assessment record.
  existing.deploymentTracks=existing.deploymentTracks.filter(row=>{
    const scope=row.deployment==='Cloud'?'SaaS':row.deployment;
    if(row.teamId)return ownershipGroups.has(scope+'::'+String(row.teamId))||(row.products||[]).some(product=>product.source==='manual');
    return (row.products||[]).some(product=>product.source==='manual');
  });
  for(const [key,group] of ownershipGroups){
    let track=existing.deploymentTracks.find(row=>(row.id===key)||(row.deployment===group.scope&&String(row.teamId||'')===group.teamId));
    if(!track){
      track={id:key,deployment:group.scope,teamId:group.teamId,assignedTo:group.rows.find(row=>row.spocId)?.spocId||'',inventoryItemIds:[],products:[],impactStatus:'Suspected',assessmentStatus:'Pending',status:'Under Investigation',affectedVersions:'',fixedVersion:'',workaround:'',engineeringAssessment:'',engineeringEta:'',updatedAt:now};
      existing.deploymentTracks.push(track);changed=true;
    }
    track.id=key;track.deployment=group.scope;track.teamId=group.teamId;
    track.inventoryItemIds=[...new Set([...(track.inventoryItemIds||[]),...group.rows.map(row=>row.inventoryItemId).filter(Boolean)])];
    const trackProductIds=new Set((track.products||[]).map(row=>String(row.inventoryItemId||'')+':'+(row.deployment||group.scope)));
    track.products=[...(track.products||[]),...group.rows.filter(row=>!trackProductIds.has(String(row.inventoryItemId||'')+':'+group.scope)).map(row=>({...row,deployment:group.scope}))];
    const inventorySpoc=group.rows.find(row=>row.spocId)?.spocId||'';
    if(String(track.assignedTo||'')!==String(inventorySpoc)){track.assignedTo=inventorySpoc;changed=true;}
    const manualTrackProducts=(track.products||[]).filter(row=>row.source==='manual');
    track.products=[...group.rows.map(row=>({...row,deployment:group.scope})),...manualTrackProducts];
    track.affectedVersions=[...new Set(group.rows.map(row=>text(row.version)).filter(Boolean))].join(', ')||track.affectedVersions||'';
  }
  existing.teamIds=[...new Set(existing.products.map(row=>String(row.teamId||'')).filter(Boolean))];
  existing.teamId=existing.teamIds.length===1?existing.teamIds[0]:'';
  const currentSpocs=[...new Set(existing.products.map(row=>String(row.spocId||'')).filter(Boolean))];
  existing.assignedTo=currentSpocs[0]||'';
  if((existing.deployment||'Unknown')!==previousDeployment)changed=true;
  if(!wasHigh&&nowHigh){existing.responsePath=matches.length||existing.products?.length?'Full critical response':'High exploitability - impact unclear';changed=true;}
  // Reconcile TAT milestones when feed intelligence changes exploitability or inventory scope,
  // preserving completion history for milestones that remain applicable.
  const milestoneTimeZone=existing.clockTimeZone||timeZone||'Asia/Kolkata';
  const milestoneStart=existing.clockStartAt||normalizeClockStart(existing.t0At||existing.createdAt||now,milestoneTimeZone);
  existing.clockStartAt=milestoneStart;existing.clockTimeZone=milestoneTimeZone;
  const nextMilestones=buildMilestones(milestoneStart,existing.deploymentTracks.some(track=>track.deployment==='SaaS'),{highExploitability:nowHigh,deployment:existing.deployment,onPremComponentType:existing.onPremComponentType||'unknown',timeZone:milestoneTimeZone});
  const previousMilestones=Array.isArray(existing.milestones)?existing.milestones:[];
  const previousMilestoneMap=new Map(previousMilestones.map(step=>[step.id,step]));
  const nextMilestoneIds=new Set(nextMilestones.map(step=>step.id));
  const reconciledMilestones=nextMilestones.map(step=>{
    const previous=previousMilestoneMap.get(step.id);
    const previousStatus=previous?.status;
    return previous?{...step,status:previousStatus==='Not applicable'&&step.status!=='Not applicable'?step.status:(previousStatus||step.status),completedAt:previous.completedAt||null,completedBy:previous.completedBy||'',notes:previous.notes||''}:step;
  });
  for(const previous of previousMilestones){
    if(nextMilestoneIds.has(previous.id))continue;
    reconciledMilestones.push({...previous,status:previous.status==='Completed'?'Completed':'Not applicable',notes:previous.notes||'No longer applicable after threat intelligence or inventory scope refresh.'});
  }
  if(JSON.stringify(previousMilestones)!==JSON.stringify(reconciledMilestones)){existing.milestones=reconciledMilestones;changed=true;}
  if(!existing.publicAdvisoryId){
    const year=localParts(new Date(now),timeZone).year;
    const sequence=db.criticalAdvisorySettings?.lastIssuedNumberByYear;
    if(sequence&&Object.prototype.hasOwnProperty.call(sequence,year)){
      existing.publicAdvisoryId=nextPublicAdvisoryId(db,new Date(now),timeZone);
      changed=true;
    }
  }
  if(!existing.playbookAdvisoryDraft){
    existing.playbookAdvisoryDraft=buildPublicAdvisoryStage({item:existing,tracks:existing.deploymentTracks||[],now,timeZone,contact:process.env.PUBLIC_ADVISORY_CONTACT||'security-advisories@42gears.com'});
    existing.playbookAdvisoryDraft.draftedBy='System';
    existing.publicationStage=existing.playbookAdvisoryDraft.status;
    changed=true;
  }
  if(changed){existing.updatedAt=now;existing.events=existing.events||[];existing.events.unshift({id:crypto.randomUUID(),type:'Feed intelligence refreshed',message:'EPSS, KEV, exploitability or inventory matching was refreshed from threat feed data.',createdAt:now,actor:'System'});}
  return changed;
}

function discoverCriticalCases({ db, crypto, user={id:'system',displayName:'System'}, timeZone='Asia/Kolkata' }) {
  const candidates=(db.advisories||[]).filter(row=>text(row.cve||row.advisoryId||row.id));
  let created=0,existing=0,updated=0,unmatched=0;
  const ids=[];
  for(const advisory of candidates){
    const cve=text(advisory.cve||advisory.advisoryId||advisory.id).toUpperCase();
    const prior=(db.criticalAdvisories||[]).find(item=>text(item.cve).toUpperCase()===cve);
    // Eligibility is inventory-driven: only explicit SaaS / On-premise / Both inventory matches enter this module.
    // CVSS does not gate inclusion. Previously created cases remain tracked for audit continuity.
    if(!prior&&!inventoryMatches(db,advisory).length){unmatched++;continue;}
    const result=createCriticalCase({advisory,db,user,crypto,timeZone});
    if(result.created){created++;ids.push(result.item.id);}
    else {existing++;if(refreshCriticalCase(prior,advisory,{db,crypto,timeZone})){updated++;ids.push(prior.id);}}
  }
  const candidateCves=new Set(candidates.map(row=>text(row.cve||row.advisoryId||row.id).toUpperCase()));
  for(const item of db.criticalAdvisories||[]){
    if(candidateCves.has(text(item.cve).toUpperCase()))continue;
    if(refreshCriticalCase(item,{cve:item.cve,component:item.component,cvss:item.cvss,epss:item.epss,kev:item.kev,vendorExploited:item.vendorExploited,publicExploit:item.publicExploit},{db,crypto,timeZone})){
      updated++;ids.push(item.id);
    }
  }
  return {created,existing,updated,unmatched,scanned:candidates.length,ids};
}

function eligibleInventoryItemIds(db={}) {
  const ids=new Set();
  for(const item of db.inventory||[])if(item.id&&text(item.teamId)&&inventoryDeploymentScopes(item,'inventory').length)ids.add(String(item.id));
  for(const item of db.onPremInventory||[])if(item.id&&text(item.teamId)&&inventoryDeploymentScopes(item,'onPremInventory').length)ids.add(String(item.id));
  return ids;
}
function isCriticalRiskEligible(item,settings={cvssThreshold:9,severity:'Critical'}) {
  const score=numberOrNull(item?.cvss);
  const threshold=Number(settings?.cvssThreshold??9);
  const requiredSeverity=normalized(settings?.severity||'Critical');
  const reportedSeverity=normalized(item?.reportedSeverity||item?.severity);
  return score!==null&&Number.isFinite(threshold)&&score>=threshold&&reportedSeverity===requiredSeverity;
}
function isEligibleCriticalCase(item,db={}) {
  const eligibleIds=eligibleInventoryItemIds(db);
  return (item.products||[]).some(row=>row.source!=='manual'&&row.inventoryItemId&&eligibleIds.has(String(row.inventoryItemId)));
}
function criticalAdvisorySourceUrl(item,advisories=[]) {
  const cve=text(item?.cve||item?.advisoryId).toUpperCase();
  const source=(advisories||[]).find(row=>text(row?.cve||row?.advisoryId||row?.id).toUpperCase()===cve);
  const references=[...(Array.isArray(item?.references)?item.references:[]),...(Array.isArray(source?.references)?source.references:[])];
  const candidates=[item?.url,item?.sourceUrl,item?.advisoryUrl,item?.referenceUrl,source?.url,source?.sourceUrl,source?.advisoryUrl,source?.referenceUrl,...references.map(reference=>typeof reference==='string'?reference:reference?.url)];
  const sourceUrl=candidates.find(value=>{if(typeof value!=='string')return false;try{const parsed=new URL(value);return parsed.protocol==='https:'||parsed.protocol==='http:';}catch{return false;}});
  if(sourceUrl)return sourceUrl;
  return /^CVE-\d{4}-\d{4,}$/.test(cve)?'https://www.cve.org/CVERecord?id='+encodeURIComponent(cve):'';
}
function criticalAdvisoryTeamEntitled(teamId,teams=[]) {
  return teams.some(team=>String(team.id||'')===String(teamId||'')&&team.criticalAdvisoryAccess===true);
}
function trackOwnershipMutation(payload={},track={}) {
  if(payload.teamId!==undefined&&String(payload.teamId)!==String(track.teamId||''))return 'team';
  if(payload.assignedTo!==undefined&&String(payload.assignedTo)!==String(track.assignedTo||''))return 'spoc';
  return '';
}
function visibleToUser(item, user, isCrossTeamUser, userTeamSet, teams=[], db={}) {
  if (isCrossTeamUser(user)) return true;
  const eligibleItems=eligibleInventoryItemIds(db);
  const allowed=new Set([...userTeamSet(user)].map(String).filter(teamId=>criticalAdvisoryTeamEntitled(teamId,teams)));
  return (item.products||[]).some(row=>row.source!=='manual'&&row.inventoryItemId&&allowed.has(String(row.teamId||''))&&eligibleItems.has(String(row.inventoryItemId)));
}


function publicProductLine(item,scope){const rows=(item.products||[]).filter(p=>scope==='Both'||!scope||p.deployment===scope).map(p=>[p.product,p.version,p.deployment].filter(Boolean).join(' '));return rows.length?[...new Set(rows)].join('; '):[item.affectedVersions,scope||item.deployment].filter(Boolean).join(' ')}
function playbookDate(value,timeZone='Asia/Kolkata'){const d=new Date(value);if(Number.isNaN(d.getTime()))return '';const parts=new Intl.DateTimeFormat('en-US',{timeZone,month:'2-digit',day:'2-digit',year:'numeric'}).formatToParts(d);const values=Object.fromEntries(parts.filter(part=>part.type!=='literal').map(part=>[part.type,part.value]));return values.month+'/'+values.day+'/'+values.year}
function makeAdvisoryDraft(item,status,payload,now){
 if(!PUBLICATION_STATUSES.includes(status))throw new Error('Select a valid public advisory status.');
 const requestedScope=payload.deploymentScope==='SaaS'?'SaaS':payload.deploymentScope;
 const scope=['SaaS','Cloud','On-premise','Both'].includes(requestedScope)?requestedScope:item.deployment;
 const scopedVersions=[...new Set((item.products||[]).filter(p=>scope==='Both'||!scope||p.deployment===scope).map(p=>text(p.version)).filter(Boolean))].join(', ');
 const product=publicProductLine(item,scope)||'Product under investigation',versions=text(payload.affectedProductsVersions||scopedVersions||item.affectedVersions)||'Under investigation';
 const saasTrack=(item.deploymentTracks||[]).find(track=>track.deployment==='SaaS'),onPremTrack=(item.deploymentTracks||[]).find(track=>track.deployment==='On-premise');
 const fixedVersion=text(payload.fixedVersion||(['Resolved (Cloud)','Resolved (SaaS)'].includes(status)?(saasTrack?.fixedVersion||item.fixedVersionCloud):(onPremTrack?.fixedVersion||item.fixedVersionOnPrem)));
 const explanations={
 'Under Investigation':'A vulnerability has been reported in '+(item.component||'a component')+'. The product team is investigating whether '+product+' is affected. We will update this page once the impact is confirmed.',
 'Affected':(item.component||'The component')+' version '+versions+' used in '+product+' is affected. '+text(payload.impactSummary||'The impact is being assessed by the product and engineering teams.'),
 'Not Affected':'The investigation has confirmed that '+product+' is not affected by this vulnerability.',
 'Resolved (SaaS)':(item.component||'The affected component')+' has been fixed in the SaaS deployment. No customer action is required.',
 'Resolved (Cloud)':(item.component||'The affected component')+' has been fixed in the SaaS deployment. No customer action is required.',
 'Fix Available (On-premise)':(item.component||'The affected component')+' in '+product+' versions '+versions+' is affected. A fixed version is available. Customers have been sent upgrade instructions by email.',
 'Customer action required (On-premise)':'The customer-managed component requires customer action. Please follow the upgrade instructions sent to on-premise customers.'
 };
 return {advisoryId:item.publicAdvisoryId,cve:item.cve,deploymentScope:scope,saasStatus:saasTrack?.status||item.saasStatus||'Not in scope',onPremStatus:onPremTrack?.status||item.onPremStatus||'Not in scope',saasFixedVersion:saasTrack?.fixedVersion||item.fixedVersionCloud||'',onPremFixedVersion:onPremTrack?.fixedVersion||item.fixedVersionOnPrem||'',shortenedDescription:text(payload.shortenedDescription)||((item.component||'Component')+': '+text(payload.flawType||'security vulnerability')),status,severity:String(item.cvss)+' - Critical',products:text(payload.products)||product,issueDate:item.publication?.issueDate||playbookDate(item.t0At||item.createdAt||now,item.clockTimeZone),updatedOn:playbookDate(now,item.clockTimeZone),explanation:text(payload.explanation)||explanations[status],affectedProductsVersions:versions,fixedVersion,customerAction:text(payload.customerAction)||(status==='Resolved (Cloud)'?'None. No customer action required.':status==='Under Investigation'?'None at this time':status==='Not Affected'?'None.':status==='Affected'?'No customer action required at this time.':status==='Fix Available (On-premise)'?'Upgrade to '+fixedVersion+' as per the customer email sent.':'Upgrade the customer-managed component to '+fixedVersion+' as per the customer email sent.'),workaround:text(payload.workaround??item.workaround)||'None',reference:text(payload.reference)||'https://www.cve.org/CVERecord?id='+encodeURIComponent(item.cve)+' ; https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(item.cve),contact:text(process.env.PUBLIC_ADVISORY_CONTACT)||'Configured security advisory contact',draftedAt:now,draftedBy:''};
}
function cloudFixMilestoneComplete(item){return Boolean(text(item.fixedVersionCloud))}
function syncParentStatus(item){
 const tracks=item.deploymentTracks||[];if(!tracks.length)return;
 const states=tracks.map(track=>track.status||'Under Investigation');
 if(states.every(status=>['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(status)))item.status=states.every(status=>status==='Not Affected')?'Not Affected':states.every(status=>['Resolved','Resolved (Cloud)','Resolved (SaaS)'].includes(status))?'Resolved':'Partially Resolved';
 else if(states.some(status=>['Affected','Fix Available (On-premise)','Fix available','Fix in progress','Mitigation in progress'].includes(status))&&states.some(status=>['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(status)))item.status='Partially Affected';
 else if(states.some(status=>['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(status)))item.status='Partially Resolved';
 else if(states.some(status=>['Affected','Fix Available (On-premise)','Fix available','Fix in progress','Mitigation in progress'].includes(status)))item.status='Affected';else item.status='Under Investigation';
 const aggregateScope=scope=>{const values=tracks.filter(track=>track.deployment===scope).map(track=>track.status||'Under Investigation');if(!values.length)return 'Not in scope';if(values.every(value=>value===values[0]))return values[0];if(values.some(value=>['Affected','Fix Available (On-premise)','Fix available','Fix in progress','Mitigation in progress'].includes(value)))return 'Affected';if(values.every(value=>['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(value)))return values.every(value=>value==='Not Affected')?'Not Affected':'Resolved';return 'Under Investigation';};
 if(tracks.some(track=>track.deployment==='SaaS'))item.saasStatus=aggregateScope('SaaS');
 if(tracks.some(track=>track.deployment==='On-premise'))item.onPremStatus=aggregateScope('On-premise');
}
function approvalIsApproved(item,type,role){const a=type==='advisory'?item.publication?.approvals:item.onPremEmail?.approvals;return a?.[role]?.decision==='Approved'}
function allApprovalsApproved(item,type){const roles=type==='advisory'?ADVISORY_REVIEWERS:EMAIL_REVIEWERS;return roles.every(role=>approvalIsApproved(item,type,role))}
function priorApprovalsComplete(item,type,role){if(type!=='onprem-email')return true;const index=EMAIL_REVIEWERS.indexOf(role);return index<=0||EMAIL_REVIEWERS.slice(0,index).every(previous=>approvalIsApproved(item,type,previous))}
function distinctEmailApprovers(assignments={}){const ids=EMAIL_REVIEWERS.map(role=>text(assignments[role])).filter(Boolean);return new Set(ids).size===ids.length}
function onPremEmailReadyToSend(item){return Boolean(item.onPremEmail?.artCheckedAt)&&distinctEmailApprovers(item.approvalAssignments)&&allApprovalsApproved(item,'onprem-email')}

async function handleCriticalAdvisoryRoutes({ req,res,u,a,body,send,requireRole,db,teams,crypto,saveDb,isCrossTeamUser,userTeamSet, users=[],sendApplicationEmail,smtpIsConfigured }) {
  // Normalize a trailing slash so reverse proxies cannot turn the collection route into a false 404.
  const pathname=String(u.pathname||'/').replace(/\/+$/, '')||'/';
  const criticalPath=pathname.startsWith('/api/critical-advisories')||pathname.startsWith('/api/critical-advisory-settings')||pathname.startsWith('/api/critical-advisory-risk-prioritization')||pathname.startsWith('/api/critical-advisory-products');
  const adminAccess=isCrossTeamUser(a.user);
  const userHasCriticalAccess=[...userTeamSet(a.user)].some(teamId=>criticalAdvisoryTeamEntitled(teamId,teams));
  if(criticalPath&&!adminAccess&&!userHasCriticalAccess)return send(res,403,{error:'Your team has not been granted Critical Advisory Management access. Contact an administrator.'});

  if(pathname==='/api/critical-advisory-products'&&req.method==='GET'){
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{};
    const products=normalizeCriticalProducts(db.criticalAdvisorySettings.products||[]);
    return send(res,200,{products:products.filter(row=>row.active)});
  }
  if(pathname==='/api/critical-advisory-products'&&req.method==='POST'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req),now=new Date().toISOString();
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{};
    try{
      const result=upsertCriticalProduct(db.criticalAdvisorySettings.products||[],payload,{now,crypto});
      db.criticalAdvisorySettings.products=result.products;
      db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];
      db.auditLog.unshift({id:crypto.randomUUID(),type:'Critical advisory product '+(result.created?'created':'updated'),actor:a.user.displayName||a.user.username||a.user.id,createdAt:now,details:{productId:result.item.id,productName:result.item.name}});
      saveDb();return send(res,result.created?201:200,{ok:true,item:result.item,products:result.products.filter(row=>row.active)});
    }catch(error){return send(res,400,{error:error.message})}
  }
  const criticalProductMatch=pathname.match(/^\/api\/critical-advisory-products\/([^/]+)$/);
  if(criticalProductMatch&&req.method==='PUT'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req),now=new Date().toISOString(),id=decodeURIComponent(criticalProductMatch[1]);
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{};
    try{
      const result=upsertCriticalProduct(db.criticalAdvisorySettings.products||[],payload,{id,now,crypto});
      db.criticalAdvisorySettings.products=result.products;
      db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];db.auditLog.unshift({id:crypto.randomUUID(),type:'Critical advisory product updated',actor:a.user.displayName||a.user.username||a.user.id,createdAt:now,details:{productId:result.item.id,productName:result.item.name}});
      saveDb();return send(res,200,{ok:true,item:result.item,products:result.products.filter(row=>row.active)});
    }catch(error){return send(res, error.message==='Product not found.'?404:400,{error:error.message})}
  }
  if(criticalProductMatch&&req.method==='DELETE'){
    if(!requireRole(a,res,['admin']))return true;
    const id=decodeURIComponent(criticalProductMatch[1]),rows=normalizeCriticalProducts(db.criticalAdvisorySettings?.products||[]),item=rows.find(row=>row.id===id);
    if(!item)return send(res,404,{error:'Product not found.'});
    item.active=false;item.updatedAt=new Date().toISOString();
    db.criticalAdvisorySettings.products=rows;db.auditLog=Array.isArray(db.auditLog)?db.auditLog:[];db.auditLog.unshift({id:crypto.randomUUID(),type:'Critical advisory product deactivated',actor:a.user.displayName||a.user.username||a.user.id,createdAt:item.updatedAt,details:{productId:item.id,productName:item.name}});saveDb();
    return send(res,200,{ok:true,item});
  }

  const workflowAction=pathname.match(/^\/api\/critical-advisories\/([^/]+)\/workflow\/(stage|email-draft|communication|public-draft|milestone)$/);
  if(workflowAction){
    const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(workflowAction[1]));
    if(!item)return send(res,404,{error:'Critical advisory case not found.'});
    if(!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet,teams,db))return send(res,403,{error:'You do not have access to this critical advisory case.'});
    if(!requireRole(a,res,['admin','analyst']))return true;
    if(workflowAction[2]==='stage'&&req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
    if(workflowAction[2]==='milestone'&&req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
    if(workflowAction[2]==='communication'&&req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
    if(workflowAction[2]==='public-draft'&&req.method!=='PUT')return send(res,405,{error:'Method not allowed.'});
    if(workflowAction[2]==='email-draft'&&!['POST','PUT'].includes(req.method))return send(res,405,{error:'Method not allowed.'});
    const payload=await body(req),actor=a.user.displayName||a.user.username||a.user.id,now=new Date().toISOString();
    const scope=String(payload.deployment||'');
    const teamId=String(payload.teamId||'');
    const track=(item.deploymentTracks||[]).find(row=>row.deployment===scope&&(!teamId||String(row.teamId||'')===teamId));
    if(!track)return send(res,404,{error:'The requested deployment track was not found.'});
    if(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(track.teamId||'')))return send(res,403,{error:'You can only update deployment tracks assigned to your team.'});
    try{
      if(workflowAction[2]==='milestone'){
        const milestoneId=text(payload.milestoneId);
        const milestone=(item.milestones||[]).find(row=>row.id===milestoneId);
        if(!milestone)return send(res,404,{error:'TAT milestone not found.'});
        if(milestone.deployment==='Cloud'&&track.deployment!=='SaaS')return send(res,403,{error:'This milestone belongs to the SaaS deployment track.'});
        if(milestone.deployment==='On-premise'&&track.deployment!=='On-premise')return send(res,403,{error:'This milestone belongs to the On-premises deployment track.'});
        const status=text(payload.status);
        if(!['Pending','Completed','Blocked','Not applicable'].includes(status))return send(res,400,{error:'Milestone status must be Pending, Completed, Blocked or Not applicable.'});
        if(status==='Completed'){milestone.completedAt=now;milestone.completedBy=actor;}else{milestone.completedAt=null;milestone.completedBy='';}
        milestone.status=status;milestone.notes=text(payload.notes).slice(0,2000);
        item.events.unshift({id:crypto.randomUUID(),type:'TAT milestone updated',message:milestone.label+' · '+status,teamId:track.teamId,createdAt:now,actor});
      }else if(workflowAction[2]==='public-draft'){
        if(!item.playbookAdvisoryDraft)return send(res,409,{error:'Generate an advisory stage draft before editing it.'});
        const fields={shortenedDescription:250,explanation:5000,affectedProductsVersions:1500,fixedVersion:500,customerAction:1500,workaround:1500,reference:1000,issueDate:40,updatedOn:40};
        for(const [key,max] of Object.entries(fields))if(payload[key]!==undefined)item.playbookAdvisoryDraft[key]=String(payload[key]).trim().slice(0,max);
        item.playbookAdvisoryDraft.updatedAt=now;item.playbookAdvisoryDraft.updatedBy=actor;
        item.events.unshift({id:crypto.randomUUID(),type:'Public advisory draft edited',message:'Public advisory draft content edited and saved.',teamId:track.teamId,createdAt:now,actor});
      }else if(workflowAction[2]==='stage'){
        const stage=String(payload.status||'');
        const allowed=['Under Investigation','Affected','Not Affected','Resolved (Cloud)','Fix Available (On-premise)','Resolved'];
        if(!allowed.includes(stage))return send(res,400,{error:'Select a valid advisory lifecycle stage.'});
        if(stage==='Resolved (Cloud)'&&track.deployment!=='SaaS')return send(res,409,{error:'Cloud resolution applies only to the SaaS track.'});
        if(stage==='Fix Available (On-premise)'&&track.deployment!=='On-premise')return send(res,409,{error:'On-premises fix availability applies only to the On-premises track.'});
        if(stage==='Resolved (Cloud)'&&!String(payload.fixedVersion||track.fixedVersion||'').trim())return send(res,409,{error:'Record the verified SaaS fixed version first.'});
        if(stage==='Fix Available (On-premise)'&&!String(payload.fixedVersion||track.fixedVersion||'').trim())return send(res,409,{error:'Record the tested On-premises fixed version first.'});
        if(stage==='Resolved'&&track.impactStatus==='Affected'&&!String(payload.fixedVersion||track.fixedVersion||'').trim())return send(res,409,{error:'Record the verified fixed version before resolving an affected deployment.'});
        track.status=stage;track.impactStatus=stage==='Not Affected'?'Not Affected':stage==='Resolved'?'Resolved':stage==='Affected'?'Affected':track.impactStatus;
        if(payload.fixedVersion!==undefined)track.fixedVersion=String(payload.fixedVersion).slice(0,200);
        if(payload.fixedComponentVersion!==undefined)track.fixedComponentVersion=String(payload.fixedComponentVersion).slice(0,200);
        if(payload.affectedVersions!==undefined)track.affectedVersions=String(payload.affectedVersions).slice(0,1000);
        if(payload.workaround!==undefined)track.workaround=String(payload.workaround).slice(0,2000);
        if(payload.validationEvidence!==undefined)track.validationEvidence=String(payload.validationEvidence).trim().slice(0,4000);
        if(payload.downloadLink!==undefined)track.downloadLink=String(payload.downloadLink).trim().slice(0,1000);
        track.updatedAt=now;item.publicationStage=stage;
        item.events.unshift({id:crypto.randomUUID(),type:'Advisory lifecycle updated',message:scope+' · '+stage,teamId:track.teamId,createdAt:now,actor});
      }else if(workflowAction[2]==='email-draft'&&req.method==='PUT'){
        if(track.deployment!=='On-premise')return send(res,409,{error:'Customer email drafts are not available for SaaS.'});
        const stepId=text(payload.stepId)||'fix-availability';
        const playbook=ensureOnPremCommunicationPlaybook(track,now);
        const step=(playbook.steps||[]).find(row=>row.id===stepId);
        if(!step||!step.draft)return send(res,409,{error:'Generate the selected customer email draft first.'});
        const subject=String(payload.subject||'').trim(),draftBody=String(payload.body||'').trim();
        if(!subject||!draftBody)return send(res,400,{error:'Email subject and body are required.'});
        step.draft.subject=subject.slice(0,300);
        step.draft.body=draftBody.slice(0,16000);
        step.updatedAt=now;step.updatedBy=actor;step.status=step.status==='Completed'?'Completed':'Draft Ready';
        playbook.updatedAt=now;
        if(stepId==='fix-availability')track.communicationDraft={...step.draft,status:step.status,draftedAt:step.draftedAt,draftedBy:step.draftedBy};
        item.events.unshift({id:crypto.randomUUID(),type:'On-premise email draft edited',message:step.label+' draft edited and saved.',teamId:track.teamId,createdAt:now,actor});
      }else if(workflowAction[2]==='email-draft'){
        if(req.method!=='POST')return send(res,405,{error:'Method not allowed.'});
        if(track.deployment!=='On-premise')return send(res,409,{error:'Customer email drafts are not generated for SaaS.'});
        const products=normalizeCriticalProducts(db.criticalAdvisorySettings?.products||[]).filter(row=>row.active);
        const productName=String(payload.productName||'').trim();
        if(!productName)return send(res,400,{error:'Select a product from Critical Advisory Product Management.'});
        if(!products.some(row=>row.name.toLowerCase()===productName.toLowerCase()))return send(res,400,{error:'Select a product from Critical Advisory Product Management.'});
        const legacySingleDraft=!text(payload.stepId);
        const stepId=text(payload.stepId)||'fix-availability';
        if(legacySingleDraft){
          const draft=buildOnPremEmailDraft({item,track,payload:{...payload,productName},now,advisoryContact:process.env.PUBLIC_ADVISORY_CONTACT||'security-advisories@42gears.com'});
          draft.draftedBy=actor;if(draft.playbookSteps?.[0])draft.playbookSteps[0].completedBy=actor;track.communicationDraft=draft;track.communicationStatus='Draft Prepared';
          ensureOnPremCommunicationPlaybook(track,now);
          item.events.unshift({id:crypto.randomUUID(),type:'On-premise customer email draft generated',message:'Legacy single email draft prepared. No email was sent.',teamId:track.teamId,createdAt:now,actor});
        }else{
          const playbook=ensureOnPremCommunicationPlaybook(track,now);
          const step=(playbook.steps||[]).find(row=>row.id===stepId);
          if(!step)return send(res,400,{error:'Select a valid customer communication step.'});
          if(payload.fixedVersion!==undefined)track.fixedVersion=String(payload.fixedVersion).trim().slice(0,200);
          if(payload.fixedComponentVersion!==undefined)track.fixedComponentVersion=String(payload.fixedComponentVersion).trim().slice(0,200);
          if(payload.affectedVersions!==undefined)track.affectedVersions=String(payload.affectedVersions).trim().slice(0,1000);
          if(payload.impactSummary!==undefined)track.impactSummary=String(payload.impactSummary).trim().slice(0,2000);
          if(payload.workaround!==undefined)track.workaround=String(payload.workaround).trim().slice(0,2000);
          if(payload.downloadLink!==undefined)track.downloadLink=String(payload.downloadLink).trim().slice(0,1000);
          if(payload.validationEvidence!==undefined)track.validationEvidence=String(payload.validationEvidence).trim().slice(0,4000);
          const draft=buildOnPremCommunicationDraft({stepId,item,track,payload:{...payload,productName},now,advisoryContact:process.env.PUBLIC_ADVISORY_CONTACT||'security-advisories@42gears.com'});
          draft.draftedBy=actor;step.draft=draft;step.status='Draft Ready';step.draftedAt=now;step.draftedBy=actor;playbook.updatedAt=now;
          if(stepId==='fix-availability'){track.communicationDraft={...draft,status:'Draft Prepared'};track.communicationStatus='Draft Prepared';}
          item.events.unshift({id:crypto.randomUUID(),type:'On-premise customer email draft generated',message:step.label+' draft prepared for '+(draft.product||'the affected product')+'. No email was sent.',teamId:track.teamId,createdAt:now,actor});
        }
      }else{
        if(payload.stepId){updateManualCommunicationStep(track,payload,actor,now);const playbook=track.communicationPlaybook;const step=playbook.steps.find(row=>row.id===String(payload.stepId));if(step?.id==='fix-availability')track.communicationDraft={...step.draft,status:step.status,sentAt:step.sentAt,sentBy:step.sentBy,evidence:step.evidence};item.events.unshift({id:crypto.randomUUID(),type:'On-premise customer communication step completed',message:step.label+' was manually sent and recorded.',teamId:track.teamId,createdAt:now,actor});}
        else{updateManualCommunication(track,payload,actor,now);item.events.unshift({id:crypto.randomUUID(),type:'On-premise customer communication completed',message:'Legacy customer communication was manually sent, evidenced and marked complete.',teamId:track.teamId,createdAt:now,actor});}
      }
      track.updatedAt=now;item.updatedAt=now;
      syncParentStatus(item);
      if(workflowAction[2]==='stage'||!item.playbookAdvisoryDraft){
        item.playbookAdvisoryDraft=buildPublicAdvisoryStage({item,tracks:item.deploymentTracks||[],productName:payload.productName||'',now,timeZone:item.clockTimeZone||'Asia/Kolkata',contact:process.env.PUBLIC_ADVISORY_CONTACT||'security-advisories@42gears.com'});
        item.playbookAdvisoryDraft.draftedBy=actor;
        item.publicationStage=item.playbookAdvisoryDraft.status;
      }
      saveDb();
      const responseItem=isCrossTeamUser(a.user)?item:{...item,deploymentTracks:(item.deploymentTracks||[]).filter(row=>userTeamSet(a.user).has(String(row.teamId||''))),products:(item.products||[]).filter(row=>userTeamSet(a.user).has(String(row.teamId||''))),teamIds:[...userTeamSet(a.user)],events:(item.events||[]).filter(event=>!event.teamId||userTeamSet(a.user).has(String(event.teamId)) )};
      const responseTrack=(responseItem.deploymentTracks||[]).find(row=>row.id===track.id)||track;
      return send(res,200,{ok:true,item:responseItem,track:responseTrack});
    }catch(error){return send(res,400,{error:error.message})}
  }

  if(pathname==='/api/critical-advisory-settings'&&req.method==='GET'){
    const timeZone=process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata',year=localParts(new Date(),timeZone).year;
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{lastIssuedNumberByYear:{}};
    db.criticalAdvisorySettings.lastIssuedNumberByYear=db.criticalAdvisorySettings.lastIssuedNumberByYear||{};
    const prefix=(text(process.env.PUBLIC_ADVISORY_ID_PREFIX)||'42G')+'-'+year+'-',used=(db.criticalAdvisories||[]).map(item=>String(item.publicAdvisoryId||'')).filter(id=>id.startsWith(prefix)).map(id=>Number(id.slice(prefix.length))).filter(Number.isFinite);
    const sequenceConfirmed=Object.prototype.hasOwnProperty.call(db.criticalAdvisorySettings.lastIssuedNumberByYear,year);
    // Pre-fill the Admin editor from both the saved counter and any existing public IDs.
    // The Admin still explicitly saves the sequence before the first draft can be created.
    const savedNumber=sequenceConfirmed?Number(db.criticalAdvisorySettings.lastIssuedNumberByYear[year])||0:0;
    const lastIssuedNumber=Math.max(0,savedNumber,...used);
    return send(res,200,{year,lastIssuedNumber,sequenceConfirmed,nextAdvisoryId:prefix+String(lastIssuedNumber+1).padStart(3,'0')});
  }
  if(pathname==='/api/critical-advisory-risk-prioritization'&&req.method==='GET'){
    if(!requireRole(a,res,['admin']))return true;
    db.criticalAdvisoryRiskPrioritization=db.criticalAdvisoryRiskPrioritization||{cvssThreshold:9,severity:'Critical'};
    return send(res,200,{settings:{cvssThreshold:Number(db.criticalAdvisoryRiskPrioritization.cvssThreshold??9),severity:'Critical'}});
  }
  if(pathname==='/api/critical-advisory-risk-prioritization'&&req.method==='PUT'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req),threshold=Number(payload.cvssThreshold);
    if(!Number.isFinite(threshold)||threshold<0||threshold>10)return send(res,400,{error:'CVSS threshold must be between 0 and 10.'});
    db.criticalAdvisoryRiskPrioritization={cvssThreshold:threshold,severity:'Critical'};
    saveDb();
    return send(res,200,{ok:true,settings:db.criticalAdvisoryRiskPrioritization});
  }
  if(pathname==='/api/critical-advisory-settings'&&req.method==='PUT'){
    if(!requireRole(a,res,['admin']))return true;
    const payload=await body(req),timeZone=process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata',year=localParts(new Date(),timeZone).year,value=Number(payload.lastIssuedNumber);
    if(!Number.isInteger(value)||value<0||value>9999)return send(res,400,{error:'Last issued advisory number must be an integer between 0 and 9999.'});
    const prefix=(text(process.env.PUBLIC_ADVISORY_ID_PREFIX)||'42G')+'-'+year+'-',used=(db.criticalAdvisories||[]).map(item=>String(item.publicAdvisoryId||'')).filter(id=>id.startsWith(prefix)).map(id=>Number(id.slice(prefix.length))).filter(Number.isFinite);
    if(value<Math.max(0,...used))return send(res,409,{error:'The last issued number cannot be lower than an advisory ID already allocated in Threavise.'});
    db.criticalAdvisorySettings=db.criticalAdvisorySettings||{lastIssuedNumberByYear:{}};
    db.criticalAdvisorySettings.lastIssuedNumberByYear=db.criticalAdvisorySettings.lastIssuedNumberByYear||{};
    db.criticalAdvisorySettings.lastIssuedNumberByYear[year]=value;saveDb();
    return send(res,200,{ok:true,year,lastIssuedNumber:value,nextAdvisoryId:prefix+String(value+1).padStart(3,'0')});
  }
  if (pathname === '/api/critical-advisories/status' && req.method === 'GET') {
    const eligibleInventoryCount=eligibleInventoryItemIds(db).size;
    const eligibleCaseCount=(db.criticalAdvisories||[]).filter(item=>isEligibleCriticalCase(item,db)).length;
    return send(res,200,{ready:eligibleInventoryCount>0||eligibleCaseCount>0,eligibleInventoryCount,eligibleCaseCount,feedAdvisoryCount:(db.advisories||[]).length,message:eligibleInventoryCount>0?'Eligible SaaS / On-premise inventory is available for advisory matching.':'No eligible SaaS / On-premise inventory components are configured.'});
  }

  if (pathname === '/api/critical-advisories' && req.method === 'GET') {
    let migrated=false;
    for(const item of db.criticalAdvisories||[]){
      if(!Array.isArray(item.deploymentTracks)||item.deploymentTracks.length===0){
        item.deploymentTracks=['SaaS','On-premise'].filter(scope=>(item.products||[]).some(row=>(row.deployment==='Cloud'?'SaaS':row.deployment)===scope)).map(scope=>{const rows=(item.products||[]).filter(row=>(row.deployment==='Cloud'?'SaaS':row.deployment)===scope);const teamIds=[...new Set(rows.map(row=>String(row.teamId||'')).filter(Boolean))];return {deployment:scope,teamId:teamIds.length===1?teamIds[0]:'',assignedTo:rows.find(row=>row.spocId)?.spocId||'',inventoryItemIds:rows.map(row=>row.inventoryItemId).filter(Boolean),products:rows.map(row=>({...row,deployment:scope})),impactStatus:'Suspected',status:'Under Investigation',affectedVersions:[...new Set(rows.map(row=>text(row.version)).filter(Boolean))].join(', '),fixedVersion:'',workaround:'',engineeringAssessment:'',updatedAt:item.updatedAt||new Date().toISOString()};});
        migrated=true;
      }
      if(item.deployment==='Cloud')item.deployment='SaaS';
      if(item.products)for(const product of item.products)if(product.deployment==='Cloud')product.deployment='SaaS';
      for(const track of item.deploymentTracks||[])if(track.deployment==='On-premise'&&!track.communicationPlaybook){ensureOnPremCommunicationPlaybook(track);migrated=true;}
      if(!Array.isArray(item.milestones)||item.milestones.length===0){
        const timeZone=item.clockTimeZone||process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata';
        const clockStartAt=item.clockStartAt||normalizeClockStart(item.t0At||item.createdAt||new Date().toISOString(),timeZone);
        item.clockStartAt=clockStartAt;item.clockTimeZone=timeZone;
        const tracks=item.deploymentTracks||[];
        const hasSaas=tracks.some(track=>track.deployment==='SaaS');
        item.milestones=buildMilestones(clockStartAt,hasSaas,{highExploitability:item.highExploitability===true,deployment:item.deployment||tracks.map(track=>track.deployment).join(' / '),onPremComponentType:item.onPremComponentType||'unknown',timeZone});
        migrated=true;
      }
    }
    if(migrated)saveDb();
    const crossTeam=isCrossTeamUser(a.user),allowed=new Set([...userTeamSet(a.user)].map(String).filter(teamId=>criticalAdvisoryTeamEntitled(teamId,teams)));
    const riskConfig=db.criticalAdvisoryRiskPrioritization||{cvssThreshold:9,severity:'Critical'};
    const threshold=Number(riskConfig.cvssThreshold??9);
    const items = (db.criticalAdvisories || []).filter(item => isEligibleCriticalCase(item,db) && isCriticalRiskEligible(item,riskConfig) && visibleToUser(item,a.user,isCrossTeamUser,userTeamSet,teams,db)).map(item=>{
      const sourceUrl=criticalAdvisorySourceUrl(item,db.advisories||[]);
      if(crossTeam)return {...item,sourceUrl,assignedToName:users.find(person=>person.id===item.assignedTo)?.displayName||users.find(person=>person.id===item.assignedTo)?.username||''};
      const tracks=(item.deploymentTracks||[]).filter(track=>allowed.has(String(track.teamId||'')));
      const inventoryProducts=(item.products||[]).filter(product=>allowed.has(String(product.teamId||'')));
      const teamIds=[...new Set(tracks.map(track=>String(track.teamId||'')).filter(Boolean))];
      const assignedTo=tracks.find(track=>track.assignedTo)?.assignedTo||'';
      const scopedDeploymentSet=new Set(inventoryProducts.map(product=>product.deployment==='Cloud'?'SaaS':product.deployment).filter(value=>value==='SaaS'||value==='On-premise'));
      const scopedDeployment=scopedDeploymentSet.size===2?'Both':scopedDeploymentSet.size===1?[...scopedDeploymentSet][0]:'Unknown';
      const scopedDeployments=new Set(inventoryProducts.map(product=>product.deployment==='Cloud'?'SaaS':product.deployment).filter(value=>value==='SaaS'||value==='On-premise'));
      const multiOnPremOwnerWorkflow=(item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1;
      const scopedApprovalTracking=multiOnPremOwnerWorkflow?{}:Object.fromEntries(Object.entries(item.approvalTracking||{}).filter(([scope])=>scopedDeployments.has(scope)));
      const scopedCommunicationTracking=multiOnPremOwnerWorkflow?{}:Object.fromEntries(Object.entries(item.communicationTracking||{}).filter(([scope])=>scopedDeployments.has(scope)));
      const scopedEvents=(item.events||[]).filter(event=>!event.teamId||allowed.has(String(event.teamId)));
      const view={...item,sourceUrl,deploymentTracks:tracks,products:inventoryProducts,teamIds,teamId:teamIds.length===1?teamIds[0]:'',assignedTo,assignedToName:users.find(person=>person.id===assignedTo)?.displayName||users.find(person=>person.id===assignedTo)?.username||'',deployment:scopedDeployment,approvalTracking:scopedApprovalTracking,communicationTracking:scopedCommunicationTracking,multiOnPremOwnerWorkflow,onPremEmail:multiOnPremOwnerWorkflow?null:(scopedDeployments.has('On-premise')?item.onPremEmail:null),events:scopedEvents,affectedVersions:[...new Set(inventoryProducts.map(product=>text(product.version)).filter(Boolean))].join(', '),engineeringAssessment:'',engineeringEta:'',internalNotes:'',onPremEmail:scopedDeployments.has('On-premise')?item.onPremEmail:null,fixedVersionCloud:scopedDeployments.has('SaaS')?item.fixedVersionCloud:'',fixedVersionOnPrem:scopedDeployments.has('On-premise')?item.fixedVersionOnPrem:''};
      syncParentStatus(view);
      if(!scopedDeployments.has('SaaS')){view.saasStatus='Not in scope';view.cloudStatus='Not in scope';}
      if(!scopedDeployments.has('On-premise'))view.onPremStatus='Not in scope';
      return view;
    });
    return send(res,200,{items,eligibility:'SaaS / On-premise inventory match; CVSS does not gate inclusion'});
  }

  if (pathname === '/api/critical-advisories/discover' && req.method === 'POST') {
    if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
    const timeZone = process.env.CRITICAL_ADVISORY_TIME_ZONE || 'Asia/Kolkata';
    const result=discoverCriticalCases({db,crypto,user:a.user,timeZone});
    if (result.created||result.updated) saveDb();
    return send(res,200,{ok:true,...result});
  }

  if (pathname === '/api/critical-advisories' && req.method === 'POST') {
    if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
    const payload=await body(req);
    const teamId=text(payload.teamId);
    if (teamId && !teams.some(team => String(team.id) === teamId)) return send(res,400,{error:'Selected team does not exist.'});
    if (payload.assignedTo && !users.some(person=>person.id===String(payload.assignedTo)&&person.active!==false)) return send(res,400,{error:'Selected SPOC is not an active user.'});
    const advisory={
      cve:payload.cve,component:payload.component,title:payload.title,cvss:payload.cvss,severity:payload.severity,epss:payload.epss,
      kev:payload.kev===true,vendorExploited:payload.vendorExploited===true,publicExploit:payload.publicExploit===true,
      deployment:payload.deployment,onPremComponentType:payload.onPremComponentType,publishedAt:payload.publishedAt,reportedAt:payload.reportedAt
    };
    try {
      const result=createCriticalCase({advisory,db,user:a.user,crypto,timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'});
      if(result.unmatched)return send(res,409,{error:'This component is not assigned in Product Inventory as SaaS or On-premise. Add the eligible component to inventory first.'});
      if (!result.created) return send(res,409,{error:'A critical advisory case already exists for this CVE.',item:result.item});
      const item=result.item;
      if (payload.onPremComponentType && ['bundled','customer-managed','unknown'].includes(payload.onPremComponentType)) item.onPremComponentType=payload.onPremComponentType;
      if (payload.onPremComponentType && ['bundled','customer-managed'].includes(payload.onPremComponentType)) item.onPremComponentType=payload.onPremComponentType;
      if (payload.internalNotes) item.internalNotes=text(payload.internalNotes).slice(0,10000);
      saveDb();
      return send(res,201,{ok:true,item});
    } catch(error) { return send(res,400,{error:error.message}); }
  }


  const trackMatch=pathname.match(/^\/api\/critical-advisories\/([^/]+)\/tracks\/(SaaS|On-premise)(?:\/([^/]+))?$/);
  if(trackMatch&&(req.method==='POST'||req.method==='PUT')){
    const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(trackMatch[1]));
    if(!item)return send(res,404,{error:'Critical advisory case not found.'});
    if(!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet,teams,db))return send(res,403,{error:'You do not have access to this critical advisory case.'});
    if(req.method==='POST')return send(res,409,{error:'Deployment ownership is generated automatically from Product Inventory. Add or update the component and its team/SPOC in inventory.'});
    const scope=trackMatch[2],payload=await body(req);
    item.deploymentTracks=Array.isArray(item.deploymentTracks)?item.deploymentTracks:[];
    const requestedTeamId=trackMatch[3]?decodeURIComponent(trackMatch[3]):text(payload.teamId);
    let track=item.deploymentTracks.find(row=>row.deployment===scope&&(!requestedTeamId||String(row.teamId||'')===requestedTeamId));
    if(req.method==='POST'){
      if(track)return send(res,409,{error:'This team already has a track for this deployment.'});
      const teamId=text(payload.teamId),assignedTo=text(payload.assignedTo);
      const team=teams.find(row=>String(row.id)===teamId);
      if(!team)return send(res,400,{error:'Select a valid owning team.'});
      if(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(teamId))return send(res,403,{error:'You can only assign a deployment to your assigned team.'});
      const spoc=users.find(person=>String(person.id)===assignedTo&&person.active!==false&&(person.teamIds||[]).some(id=>String(id)===teamId));
      if(!spoc)return send(res,400,{error:'Select an active SPOC belonging to the selected team.'});
      const products=(Array.isArray(payload.products)?payload.products:[]).map(row=>({product:text(row.product).slice(0,250),component:text(row.component).slice(0,250),version:text(row.version).slice(0,120),deployment:scope,teamId,spocId:assignedTo,impactStatus:'Suspected',source:'manual'})).filter(row=>row.product||row.component);
      track={id:scope+'::'+teamId,deployment:scope,teamId,assignedTo,inventoryItemIds:[],products,productAssignments:products,impactStatus:'Suspected',status:'Under Investigation',affectedVersions:[...new Set(products.map(row=>row.version).filter(Boolean))].join(', '),fixedVersion:'',workaround:'',engineeringAssessment:'',updatedAt:new Date().toISOString()};
      item.deploymentTracks.push(track);
      item.events=Array.isArray(item.events)?item.events:[];
      item.teamIds=[...new Set([...(item.teamIds||[]),teamId])];item.teamId=item.teamIds.length===1?teamId:'';
      item.deployment=item.deploymentTracks.some(row=>row.deployment==='SaaS')&&item.deploymentTracks.some(row=>row.deployment==='On-premise')?'Both':scope;
      if(scope==='SaaS'){if(!item.saasStatus||item.saasStatus==='Not in scope')item.saasStatus='Under Investigation';if(!item.cloudStatus||item.cloudStatus==='Not in scope')item.cloudStatus='Under Investigation';}
      if(scope==='On-premise'&&(!item.onPremStatus||item.onPremStatus==='Not in scope'))item.onPremStatus='Under Investigation';
      item.products=[...(item.products||[]),...products];
      item.events.unshift({id:crypto.randomUUID(),type:'Deployment track created',message:scope+' deployment track assigned to '+team.name+'.',teamId,createdAt:track.updatedAt,actor:a.user.displayName||a.user.username||a.user.id});
      item.updatedAt=track.updatedAt;syncParentStatus(item);saveDb();return send(res,201,{ok:true,item});
    }
    if(!track)return send(res,404,{error:'This deployment track does not exist.'});
    if(!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(track.teamId||'')))return send(res,403,{error:'You can only update deployment tracks assigned to your team.'});
    const ownershipMutation=trackOwnershipMutation(payload,track);
    if(ownershipMutation)return send(res,409,{error:ownershipMutation==='team'?'Deployment ownership is controlled by Product Inventory. Update the inventory team to change ownership.':'Deployment SPOC is controlled by Product Inventory. Update the inventory SPOC to change ownership.'});
    const allowed=['impactStatus','status','affectedVersions','reachable','patchPath','fixedVersion','workaround','engineeringAssessment','engineeringEta'];
    for(const key of allowed)if(payload[key]!==undefined){const value=payload[key];
      if(key==='teamId'&&value&&!teams.some(team=>String(team.id)===String(value)))return send(res,400,{error:'Selected team does not exist.'});
      if(key==='teamId'&&value&&!isCrossTeamUser(a.user)&&!userTeamSet(a.user).has(String(value)))return send(res,403,{error:'You can only assign a deployment to your assigned team.'});
      if(key==='assignedTo'&&value&&!users.some(person=>String(person.id)===String(value)&&person.active!==false&&(person.teamIds||[]).some(id=>String(id)===String(payload.teamId||track.teamId))))return send(res,400,{error:'Selected SPOC must be an active member of the owning team.'});
      if(key==='impactStatus'&&!['Unknown','Suspected','Confirmed used','Not used','Affected','Not Affected','More time required'].includes(String(value)))return send(res,400,{error:'Invalid deployment impact status.'});
      if(key==='status'&&!['Under Investigation','Affected','Not Affected','Mitigation in progress','Mitigated','Fix in progress','Fix available','Resolved','Customer action required'].includes(String(value)))return send(res,400,{error:'Invalid deployment track status.'});
      if((key==='products'||key==='productAssignments')&&!Array.isArray(value))return send(res,400,{error:'Products must be supplied as a list.'});
      if(key==='products'||key==='productAssignments'){
        const rows=value.map(row=>({inventoryItemId:text(row.inventoryItemId),product:text(row.product).slice(0,250),component:text(row.component).slice(0,250),version:text(row.version).slice(0,120),deployment:scope,teamId:track.teamId||'',spocId:track.assignedTo||'',impactStatus:'Suspected',source:row.source==='inventory'||row.inventoryItemId?'inventory':'manual'})).filter(row=>row.product||row.component);
        track.products=rows;track.productAssignments=rows;
      }else track[key]=typeof value==='string'?value.slice(0,4000):value;
      if(key==='teamId'&&value){
        if(track.assignedTo&&!users.some(person=>String(person.id)===String(track.assignedTo)&&person.active!==false&&(person.teamIds||[]).some(id=>String(id)===String(value))))track.assignedTo='';
        for(const product of track.products||[]){product.teamId=String(value);product.spocId=track.assignedTo||'';}
      }
      if(key==='assignedTo'&&value)for(const product of track.products||[]){product.spocId=String(value);product.teamId=track.teamId||'';}
      if(key==='teamId'||key==='assignedTo'||key==='products'||key==='productAssignments'){
        item.products=[...(item.products||[]).filter(product=>!(product.source==='manual'&&product.deployment===scope)),...(track.products||[]).filter(product=>product.source==='manual')];
      }
    }
    const assignedTeams=[...(item.products||[]).map(product=>String(product.teamId||'')),...(item.deploymentTracks||[]).map(row=>String(row.teamId||''))].filter(Boolean);
    item.teamIds=[...new Set(assignedTeams)];item.teamId=item.teamIds.length===1?item.teamIds[0]:'';
    track.updatedAt=new Date().toISOString();syncParentStatus(item);item.updatedAt=track.updatedAt;item.events.unshift({id:crypto.randomUUID(),type:'Deployment track updated',message:scope+' track updated.',teamId:String(track.teamId||''),createdAt:item.updatedAt,actor:a.user.displayName||a.user.username||a.user.id});saveDb();return send(res,200,{ok:true,item});
  }
  const actionMatch=pathname.match(/^\/api\/critical-advisories\/([^/]+)\/(.+)$/);
  if(actionMatch){
   const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(actionMatch[1]));
   if(!item)return send(res,404,{error:'Critical advisory case not found.'});
   if(!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet,teams,db))return send(res,403,{error:'You do not have access to this critical advisory case.'});
   const action=actionMatch[2];
   const retiredActions=['approver-assignments','advisory-draft','onprem-email/draft','onprem-email/art-check','approvals','advisory/publish','onprem-email/mark-sent'];
   if(retiredActions.includes(action))return send(res,410,{error:'The legacy approval and publication workflow has been retired. Use the Critical Advisory playbook draft and manual communication workflow instead.'});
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
    if(status==='Under Investigation'&&!(['Confirmed used','Affected'].includes(item.impactStatus)||(item.deploymentTracks||[]).some(track=>['Confirmed used','Affected'].includes(track.impactStatus))))return send(res,409,{error:'A deployment SPOC must record Engineering confirmation before drafting an Under Investigation advisory.'});
    if(status==='Affected'&&!(['Affected','Confirmed used'].includes(item.impactStatus)||(item.deploymentTracks||[]).some(track=>['Affected','Confirmed used'].includes(track.impactStatus))))return send(res,409,{error:'Confirm affected status with Engineering first.'});
    if(['Fix Available (On-premise)','Customer action required (On-premise)'].includes(status)&&(item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1)return send(res,409,{error:'On-premise publication is paused for multiple owning teams until per-team customer approval and communication tracking is available.'});
    if(status==='Not Affected'&&!(['Not Affected','Not used'].includes(item.impactStatus)||(item.deploymentTracks||[]).length&&(item.deploymentTracks||[]).every(track=>['Not Affected','Not used'].includes(track.impactStatus))))return send(res,409,{error:'Record Engineering’s Not Affected / Not used assessment for the affected deployment tracks first.'});
    if(['Resolved (Cloud)','Resolved (SaaS)'].includes(status)&&!text(item.fixedVersionCloud||(item.deploymentTracks||[]).find(track=>track.deployment==='SaaS')?.fixedVersion))return send(res,409,{error:'Record the verified SaaS fixed version first.'});
    if(['Fix Available (On-premise)','Customer action required (On-premise)'].includes(status)&&!item.onPremEmail?.sentAt)return send(res,409,{error:'The on-premise customer email must be approved and marked as sent first.'});
    if(status==='Fix Available (On-premise)'&&item.onPremComponentType==='customer-managed')return send(res,409,{error:'Use Customer action required (On-premise) for a customer-managed component.'});
    if(status==='Customer action required (On-premise)'&&item.onPremComponentType!=='customer-managed')return send(res,409,{error:'Use Fix Available (On-premise) for a bundled component.'});
    if(!item.publicAdvisoryId){try{item.publicAdvisoryId=nextPublicAdvisoryId(db,new Date(),process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata');}catch(error){return send(res,409,{error:error.message});}}
    try{item.publication=makeAdvisoryDraft(item,status,payload,new Date().toISOString());item.publication.draftedBy=a.user.displayName||a.user.username||a.user.id;item.publication.approvals={};item.publication.published=false;item.publication.publishedAt=null;item.updatedAt=new Date().toISOString();item.events.unshift({id:crypto.randomUUID(),type:'Advisory draft created',message:'Public advisory draft created: '+status,createdAt:item.updatedAt,actor:item.publication.draftedBy});saveDb();return send(res,200,{ok:true,item})}catch(error){return send(res,400,{error:error.message})}
   }
   if(req.method==='POST'&&action==='onprem-email/draft'){
    if(!requireRole(a,res,['admin','superadmin','analyst']))return true;
    if(!['On-premise','Both'].includes(item.deployment))return send(res,409,{error:'This case does not include an On-premise deployment.'});
    if((item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1)return send(res,409,{error:'On-premise customer email workflow is paused for cases with multiple owning teams. Per-team approvals and communication tracking must be implemented before proceeding.'});
    if(!['Fix Available (On-premise)','Customer action required (On-premise)','Fix available','Customer action required'].includes(String(item.onPremStatus||item.status||''))&&!((item.deploymentTracks||[]).some(track=>track.deployment==='On-premise'&&['Fix available','Fix Available (On-premise)','Customer action required'].includes(String(track.status||'')))))return send(res,409,{error:'The On-premise track must reach Fix Available before generating the customer email draft.'});
    const onPremTrack=(item.deploymentTracks||[]).find(track=>track.deployment==='On-premise');
    const payload=await body(req),fixed=text(payload.fixedVersion||onPremTrack?.fixedVersion||item.fixedVersionOnPrem),downloadLink=text(payload.downloadLink);
    if(!fixed)return send(res,400,{error:'A tested fixed On-premise version is required.'});
    if(!['bundled','customer-managed'].includes(item.onPremComponentType))return send(res,409,{error:'Confirm whether the On-premise component is bundled or customer-managed first.'});
    if(!text(item.engineeringAssessment||payload.impactSummary||(item.deploymentTracks||[]).find(track=>track.deployment==='On-premise')?.engineeringAssessment))return send(res,409,{error:'Record the On-premise Engineering assessment before drafting customer communication.'});
    if(!downloadLink)return send(res,400,{error:'The On-premise download link is required.'});
    if(!item.publicAdvisoryId){try{item.publicAdvisoryId=nextPublicAdvisoryId(db,new Date(),process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata');}catch(error){return send(res,409,{error:error.message});}}
    const productNames=[...new Set((item.products||[]).map(product=>text(product.product)).filter(Boolean))];const productLabel=productNames.join(', ')||'the affected product';
    const upgrade=text(payload.upgradeSteps)||('1. Upgrade '+(item.component||'the affected component')+' to tested version '+fixed+'.\n2. Apply the compatible product release ('+productLabel+') as instructed by the product team.\n3. '+(text(payload.restartVerification)||'Restart services and verify the deployment.'));
    const emailBody=['Dear Customer,','', 'A critical vulnerability, '+item.cve+' (CVSS '+item.cvss+'), has been reported in '+(item.component||'a component')+', which is used by '+productLabel+' versions '+(text(payload.affectedVersions||item.affectedVersions)||'under investigation')+'.','','What this means for you',text(payload.impactSummary)||'The affected component may impact the security of the identified On-premise deployment.','','What you need to do',upgrade,'','Download: '+downloadLink,'','Until you upgrade',text(payload.workaround||item.workaround)||'Restrict access to the affected service to trusted networks.','','Cloud deployments do not require customer action once the service-side fix is verified.','Full advisory: '+text(payload.advisoryUrl||item.publicAdvisoryId),'Questions: '+(text(process.env.PUBLIC_ADVISORY_CONTACT)||'your configured support contact')+'.','','Regards,','Security Advisory Team'].join('\n');
    item.fixedVersionOnPrem=fixed;item.onPremEmail={subject:'Security Advisory '+item.publicAdvisoryId+': action required for '+productLabel,to:'On-premise customer security and admin contacts (Bcc)',from:text(process.env.PUBLIC_ADVISORY_CONTACT)||'Configured advisory contact',body:emailBody,affectedVersions:text(payload.affectedVersions||item.affectedVersions),downloadLink,upgradeSteps:upgrade,impactSummary:text(payload.impactSummary),workaround:text(payload.workaround||item.workaround),draftedAt:new Date().toISOString(),draftedBy:a.user.displayName||a.user.username||a.user.id,approvals:{},sentAt:null,sentBy:''};item.updatedAt=new Date().toISOString();item.events.unshift({id:crypto.randomUUID(),type:'On-premise email drafted',message:'On-premise customer email draft created.',createdAt:item.updatedAt,actor:item.onPremEmail.draftedBy});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='onprem-email/art-check'){
    if(!requireRole(a,res,['admin','analyst']))return true;
    if((item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1)return send(res,409,{error:'On-premise email review is disabled at case level while multiple teams own this deployment.'});
    if(!item.onPremEmail)return send(res,409,{error:'Create the customer email draft first.'});
    item.onPremEmail.artCheckedAt=new Date().toISOString();item.onPremEmail.artCheckedBy=a.user.displayName||a.user.username||a.user.id;item.updatedAt=item.onPremEmail.artCheckedAt;item.events.unshift({id:crypto.randomUUID(),type:'ART email review completed',message:'ART checked the On-premise customer email draft.',createdAt:item.updatedAt,actor:item.onPremEmail.artCheckedBy});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='approvals'){
    const payload=await body(req),type=text(payload.documentType),role=text(payload.reviewerRole),decision=text(payload.decision),roles=type==='advisory'?ADVISORY_REVIEWERS:type==='onprem-email'?EMAIL_REVIEWERS:null;
    if(type==='onprem-email'&&(item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1)return send(res,409,{error:'On-premise email approvals are disabled at case level while multiple teams own this deployment.'});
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
    if(['Resolved (Cloud)','Resolved (SaaS)'].includes(item.publication.status)){item.cloudStatus='Resolved (Cloud)';item.saasStatus='Resolved';const track=(item.deploymentTracks||[]).find(row=>row.deployment==='SaaS');if(track)track.status='Resolved';}
    if(['Affected','Not Affected'].includes(item.publication.status)){const scope=item.publication.deploymentScope||item.deployment;for(const track of item.deploymentTracks||[])if(scope==='Both'||scope===track.deployment)track.status=item.publication.status;}
    syncParentStatus(item);
    if(['Fix Available (On-premise)','Customer action required (On-premise)'].includes(item.publication.status))item.onPremStatus=item.publication.status;
    item.updatedAt=item.publication.publishedAt;item.events.unshift({id:crypto.randomUUID(),type:'Advisory published',message:item.publication.status+' · '+item.publicAdvisoryId,createdAt:item.updatedAt,actor:a.user.displayName||a.user.username||a.user.id});saveDb();return send(res,200,{ok:true,item});
   }
   if(req.method==='POST'&&action==='onprem-email/send'){
    return send(res,410,{error:'Automated customer email delivery is disabled. Copy the approved draft and send it through your approved customer communication channel, then record the manual send.'});
   }
   if(req.method==='POST'&&action==='onprem-email/mark-sent'){
    if(!requireRole(a,res,['admin','superadmin','analyst']))return true;
    if(!item.onPremEmail)return send(res,409,{error:'Create the customer email draft first.'});
    if((item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1)return send(res,409,{error:'On-premise customer communication cannot be recorded at case level when multiple teams own this deployment.'});
    if(!['engineeringSPOCHead','productHead','marketing','legal'].every(role=>item.approvalTracking?.['On-premise']?.[role]?.status==='Approved'))return send(res,409,{error:'Record external approval from Engineering SPOC Head, Product Head, Marketing and Legal before recording customer communication.'});
    const payload=await body(req);if(payload.confirmSent!==true)return send(res,400,{error:'Confirm that the customer email was sent.'});
    item.onPremEmail.sentAt=new Date().toISOString();item.onPremEmail.sentBy=a.user.displayName||a.user.username||a.user.id;item.onPremStatus=item.onPremComponentType==='customer-managed'?'Customer action required (On-premise)':'Fix Available (On-premise)';const onPremTrack=(item.deploymentTracks||[]).find(track=>track.deployment==='On-premise');if(onPremTrack)onPremTrack.status=item.onPremComponentType==='customer-managed'?'Customer action required':'Fix available';syncParentStatus(item);item.updatedAt=item.onPremEmail.sentAt;item.events.unshift({id:crypto.randomUUID(),type:'On-premise email sent',message:'Customer communication recorded as sent.',createdAt:item.updatedAt,actor:item.onPremEmail.sentBy});saveDb();return send(res,200,{ok:true,item});
   }
  }


  const match=pathname.match(/^\/api\/critical-advisories\/([^/]+)$/);
  if (match) {
    const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(match[1]));
    if (!item) return send(res,404,{error:'Critical advisory case not found.'});
    if (!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet,teams,db)) return send(res,403,{error:'You do not have access to this critical advisory case.'});
    if (req.method==='PUT' && !match[2]) {
      if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
      const payload=await body(req);
      if(payload.approvalTracking!==undefined||payload.communicationTracking!==undefined)return send(res,410,{error:'Legacy approval and case-level communication tracking are retired. Use the deployment playbook workflow.'});
      if((item.deploymentTracks||[]).filter(track=>track.deployment==='On-premise').length>1&&(payload.approvalTracking!==undefined||payload.communicationTracking!==undefined||payload.fixedVersionOnPrem!==undefined||payload.onPremStatus!==undefined))return send(res,409,{error:'Case-level On-premise approvals, communication and status are disabled while multiple teams own this deployment. Per-team workflow is required.'});
      const allowedFields=['status','impactStatus','engineeringAssessment','engineeringEta','affectedVersions','reachable','patchPath','workaround','fixedVersionCloud','fixedVersionOnPrem','internalNotes','cloudStatus','onPremStatus','onPremComponentType','approvalTracking','communicationTracking'];
      const updates={};
      for (const key of allowedFields) if (payload[key]!==undefined) {
        let value=payload[key];
        if(key==='approvalTracking'){
          if(!value||typeof value!=='object'||Array.isArray(value))return send(res,400,{error:'Approval tracking must be an object keyed by deployment.'});
          const roles=['engineeringSPOCHead','productHead','marketing','legal'];
          const statuses=['Pending','Approved','Rejected','Changes Requested','Not Applicable'];
          const clean={};
          for(const deployment of ['SaaS','On-premise']){
            const entries=value[deployment]||{};
            if(typeof entries!=='object'||Array.isArray(entries))return send(res,400,{error:'Invalid approval tracking for '+deployment+'.'});
            clean[deployment]={};
            for(const role of roles){
              const entry=entries[role];
              if(!entry)continue;
              if(!statuses.includes(String(entry.status||'Pending')))return send(res,400,{error:'Invalid approval status for '+role+'.'});
              clean[deployment][role]={status:String(entry.status||'Pending'),updatedAt:new Date().toISOString(),updatedBy:a.user.displayName||a.user.username||a.user.id,comments:String(entry.comments||'').slice(0,4000),evidence:String(entry.evidence||'').slice(0,2000),decisionAt:entry.status==='Approved'||entry.status==='Rejected'?String(entry.decisionAt||new Date().toISOString()):''};
            }
          }
          value=clean;
        }
        if(key==='communicationTracking'){
          if(!value||typeof value!=='object'||Array.isArray(value))return send(res,400,{error:'Communication tracking must be an object keyed by deployment.'});
          const clean={};
          for(const deployment of ['SaaS','On-premise']){
            const entry=value[deployment]||{};
            clean[deployment]={status:['Not Started','Draft Prepared','Communicated','Not Required'].includes(String(entry.status||'Not Started'))?String(entry.status||'Not Started'):'Not Started',communicatedAt:String(entry.communicatedAt||(entry.status==='Communicated'?new Date().toISOString():'')),updatedAt:new Date().toISOString(),updatedBy:a.user.displayName||a.user.username||a.user.id,reference:String(entry.reference||'').slice(0,2000),comments:String(entry.comments||'').slice(0,4000)};
          }
          value=clean;
        }
        if (key==='status' && !ALLOWED_STATUSES.includes(String(value))) return send(res,400,{error:'Invalid critical advisory status.'});
        if (key==='status' && value==='Under Investigation' && item.impactStatus!=='Confirmed used') return send(res,409,{error:'Engineering must confirm component usage before the case can move to Under Investigation.'});
        if (key==='impactStatus' && value==='More time required' && !(payload.engineeringEta||item.engineeringEta)) return send(res,400,{error:'A committed Engineering ETA is required when more time is requested.'});
        if (key==='impactStatus' && value==='Confirmed used' && !text(payload.engineeringAssessment||item.engineeringAssessment)) return send(res,400,{error:'Record Engineering assessment evidence before confirming component usage.'});
        
        if (key==='cloudStatus' && !['Not in scope','Under Investigation','Affected','Mitigated','Resolved (Cloud)'].includes(String(value))) return send(res,400,{error:'Invalid Cloud status.'});
        if (key==='cloudStatus' && value==='Resolved (Cloud)' && !text(payload.fixedVersionCloud||item.fixedVersionCloud)) return send(res,409,{error:'Record the verified SaaS fixed version before marking SaaS resolved.'});
        if (key==='onPremStatus' && !['Not in scope','Under Investigation','Affected','Fix Available (On-premise)','Customer action required (On-premise)'].includes(String(value))) return send(res,400,{error:'Invalid On-premise status.'});
        
        if (key==='teamId' && value && !teams.some(team=>String(team.id)===String(value))) return send(res,400,{error:'Selected team does not exist.'});
        if (key==='assignedTo' && value && !users.some(person=>person.id===String(value)&&person.active!==false)) return send(res,400,{error:'Selected SPOC is not an active user.'});
        if (key==='deployment' && !['Cloud','On-premise','Both','Unknown'].includes(String(value))) return send(res,400,{error:'Invalid deployment scope.'});
        if (key==='onPremComponentType' && !['bundled','customer-managed','unknown'].includes(String(value))) return send(res,400,{error:'On-premise component type must be bundled, customer-managed or not determined.'});
        updates[key]=typeof value==='string'?value.slice(0,key==='internalNotes'?10000:4000):value;
      }
      const nextItem={...item,...updates};
      if (nextItem.status==='Under Investigation' && !['Confirmed used','Affected'].includes(nextItem.impactStatus)) return send(res,409,{error:'Confirm component usage before moving the advisory to Under Investigation.'});

      if (nextItem.status==='Not Affected' && !['Not Affected','Not used'].includes(nextItem.impactStatus)) return send(res,409,{error:'Record Engineering’s Not Affected / Not used assessment before updating this status.'});
      if (nextItem.status==='Resolved (Cloud)' && !text(nextItem.fixedVersionCloud)) return send(res,409,{error:'Record the verified SaaS fixed version before marking SaaS resolved.'});
      if (nextItem.status==='Not Applicable' && nextItem.impactStatus!=='Not used') return send(res,409,{error:'Mark the component as Not used before closing the case as Not Applicable.'});
      if (nextItem.impactStatus==='Not used') nextItem.status='Not Applicable';
      if (nextItem.status==='Closed') {
        const activeTracks=nextItem.deploymentTracks||[];
        if(nextItem.impactStatus!=='Not used'&&activeTracks.some(track=>!['Resolved','Not Affected'].includes(track.status)))return send(res,409,{error:'Resolve or mark every affected deployment track Not Affected before closing the parent case.'});
      }
      Object.assign(item,updates);
      if (payload.teamId!==undefined) item.teamIds=[...new Set([...(item.teamIds||[]).filter(id=>id!==item.teamId),text(item.teamId)].filter(Boolean))];
      const now=new Date().toISOString();
      item.updatedAt=now;
      item.events=Array.isArray(item.events)?item.events:[];
      item.events.unshift({id:crypto.randomUUID(),type:'Updated',message:text(payload.eventMessage)||'Case details updated.',createdAt:now,actor:a.user.displayName||a.user.username||'User'});
      saveDb();
      return send(res,200,{ok:true,item});
    }
  }
  return false;
}

module.exports = {
  CRITICAL_CVSS, MILESTONES, criticalAdvisorySourceUrl, normalizeClockStart, resolveT0, buildMilestones, nextMondayAtNine, nextPublicAdvisoryId,
  normalizeEpss, exploitabilitySignals, inventoryMatches, isCriticalRiskEligible, criticalAdvisoryTeamEntitled, trackOwnershipMutation, visibleToUser, createCriticalCase, discoverCriticalCases, refreshCriticalCase, makeAdvisoryDraft, approvalIsApproved, allApprovalsApproved, priorApprovalsComplete, distinctEmailApprovers, onPremEmailReadyToSend, cloudFixMilestoneComplete, handleCriticalAdvisoryRoutes
};
