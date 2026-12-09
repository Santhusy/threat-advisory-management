'use strict';

const CRITICAL_CVSS = 9;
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

function buildMilestones(clockStartAt, includeSaas=true) {
  const start = new Date(clockStartAt).getTime();
  return MILESTONES.map(item => ({
    ...item,
    dueAt:new Date(start + item.offsetMs).toISOString(),
    status:item.deployment==='Cloud'&&!includeSaas?'Not applicable':'Pending',
    completedAt:null,
    completedBy:'',
    notes:''
  }));
}

function exploitabilitySignals(advisory={}) {
  const epss = numberOrNull(advisory.epss ?? advisory.epssScore);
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
    return names.includes(component) || names.some(name => name.length >= 4 && (name.includes(component) || component.includes(name)));
  });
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
  const item = {
    id:crypto.randomUUID(),
    cve,
    advisoryId:text(advisory.id || advisory.advisoryId || cve),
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
    responsePath:signals.high?(matches.length?'Full critical path':'High exploitability - impact unclear'):'Critical CVSS / low exploitability',
    deployment:derivedDeployment,
    teamIds,
    teamId:teamIds.length===1?teamIds[0]:'',
    assignedTo:matches.find(match=>match.spocId)?.spocId || '',
    products:productEntries,
    cloudStatus:derivedDeployment==='Cloud'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    onPremStatus:derivedDeployment==='On-premise'||derivedDeployment==='Both'?'Under Investigation':'Not in scope',
    engineeringAssessment:'',
    affectedVersions:'',
    reachable:'',
    patchPath:'',
    workaround:'',
    fixedVersionCloud:'',
    fixedVersionOnPrem:'',
    internalNotes:'',
    milestones:buildMilestones(t0.clockStartAt,derivedDeployment==='Cloud'||derivedDeployment==='Both'),
    events:[{id:crypto.randomUUID(),type:'Created',message:'Critical advisory case created.',createdAt:now,actor:user.displayName||user.username||'System'}],
    createdAt:now,
    updatedAt:now,
    createdBy:user.id || ''
  };
  db.criticalAdvisories = Array.isArray(db.criticalAdvisories) ? db.criticalAdvisories : [];
  db.criticalAdvisories.unshift(item);
  return { item, created:true };
}

function discoverCriticalCases({ db, crypto, user={id:'system',displayName:'System'}, timeZone='Asia/Kolkata' }) {
  const candidates=(db.advisories||[]).filter(row=>{
    const score=numberOrNull(row.cvss??row.cvssScore??row.baseScore);
    return score!==null&&score>=CRITICAL_CVSS;
  });
  let created=0,existing=0;
  const ids=[];
  for(const advisory of candidates){
    const result=createCriticalCase({advisory,db,user,crypto,timeZone});
    if(result.created){created++;ids.push(result.item.id);}else existing++;
  }
  return {created,existing,scanned:candidates.length,ids};
}

function visibleToUser(item, user, isCrossTeamUser, userTeamSet) {
  if (isCrossTeamUser(user)) return true;
  const allowed = userTeamSet(user);
  const teams = [...(item.teamIds || []), item.teamId].filter(Boolean).map(String);
  return teams.some(teamId => allowed.has(teamId)) || item.assignedTo === user.id;
}

async function handleCriticalAdvisoryRoutes({ req,res,u,a,body,send,requireRole,db,teams,crypto,saveDb,isCrossTeamUser,userTeamSet }) {
  if (u.pathname === '/api/critical-advisories' && req.method === 'GET') {
    const items = (db.criticalAdvisories || []).filter(item => visibleToUser(item,a.user,isCrossTeamUser,userTeamSet));
    return send(res,200,{items,criticalThreshold:CRITICAL_CVSS});
  }

  if (u.pathname === '/api/critical-advisories/discover' && req.method === 'POST') {
    if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
    const timeZone = process.env.CRITICAL_ADVISORY_TIME_ZONE || 'Asia/Kolkata';
    const result=discoverCriticalCases({db,crypto,user:a.user,timeZone});
    if (result.created) saveDb();
    return send(res,200,{ok:true,...result});
  }

  if (u.pathname === '/api/critical-advisories' && req.method === 'POST') {
    if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
    const payload=await body(req);
    const teamId=text(payload.teamId);
    if (teamId && !teams.some(team => String(team.id) === teamId)) return send(res,400,{error:'Selected team does not exist.'});
    const advisory={
      cve:payload.cve,component:payload.component,title:payload.title,cvss:payload.cvss,epss:payload.epss,
      kev:payload.kev===true,vendorExploited:payload.vendorExploited===true,publicExploit:payload.publicExploit===true,
      deployment:payload.deployment,publishedAt:payload.publishedAt,reportedAt:payload.reportedAt
    };
    try {
      const result=createCriticalCase({advisory,db,user:a.user,crypto,timeZone:process.env.CRITICAL_ADVISORY_TIME_ZONE||'Asia/Kolkata'});
      if (!result.created) return send(res,409,{error:'A critical advisory case already exists for this CVE.',item:result.item});
      const item=result.item;
      if (teamId) { item.teamId=teamId; item.teamIds=[...new Set([...(item.teamIds||[]),teamId])]; }
      if (payload.assignedTo) item.assignedTo=text(payload.assignedTo);
      if (payload.deployment && ['Cloud','On-premise','Both','Unknown'].includes(payload.deployment)) {
        item.deployment=payload.deployment;
        if (payload.deployment==='Cloud'||payload.deployment==='Both') item.cloudStatus='Under Investigation';
        if (payload.deployment==='On-premise'||payload.deployment==='Both') item.onPremStatus='Under Investigation';
      }
      if (payload.internalNotes) item.internalNotes=text(payload.internalNotes).slice(0,10000);
      saveDb();
      return send(res,201,{ok:true,item});
    } catch(error) { return send(res,400,{error:error.message}); }
  }

  const match=u.pathname.match(/^\/api\/critical-advisories\/([^/]+)(?:\/milestones\/([^/]+)\/complete)?$/);
  if (match) {
    const item=(db.criticalAdvisories||[]).find(row=>String(row.id)===decodeURIComponent(match[1]));
    if (!item) return send(res,404,{error:'Critical advisory case not found.'});
    if (!visibleToUser(item,a.user,isCrossTeamUser,userTeamSet)) return send(res,403,{error:'You do not have access to this critical advisory case.'});
    if (req.method==='PUT' && !match[2]) {
      if (!requireRole(a,res,['admin','superadmin','analyst'])) return true;
      const payload=await body(req);
      const allowedFields=['status','impactStatus','teamId','assignedTo','engineeringAssessment','affectedVersions','reachable','patchPath','workaround','fixedVersionCloud','fixedVersionOnPrem','internalNotes','cloudStatus','onPremStatus','deployment'];
      for (const key of allowedFields) if (payload[key]!==undefined) {
        const value=payload[key];
        if (key==='status' && !ALLOWED_STATUSES.includes(String(value))) return send(res,400,{error:'Invalid critical advisory status.'});
        if (key==='teamId' && value && !teams.some(team=>String(team.id)===String(value))) return send(res,400,{error:'Selected team does not exist.'});
        item[key]=typeof value==='string'?value.slice(0,key==='internalNotes'?10000:4000):value;
      }
      if (payload.deployment!==undefined && ['Cloud','On-premise','Both','Unknown'].includes(payload.deployment)) {
        const includeSaas=payload.deployment==='Cloud'||payload.deployment==='Both';
        for (const step of item.milestones||[]) if (step.deployment==='Cloud') step.status=includeSaas?(step.status==='Not applicable'?'Pending':step.status):'Not applicable';
      }
      if (item.status==='Under Investigation' && !['Confirmed used','Affected'].includes(item.impactStatus)) return send(res,409,{error:'Confirm component usage before moving the advisory to Under Investigation.'});
      if (item.status==='Affected' && !(item.milestones||[]).some(step=>step.id==='under-investigation'&&step.status==='Completed')) return send(res,409,{error:'Complete the Under Investigation milestone before publishing Affected status.'});
      if (item.status==='Not Affected' && !['Not Affected','Not used'].includes(item.impactStatus)) return send(res,409,{error:'Record Engineering’s Not Affected / Not used assessment before updating this status.'});
      if (item.status==='Resolved (Cloud)' && !(item.milestones||[]).some(step=>step.id==='saas-fix'&&step.status==='Completed')) return send(res,409,{error:'Complete the SaaS fix verification milestone before marking Cloud resolved.'});
      if (item.status==='Not Applicable' && item.impactStatus!=='Not used') return send(res,409,{error:'Mark the component as Not used before closing the case as Not Applicable.'});
      if (item.status==='Closed') {
        const cloudDone=['Not in scope','Resolved (Cloud)'].includes(item.cloudStatus);
        const onPremDone=['Not in scope','Fix Available (On-premise)','Customer action required (On-premise)'].includes(item.onPremStatus);
        const cloudMilestonesDone=(item.milestones||[]).filter(step=>step.deployment==='Cloud').every(step=>step.status==='Completed'||step.status==='Not applicable');
        if (!(item.impactStatus==='Not used') && (!cloudDone||!onPremDone||!cloudMilestonesDone)) return send(res,409,{error:'Complete the in-scope Cloud and On-premise response steps before closing this case.'});
      }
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
        if (milestone.id==='saas-mitigation' && !['Mitigated','Resolved (Cloud)'].includes(item.cloudStatus)) return send(res,409,{error:'Record a live Cloud mitigation before completing this milestone.'});
        if (milestone.id==='saas-fix' && !(item.milestones||[]).some(step=>step.id==='saas-mitigation'&&step.status==='Completed')) return send(res,409,{error:'Confirm SaaS mitigation before completing the SaaS fix milestone.'});
        if (milestone.id==='saas-fix' && !text(item.fixedVersionCloud)) return send(res,409,{error:'Enter the fixed Cloud version before completing this milestone.'});
        const payload=await body(req);
        milestone.status='Completed';
        milestone.completedAt=new Date().toISOString();
        milestone.completedBy=a.user.displayName||a.user.username||a.user.id;
        milestone.notes=text(payload.notes).slice(0,2000);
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
  CRITICAL_CVSS, MILESTONES, normalizeClockStart, resolveT0, buildMilestones,
  exploitabilitySignals, inventoryMatches, createCriticalCase, discoverCriticalCases, handleCriticalAdvisoryRoutes
};
