'use strict';

const { ensureInventoryMonitoringStart, isAdvisoryInMonitoringWindow } = require('./advisory-monitoring');

const { prioritizeCriticalCveAssignments } = require('./critical-cve-assignment-priority');
const { prioritizeComponentRemediation, componentTrackKey } = require('./component-remediation-queue');
const { assignComponentRemediationCycles } = require('./component-remediation-cycles');
const { discoveryReviewMetadata } = require('./component-discovery-review');

/* Cached identity index for targeted component backfills. */
const EVENT_LOOP_BATCH_SIZE = 250;
const yieldToEventLoop = () => new Promise(resolve => setImmediate(resolve));

async function forEachWithYield(items, callback, batchSize = EVENT_LOOP_BATCH_SIZE) {
  for (let index = 0; index < items.length; index++) {
    callback(items[index], index);
    if ((index + 1) % batchSize === 0) await yieldToEventLoop();
  }
}

async function buildAdvisoryIdentityIndex(rows, norm) {
  const byIdentity = new Map();
  await forEachWithYield(rows, advisory => {
    for (const key of impactIdentityKeys(advisory, norm)) {
      let matches = byIdentity.get(key);
      if (!matches) {
        matches = [];
        byIdentity.set(key, matches);
      }
      matches.push(advisory);
    }
  });
  return byIdentity;
}

function impactIdentityKeys(record, norm = value => String(value || '').trim().toLowerCase(), inventoryRecord = false) {
  if (!record || typeof record !== 'object') return [];
  const keys = new Set();
  const add = value => {
    const key = norm(value);
    if (key) keys.add(key);
  };
  const addAliases = value => {
    for (const alias of String(value || '').split(/[,;|\n]/)) add(alias);
  };

  add(record.component);
  if (inventoryRecord) {
    add(record.componentName);
    addAliases(record.componentAliases);
  } else {
    add(record.name);
    add(record.product);
    addAliases(record.aliases);
  }

  const vendor = String(inventoryRecord ? record.componentVendor || '' : record.vendor || '').trim();
  const product = String(inventoryRecord ? record.componentProduct || '' : record.product || '').trim();
  if (vendor && product) {
    add(vendor + ' ' + product);
    add(vendor + '/' + product);
  }

  const cpes = [record.cpe, record.cpes, record.cpeCriteria].flat(Infinity);
  for (const raw of cpes) {
    const cpe = String(raw || '').trim();
    if (!cpe) continue;
    add(cpe);
    const parts = parseCpe23(cpe);
    if (parts[0] && parts[1] && parts[2] && parts[1] !== '*' && parts[2] !== '*') {
      add(parts[1] + ' ' + parts[2]);
      add(parts[1] + '/' + parts[2]);
      add(parts[2].replace(/_/g, '-'));
    }
  }

  const purls = [record.purl, record.packageUrl, record.packageURL].flat(Infinity);
  for (const raw of purls) {
    const purl = String(raw || '').trim();
    if (!purl) continue;
    add(purl);
    const withoutVersion = purl.split('@').slice(0, purl.startsWith('pkg:') ? 1 : -1).join('@');
    if (withoutVersion) add(withoutVersion);
    const packagePath = purl.replace(/^pkg:[^/]+[/]/i, '').split('@')[0].split('?')[0].split('#')[0];
    if (packagePath) {
      let decodedPath = packagePath;
      try { decodedPath = decodeURIComponent(packagePath); } catch {}
      add(decodedPath);
      add(decodedPath.startsWith('/') ? decodedPath.slice(1) : decodedPath);
      // Keep the scoped PURL form and also index the namespace without its scope marker.
      add(decodedPath.replace(/^@/, ''));
      add(decodedPath.split('/').pop());
      const namespaceParts = decodedPath.split('/').filter(Boolean);
      if (namespaceParts.length > 1) {
        add(namespaceParts.slice(-2).join('/'));
        add(namespaceParts.slice(-2).join('-'));
      }
    }
  }

  return [...keys];
}


function parseCpe23(value) {
  const input = String(value || '').trim().toLowerCase();
  if (!input.startsWith('cpe:2.3:')) return [];
  const fields = [];
  let field = '', escaped = false;
  for (const character of input.slice('cpe:2.3:'.length)) {
    if (character === ':' && !escaped) { fields.push(field); field = ''; continue; }
    field += character;
    if (character.charCodeAt(0) === 92 && !escaped) escaped = true;
    else escaped = false;
  }
  fields.push(field);
  return fields;
}

function cpeIdentity(value) {
  const [part, vendor, product] = parseCpe23(value);
  if (!part || !vendor || !product || vendor === '*' || product === '*') return '';
  return [part, vendor, product].join(':');
}

function impactIdentityMatch(advisory, inventory, norm = value => String(value || '').trim().toLowerCase()) {
  const exactNames = [
    advisory?.component, advisory?.name,
    inventory?.component, inventory?.componentName
  ].map(norm).filter(Boolean);
  if (exactNames.includes(norm(advisory?.component)) &&
      exactNames.includes(norm(inventory?.component)) &&
      norm(advisory?.component) && norm(advisory?.component) === norm(inventory?.component)) return 'Exact';

  const cpeValues = record => [record?.cpe, record?.cpes, record?.cpeCriteria]
    .flat(Infinity).map(value => String(value || '').trim().toLowerCase()).filter(Boolean);
  const advisoryCpes = new Set(cpeValues(advisory));
  const advisoryCpeIdentities = new Set(cpeValues(advisory).map(cpeIdentity).filter(Boolean));
  if (cpeValues(inventory).some(value => advisoryCpes.has(value) ||
      (cpeIdentity(value) && advisoryCpeIdentities.has(cpeIdentity(value))))) return 'Exact';

  const purlIdentity = value => {
    let result = String(value || '').trim().toLowerCase();
    if (!result) return '';
    result = result.split('?')[0].split('#')[0];
    const versionMarker = result.lastIndexOf('@');
    if (versionMarker > result.indexOf('/')) result = result.slice(0, versionMarker);
    return result;
  };
  const purlValues = record => [record?.purl, record?.packageUrl, record?.packageURL]
    .flat(Infinity).map(purlIdentity).filter(Boolean);
  const advisoryPurls = new Set(purlValues(advisory));
  if (purlValues(inventory).some(value => advisoryPurls.has(value))) return 'Exact';

  const vendor = norm(advisory?.vendor || inventory?.componentVendor);
  const product = norm(advisory?.product || inventory?.componentProduct);
  if (vendor && product && norm(inventory?.componentVendor) === vendor &&
      norm(inventory?.componentProduct) === product) return 'Exact';
  return 'Partial';
}

function createImpactScanner(getContext) {

  if (typeof getContext !== 'function') throw new TypeError('Impact scanner requires a context provider.');

  const advisoryIndexes = new WeakMap();

  async function advisoryRowsForComponents(db, components, norm) {
    const rows = Array.isArray(db.advisories) ? db.advisories : [];
    const version = Number(db.advisoryIndexVersion) || 0;
    let index = advisoryIndexes.get(rows);
    if (!index || index.version !== version || index.length !== rows.length) {
      const byIdentity = await buildAdvisoryIdentityIndex(rows, norm);
      index = {version, length: rows.length, byIdentity};
      advisoryIndexes.set(rows, index);
    }

    const selected = new Map();
    let visited = 0;
    for (const component of components) {
      for (const advisory of index.byIdentity.get(component) || []) {
        const key = [
          String(advisory.cve || advisory.advisoryId || advisory.id || '').trim().toUpperCase(),
          norm(advisory.component)
        ].join('|');
        const previous = selected.get(key);
        if (!previous) selected.set(key, advisory);
        else {
          for (const [field, value] of Object.entries(advisory)) {
            if (value !== undefined && value !== null && value !== '') previous[field] = value;
          }
        }
        visited++;
        if (visited % EVENT_LOOP_BATCH_SIZE === 0) await yieldToEventLoop();
      }
    }
    return [...selected.values()];
  }

  async function scan(options = {}) {
    const {
      db, users, teams, crypto, norm, verCmp, assess,
      dedupeAdvisoryRecords, legacyResultTrackingKey,
      updateImpactScanProgress, resultTrackingKey, isActionableVerdict,
      priorityFor, exploitationSignal, logAutomaticRemediationChange,
      appendRemediationAudit, queueAutomaticAffectedEmail, saveDb,
      flushPersistence, processImpactEmailOutbox
    } = getContext();
 const scanInventoryItemIds=Array.isArray(options.inventoryItemIds)&&options.inventoryItemIds.length?new Set(options.inventoryItemIds.map(value=>String(value||'').trim()).filter(Boolean)):null;
 const scanComponents=Array.isArray(options.components)&&options.components.length?new Set(options.components.map(norm).filter(Boolean)):null;
 const allPreviousResults=Array.isArray(db.results)?db.results:[];
 const selectedInventoryItems=scanInventoryItemIds?[...(db.inventory||[]),...(db.onPremInventory||[])].filter(item=>scanInventoryItemIds.has(String(item.id||''))):[];
 const scanIdentityKeys=scanInventoryItemIds?new Set(selectedInventoryItems.flatMap(item=>impactIdentityKeys(item,norm,true))):null;
 const previousScanResults=(scanInventoryItemIds||scanComponents)?[]:allPreviousResults;
 if(scanInventoryItemIds){
  await forEachWithYield(allPreviousResults,row=>{if(scanInventoryItemIds.has(String(row.inventoryItemId||'')))previousScanResults.push(row)});
 }else if(scanComponents){
  await forEachWithYield(allPreviousResults,row=>{if(scanComponents.has(norm(row.component))||scanComponents.has(norm(row.matched)))previousScanResults.push(row)});
 }
 if(!scanComponents&&!scanInventoryItemIds)dedupeAdvisoryRecords();
 const candidateAdvisories=scanInventoryItemIds
  ?await advisoryRowsForComponents(db,[...scanIdentityKeys],norm)
  :scanComponents?await advisoryRowsForComponents(db,[...scanComponents],norm):(Array.isArray(db.advisories)?db.advisories:[]);
 const scanAdvisories=options.source==='feed-refresh'?candidateAdvisories.filter(advisory=>advisory.scanStatus==='Pending'):candidateAdvisories;
 let __impactScanned=0,__impactMatches=0,__impactTotal=scanAdvisories.length;updateImpactScanProgress(0,__impactTotal,0);
 const previousByTracking=new Map(),previousByLegacy=new Map();
 await forEachWithYield(previousScanResults,old=>{if(old.trackingKey)previousByTracking.set(old.trackingKey,old);const legacy=legacyResultTrackingKey(old);if(!previousByLegacy.has(legacy))previousByLegacy.set(legacy,old)});
  /* bulk-inventory-indexed-scan-v1 */
  const productByName=new Map();
  await forEachWithYield(db.products||[],product=>{const key=norm(product.name);if(key&&!productByName.has(key))productByName.set(key,product)});
  const usersById=new Map(),ownerByIdentity=new Map(),teamSpocByTeamId=new Map();
  await forEachWithYield(users||[],user=>{usersById.set(String(user.id||''),user);if(user.active===false)return;for(const identity of [user.email,user.username,user.displayName]){const key=norm(identity);if(key&&!ownerByIdentity.has(key))ownerByIdentity.set(key,user)}if(user.isSpoc)for(const teamId of user.teamIds||[])if(!teamSpocByTeamId.has(String(teamId)))teamSpocByTeamId.set(String(teamId),user)});
  const findActiveTeamUser=(id,teamId)=>{const user=usersById.get(String(id||''));return user&&user.active!==false&&(user.teamIds||[]).includes(teamId)?user:null};
  const rawInventory=[];
  await forEachWithYield(db.inventory||[],item=>{if(scanInventoryItemIds?scanInventoryItemIds.has(String(item.id||'')):(!scanComponents||scanComponents.has(norm(item.component)))){ensureInventoryMonitoringStart(item);rawInventory.push({...item,scope:'product'})}});
  await forEachWithYield(db.onPremInventory||[],item=>{if(scanInventoryItemIds?scanInventoryItemIds.has(String(item.id||'')):(!scanComponents||scanComponents.has(norm(item.component)))){ensureInventoryMonitoringStart(item);rawInventory.push({...item,scope:'onprem'})}});
  const inventoryByKey=new Map();
  const monitoringInventoryById=new Map(rawInventory.map(item=>[String(item.id||''),item]));
  for(const previous of allPreviousResults){const monitoredItem=monitoringInventoryById.get(String(previous.inventoryItemId||''));if(monitoredItem)previous.monitoringWindowState=isAdvisoryInMonitoringWindow(previous,monitoredItem)?'Current':'Historical'}
  await forEachWithYield(rawInventory,item=>{const master=productByName.get(norm(item.product)),productId=String(item.productId||item.productMasterId||master?.id||norm(item.product)),key=[productId,norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');inventoryByKey.set(key,{...item,productId})});
  const out=[],allInventory=[...inventoryByKey.values()],inventoryByComponent=new Map(),discoveryBatchIdsByComponent=new Map();
  const discoveryBatchIdFor = item => {
   const key=[String(item.id||''),String(item.productId||''),norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');
   if(!discoveryBatchIdsByComponent.has(key))discoveryBatchIdsByComponent.set(key,'DB-'+crypto.randomUUID().replace(/-/g,'').slice(0,12).toUpperCase());
   return discoveryBatchIdsByComponent.get(key);
  };
  await forEachWithYield(allInventory,item=>{for(const key of impactIdentityKeys(item,norm,true)){let list=inventoryByComponent.get(key);if(!list){list=[];inventoryByComponent.set(key,list)}if(!list.includes(item))list.push(item)}});
 for(const a of scanAdvisories){if(__impactScanned%25===0){updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);await yieldToEventLoop()}
  const component=norm(a.component),hitItems=new Map();for(const key of impactIdentityKeys(a,norm))for(const item of inventoryByComponent.get(key)||[]){const identity=[item.productId,norm(item.component),norm(item.environment||'unspecified'),norm(item.scope||'product')].join('|');hitItems.set(identity,item)}const hits=[...hitItems.values()];
  if(!hits.length){
   if(scanInventoryItemIds){__impactScanned++;continue}
   const trackingKey=[String(a.cve||a.advisoryId||a.id||'').trim().toUpperCase(),'NO_INVENTORY',norm(a.component),'unspecified','product'].join('|');
   const legacy=[String(a.cve||a.advisoryId||a.id||'').trim().toUpperCase(),'—','—','unspecified','product'].join('|');
   const old=previousByTracking.get(trackingKey)||previousByLegacy.get(legacy);
   out.push({id:old?.id||crypto.randomUUID(),trackingKey,advisoryId:a.advisoryId||a.id,cve:a.cve,component:a.component,severity:a.severity,cvss:a.cvss,epss:a.epss,epssPercentile:a.epssPercentile,epssDate:a.epssDate,description:a.description||'',publishedDate:a.publishedDate||a.publishedAt||'',lastModifiedDate:a.lastModifiedDate||'',source:a.source||'',discoverySources:a.discoverySources||[],affected:a.affected||'',fixed:a.fixed||'',url:a.url||'',references:a.references||[],product:'—',matched:'—',version:'',environment:'unspecified',verdict:'NO PRODUCT USES THIS COMPONENT',versionCheck:'No exact inventory match',status:'N/A',notes:old?.notes||'',teamId:'',assignedTo:'',scope:'product',lastSeenAt:new Date().toISOString()});
  }
  for(const i of hits){if(!isAdvisoryInMonitoringWindow(a,i)){const skippedKey=resultTrackingKey(a.cve||a.advisoryId||a.id,i),skippedLegacy=legacyResultTrackingKey({cve:a.cve||a.advisoryId||a.id,product:i.product,matched:i.component,environment:i.environment,scope:i.scope||'product'}),previous=previousByTracking.get(skippedKey)||previousByLegacy.get(skippedLegacy);if(previous)out.push({...previous,monitoringWindowState:'Historical'});continue}__impactMatches++;if(__impactMatches%200===0){updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);await new Promise(resolve=>setImmediate(resolve))}
   const matchConfidence=impactIdentityMatch(a,i,norm),v=assess(a,i,matchConfidence),trackingKey=resultTrackingKey(a.cve||a.advisoryId||a.id,i),legacy=legacyResultTrackingKey({cve:a.cve||a.advisoryId||a.id,product:i.product,matched:i.component,environment:i.environment,scope:i.scope||'product'}),old=previousByTracking.get(trackingKey)||previousByLegacy.get(legacy),productMaster=productByName.get(norm(i.product)),teamId=i.teamId||productMaster?.teamId||old?.teamId||'',owner=ownerByIdentity.get(norm(i.owner))||null,productSpoc=findActiveTeamUser(i.spocId||productMaster?.spocId,teamId),teamSpoc=teamSpocByTeamId.get(String(teamId)),assignedTo=productSpoc?.id||teamSpoc?.id||owner?.id||old?.assignedTo||'';
   const actionable=isActionableVerdict(v.verdict), fixedVersion=String(a.fixed||old?.fixed||'').trim(), reportedPatchedVersion=String(old?.patchedVersion||'').trim(), simpleVersion=/^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$/, reportedVersionComparable=simpleVersion.test(reportedPatchedVersion), fixedVersionComparable=simpleVersion.test(fixedVersion), inventoryVersionComparable=simpleVersion.test(String(i.version||'').trim()), fixedVersionConfirmed=v.versionCheck==='Version is at or above fixed version', rangeExclusionConfirmed=v.versionCheck==='Version is outside affected-version ranges', inventoryFixedConfirmed=fixedVersionComparable&&inventoryVersionComparable&&fixedVersionConfirmed&&verCmp(i.version,fixedVersion)>=0, reportedVersionReached=!!reportedPatchedVersion&&(reportedVersionComparable&&inventoryVersionComparable?verCmp(i.version,reportedPatchedVersion)>=0:norm(i.version)===norm(reportedPatchedVersion)), reportedPatchConfirmed=reportedVersionReached&&(rangeExclusionConfirmed||inventoryFixedConfirmed), oldStatus=old?.status||'', wasActionable=!!old&&isActionableVerdict(old.verdict), patchStatuses=['Patch Applied','Validation Pending','Patched','Verified Patched'];
   let status=oldStatus==='Patched'?'Patch Applied':(oldStatus||(actionable?'Open':'N/A')),autoReason='';
   if(v.verdict==='IMPACTED'||v.verdict==='LIKELY IMPACTED'){
    if(patchStatuses.includes(oldStatus)){status='Open';autoReason=oldStatus==='Verified Patched'?'The CVE is affected again based on the latest inventory version; the previously verified finding has been reopened for remediation.':'The latest inventory version is still within the affected range. The reported patch has not resolved this CVE.';}
    else if(!status||status==='N/A')status='Open';
   }else if(v.verdict==='VERIFY MATCH'){
    if(patchStatuses.includes(oldStatus)){status='Validation Pending';autoReason='The latest advisory does not contain enough affected-version information to confirm whether this reported version is safe.';}
    else if(!status||status==='N/A')status='Open';
   }else if(v.verdict==='NOT AFFECTED'){
    if(oldStatus==='Verified Patched'&&(reportedPatchConfirmed||(!reportedPatchedVersion&&inventoryFixedConfirmed)))status='Verified Patched';
    else if(reportedPatchConfirmed&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';
    else if(inventoryFixedConfirmed&&!reportedPatchedVersion&&(wasActionable||patchStatuses.includes(oldStatus)))status='Verified Patched';
    else if(patchStatuses.includes(oldStatus)){status='Validation Pending';autoReason='The inventory is outside the affected range, but the reported version has not been matched to sufficient verification evidence.';}
    else if(wasActionable){status='Not Affected';autoReason='The latest inventory version is outside the affected version range.';}
    else if(!old)status='N/A';
   }
   const result={id:old?.id||crypto.randomUUID(),trackingKey,identifiedAt:old?.identifiedAt||new Date().toISOString(),inventoryItemId:i.id||'',productId:i.productId||productMaster?.id||'',componentId:i.componentId||norm(i.component),advisoryId:a.advisoryId||a.id,cve:a.cve,component:a.component,severity:a.severity,cvss:a.cvss,epss:a.epss,epssPercentile:a.epssPercentile,epssDate:a.epssDate,kev:a.kev,description:a.description||'',publishedDate:a.publishedDate||a.publishedAt||'',lastModifiedDate:a.lastModifiedDate||'',source:a.source||'',discoverySources:a.discoverySources||[],affected:a.affected||'',fixed:a.fixed||'',url:a.url||'',references:a.references||[],product:i.product,matched:i.component,version:i.version,monitoringStartedAt:i.monitoringStartedAt,monitoringWindowState:'Current',versionCheck:v.versionCheck,verdict:v.verdict,owner:i.owner,usedFor:i.usedFor,environment:i.environment,teamId,assignedTo,scope:i.scope||'product',status,notes:old?.notes||'',patchedVersion:reportedPatchedVersion,patchReportedAt:old?.patchReportedAt||'',patchReportedBy:old?.patchReportedBy||'',patchVerificationStatus:status==='Verified Patched'?'Verified against vendor fixed version and current inventory':(status==='Validation Pending'?autoReason:(reportedPatchedVersion?(actionable?'Awaiting inventory update to reported patched version':'Awaiting inventory confirmation'):'Not submitted')),...discoveryReviewMetadata(old,old?.discoveryBatchId||(!old?discoveryBatchIdFor(i):'')),priority:priorityFor({cvss:a.cvss,epss:a.epss,kev:a.kev}),exploitationSignal:exploitationSignal({cvss:a.cvss,epss:a.epss,kev:a.kev}),lastSeenAt:new Date().toISOString(),verifiedAt:status==='Verified Patched'?(old?.verifiedAt||new Date().toISOString()):'',verifiedVersion:status==='Verified Patched'?i.version:'',reopenedAt:status==='Open'&&oldStatus==='Verified Patched'?new Date().toISOString():(old?.reopenedAt||''),reopenReason:status==='Open'&&oldStatus==='Verified Patched'?'Latest inventory version is affected again.':(old?.reopenReason||'')};
   if(status!==oldStatus&&old){
    logAutomaticRemediationChange(result,oldStatus,status,autoReason||'The latest CVE advisory and inventory version were re-evaluated during the impact scan.');if(['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(status||''))&&!['Verified Patched','Not Affected','Accepted risk','False positive','N/A'].includes(String(oldStatus||'')))appendRemediationAudit(result,'Finding closed',{previousStatus:oldStatus,status,changedBy:'System - automated CVE verification',reason:status==='Verified Patched'?'The latest inventory/CVE verification confirmed the patch.':'The latest impact scan moved the finding to a terminal status.'});
   }
   queueAutomaticAffectedEmail(result,old);if(!old){appendRemediationAudit(result,'Finding identified',{status:result.status||'Open',changedBy:'System - impact scan'});if(result.assignedTo){result.assignedAt=new Date().toISOString();appendRemediationAudit(result,'Assigned',{newAssignee:(usersById.get(String(result.assignedTo||''))||{}).displayName||result.assignedTo,status:result.status||'Open',changedBy:'System - automatic ownership resolution',reason:'Owner selected using the existing Product SPOC, Team SPOC and inventory-owner rules.'})}}else if(String(old.assignedTo||'')!==String(result.assignedTo||'')||String(old.teamId||'')!==String(result.teamId||'')){result.assignedAt=new Date().toISOString();appendRemediationAudit(result,old.assignedTo||old.teamId?'Reassigned':'Assigned',{previousAssignee:(usersById.get(String(old.assignedTo||''))||{}).displayName||old.assignedTo||'Unassigned',newAssignee:(usersById.get(String(result.assignedTo||''))||{}).displayName||result.assignedTo||'Unassigned',status:result.status||'Open',changedBy:'System - automatic ownership resolution'})}
out.push(result);
  }
  __impactScanned++;a.scanStatus='Scanned';if(__impactScanned%5===0||__impactScanned===__impactTotal)updateImpactScanProgress(__impactScanned,__impactTotal,__impactMatches);a.lastScanned=new Date().toISOString();
 }
 if(options.source==='feed-refresh'){
  const replacedKeys=new Set(out.flatMap(row=>[String(row.id||''),String(row.trackingKey||'')]).filter(Boolean));
  db.results=[...allPreviousResults.filter(row=>!replacedKeys.has(String(row.id||''))&&!replacedKeys.has(String(row.trackingKey||''))),...out];
 }else if(scanComponents||scanInventoryItemIds){
  const retainedResults=[];
  await forEachWithYield(allPreviousResults,row=>{
   const selectedById=scanInventoryItemIds&&scanInventoryItemIds.has(String(row.inventoryItemId||''));
   const selectedByName=scanComponents&&(scanComponents.has(norm(row.component))||scanComponents.has(norm(row.matched)));
   if(!selectedById&&!selectedByName)retainedResults.push(row);
  });
  db.results=[...retainedResults,...out];
 }else db.results=out;

 // Recompute primary assignment priority across the complete result set after
 // both full and targeted scans. Older unresolved CVEs remain in the queue;
 // only the newest unresolved Critical CVE per inventory/deployment track is primary.
 db.results=prioritizeCriticalCveAssignments(db.results,{isActionableVerdict});
 db.results=prioritizeComponentRemediation(db.results,{isActionableVerdict});
 db.results=assignComponentRemediationCycles(db.results,{isActionableVerdict,trackKeyFor:componentTrackKey});
 saveDb();
 if(typeof flushPersistence==='function')await flushPersistence();
 processImpactEmailOutbox().catch(()=>{});return out;

  }

  return { scan };
}

module.exports = { createImpactScanner, impactIdentityKeys, impactIdentityMatch, buildAdvisoryIdentityIndex };
