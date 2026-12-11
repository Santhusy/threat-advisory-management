'use strict';

const crypto = require('node:crypto');
const { norm } = require('../domain/versioning');

/* threavise-coordinated-scan-debounce-v1 */

function createImpactScanScheduler({ getSettings, saveSettings, isFeedRunBusy, scan, onIdle = () => {} }) {
  if (typeof getSettings !== 'function' || typeof saveSettings !== 'function' ||
      typeof isFeedRunBusy !== 'function' || typeof scan !== 'function') {
    throw new TypeError('Impact scan scheduler requires settings, persistence, feed state and scan dependencies.');
  }
  const settings = getSettings();

let impactScanActive=false,impactScanScheduled=false,impactScanPending=false,impactScanTimer=null,impactScanWaiters=[];
const restoredImpactScanJob=settings.impactScanJobStatus&&typeof settings.impactScanJobStatus==='object'?settings.impactScanJobStatus:null;
function recoveredComponents(job){const current=job?.components,pending=job?.pendingComponents;if(pending===undefined)return current===undefined?null:current;if(current===null||pending===null)return null;return [...new Set([...(current||[]),...(pending||[])])]}
let impactScanJobStatus=restoredImpactScanJob?{...restoredImpactScanJob,status:['Queued','Running'].includes(restoredImpactScanJob.status)?'Queued':restoredImpactScanJob.status,queued:['Queued','Running'].includes(restoredImpactScanJob.status),running:false,components:recoveredComponents(restoredImpactScanJob),pendingComponents:undefined,pendingDueAt:null,waitingForFeeds:false,dueAt:restoredImpactScanJob.pendingDueAt||restoredImpactScanJob.dueAt||new Date().toISOString(),progress:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.progress)||0,scanned:['Queued','Running'].includes(restoredImpactScanJob.status)?0:Number(restoredImpactScanJob.scanned)||0,lastError:['Queued','Running'].includes(restoredImpactScanJob.status)?'Resuming an interrupted impact scan.':''}:{jobId:null,status:'Idle',queued:false,running:false,progress:0,scanned:0,total:0,matches:0,components:null,pendingComponents:undefined,pendingDueAt:null,dueAt:null,waitingForFeeds:false,source:'',imported:0,product:'',startedAt:null,lastCompletedAt:null,lastError:''};
function impactScanStatusSnapshot(){return {...impactScanJobStatus}}
function persistImpactScanStatus(){settings.impactScanJobStatus=impactScanStatusSnapshot();try{saveSettings()}catch(error){console.error('Could not persist impact scan status:',error.message)}}
function updateImpactScanProgress(scanned,total,matches){if(!impactScanActive)return;impactScanJobStatus={...impactScanJobStatus,scanned:Number(scanned)||0,total:Number(total)||0,matches:Number(matches)||0,progress:total?Math.min(99,Math.floor(Number(scanned||0)/Number(total)*100)):0}}
function normalizeImpactScanComponents(value){return Array.isArray(value)&&value.length?[...new Set(value.map(norm).filter(Boolean))]:null}
function mergeImpactScanComponents(current,incoming){if(current===null||incoming===null)return null;return [...new Set([...(current||[]),...(incoming||[])])]}
function settleImpactScanWaiters(error){const waiters=impactScanWaiters.splice(0);for(const waiter of waiters){if(error)waiter.reject(error);else waiter.resolve(impactScanStatusSnapshot())}}
function waitForImpactScanJob(jobId){if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Completed')return Promise.resolve(impactScanStatusSnapshot());if(impactScanJobStatus.jobId===jobId&&impactScanJobStatus.status==='Failed')return Promise.resolve(impactScanStatusSnapshot());return new Promise((resolve,reject)=>impactScanWaiters.push({jobId,resolve,reject}))}
function inventoryChangeDebounceMs(components,source){if(process.env.TREAVISE_SCAN_TEST_MODE==='1')return 25;return source==='inventory-single-change'||normalizeImpactScanComponents(components).length<=1?500:300000}
function queueInventoryChangeScan(productName,components,source='inventory-change',imported=0){return queueImpactScanJob({source,imported:Number(imported)||0,product:String(productName||''),components:normalizeImpactScanComponents(components),debounceMs:inventoryChangeDebounceMs(components,source)})}
function queueInventoryUploadScan(imported,productName,components){return queueInventoryChangeScan(productName,components,'inventory-upload',imported)}
function queueImpactScanJob(meta={}){
 const components=Object.prototype.hasOwnProperty.call(meta,'components')?normalizeImpactScanComponents(meta.components):null,dueAt=new Date(Date.now()+Math.max(0,Number(meta.debounceMs)||0)).toISOString();
 if(impactScanActive){impactScanPending=true;const pendingComponents=mergeImpactScanComponents(impactScanJobStatus.pendingComponents,components),pendingSource=meta.source&&meta.source!=='feed-refresh'?meta.source:(impactScanJobStatus.pendingSource||meta.source||impactScanJobStatus.source);impactScanJobStatus={...impactScanJobStatus,queued:true,pendingComponents,pendingSource,pendingDueAt:dueAt,pendingImported:(Number(impactScanJobStatus.pendingImported)||0)+(Number(meta.imported)||0),pendingProduct:String(meta.product||impactScanJobStatus.pendingProduct||'')};persistImpactScanStatus();return impactScanStatusSnapshot()}
 if(impactScanScheduled||impactScanJobStatus.status==='Queued'){const mergedComponents=mergeImpactScanComponents(impactScanJobStatus.components,components),existingSource=impactScanJobStatus.source||'manual',incomingSource=meta.source||existingSource,mergedSource=incomingSource!=='feed-refresh'?incomingSource:existingSource;impactScanJobStatus={...impactScanJobStatus,...meta,components:mergedComponents,source:mergedSource,dueAt,queued:true,running:false,waitingForFeeds:false,lastError:''};persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot()}
 impactScanPending=false;impactScanJobStatus={...impactScanJobStatus,...meta,jobId:crypto.randomUUID(),status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0,components,pendingComponents:undefined,pendingDueAt:null,dueAt,waitingForFeeds:false,source:meta.source||'manual',imported:Number(meta.imported)||0,product:String(meta.product||''),startedAt:null,lastError:''};persistImpactScanStatus();scheduleImpactScanJob();return impactScanStatusSnapshot();
}
function scheduleImpactScanJob(){if(impactScanActive||impactScanJobStatus.status!=='Queued')return;if(impactScanTimer){clearTimeout(impactScanTimer);impactScanTimer=null}impactScanScheduled=false;if(isFeedRunBusy()){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true};persistImpactScanStatus();return}const due=Date.parse(impactScanJobStatus.dueAt||'')||Date.now(),delay=Math.max(0,due-Date.now());impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:false,queued:true};impactScanScheduled=true;persistImpactScanStatus();impactScanTimer=setTimeout(()=>{impactScanTimer=null;impactScanScheduled=false;if(isFeedRunBusy()){impactScanJobStatus={...impactScanJobStatus,waitingForFeeds:true,queued:true};persistImpactScanStatus();return}void runImpactScanJob()},delay);if(impactScanTimer&&typeof impactScanTimer.unref==='function')impactScanTimer.unref()}
async function runImpactScanJob(){if(impactScanActive||isFeedRunBusy()||impactScanJobStatus.status!=='Queued')return;impactScanActive=true;impactScanScheduled=false;impactScanJobStatus={...impactScanJobStatus,status:'Running',queued:false,running:true,waitingForFeeds:false,progress:0,scanned:0,total:0,matches:0,startedAt:new Date().toISOString(),lastError:''};persistImpactScanStatus();try{let passes=0;while(true){impactScanPending=false;const components=impactScanJobStatus.components;impactScanJobStatus={...impactScanJobStatus,queued:false,running:true,progress:0,scanned:0,total:0,matches:0};persistImpactScanStatus();await scan(components?{components,source:impactScanJobStatus.source}:{source:impactScanJobStatus.source});if(!impactScanPending)break;passes++;if(passes>=8)throw new Error('Inventory is changing repeatedly. Wait for uploads to finish and run the scan again.');impactScanJobStatus={...impactScanJobStatus,components:impactScanJobStatus.pendingComponents,source:impactScanJobStatus.pendingSource||impactScanJobStatus.source,pendingSource:undefined,pendingComponents:undefined,dueAt:impactScanJobStatus.pendingDueAt||new Date().toISOString(),pendingDueAt:null,imported:Number(impactScanJobStatus.pendingImported)||impactScanJobStatus.imported,product:String(impactScanJobStatus.pendingProduct||impactScanJobStatus.product),pendingImported:0,pendingProduct:'',status:'Queued',queued:true,running:false,progress:0,scanned:0,total:0,matches:0};persistImpactScanStatus();break}if(!impactScanPending){impactScanJobStatus={...impactScanJobStatus,status:'Completed',queued:false,running:false,waitingForFeeds:false,progress:100,lastCompletedAt:new Date().toISOString(),dueAt:null,lastError:''};persistImpactScanStatus();settleImpactScanWaiters(null)}}catch(error){impactScanJobStatus={...impactScanJobStatus,status:'Failed',queued:false,running:false,waitingForFeeds:false,lastError:String(error&&error.message||error||'Impact scan failed.'),lastCompletedAt:new Date().toISOString(),dueAt:null};persistImpactScanStatus();settleImpactScanWaiters(new Error(impactScanJobStatus.lastError))}finally{impactScanActive=false;try{onIdle()}catch(error){console.error('Impact scan idle callback failed:',error.message)}if(impactScanJobStatus.status==='Queued')scheduleImpactScanJob()}}

  function resume() {
    if (impactScanJobStatus.status === 'Queued') scheduleImpactScanJob();
  }

  return {
    snapshot: impactScanStatusSnapshot,
    status: impactScanStatusSnapshot,
    isActive: () => impactScanActive,
    updateProgress: updateImpactScanProgress,
    queueInventoryUploadScan,
    queueInventoryChangeScan,
    queueImpactScanJob,
    waitForJob: waitForImpactScanJob,
    schedule: scheduleImpactScanJob,
    resume
  };
}

module.exports = { createImpactScanScheduler };
