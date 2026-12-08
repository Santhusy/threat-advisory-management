(function(){
'use strict';
const IDLE_TIMEOUT_MS=5*60*1000;
const HEARTBEAT_INTERVAL_MS=10*1000;
const LAST_ACTIVITY_KEY='tas_last_activity';
let cleanup=null;

function startMonitor(){
 if(cleanup||!localStorage.getItem('tas_token'))return;
 let lastActivityAt=Number(localStorage.getItem(LAST_ACTIVITY_KEY))||Date.now();
 let lastStorageWriteAt=0,lastHeartbeatAt=0,idleTimer=null,logoutStarted=false;
 localStorage.setItem(LAST_ACTIVITY_KEY,String(lastActivityAt));

 function latestActivity(){
  const shared=Number(localStorage.getItem(LAST_ACTIVITY_KEY));
  if(Number.isFinite(shared)&&shared>lastActivityAt)lastActivityAt=shared;
  return lastActivityAt;
 }
 function stopMonitor(){
  if(idleTimer!==null)window.clearTimeout(idleTimer);
  for(const eventName of activityEvents)window.removeEventListener(eventName,recordActivity);
  window.removeEventListener('storage',handleStorageActivity);
  window.removeEventListener('focus',recordActivity);
  document.removeEventListener('visibilitychange',checkOnReturn);
  window.removeEventListener('threavise:logout',stopMonitor);
  cleanup=null;
 }
 async function logoutForInactivity(){
  if(logoutStarted)return;
  logoutStarted=true;
  stopMonitor();
  if(typeof window.logout==='function')await window.logout(true);
  const message='You were signed out automatically after 5 minutes of inactivity.';
  const error=document.getElementById('authError');
  if(error){error.textContent=message;error.classList.remove('hidden')}
 }
 function scheduleIdleCheck(){
  if(idleTimer!==null)window.clearTimeout(idleTimer);
  const remaining=IDLE_TIMEOUT_MS-(Date.now()-latestActivity());
  if(remaining<=0){void logoutForInactivity();return}
  idleTimer=window.setTimeout(scheduleIdleCheck,remaining);
 }
 function sendHeartbeat(now){
  if(now-lastHeartbeatAt<HEARTBEAT_INTERVAL_MS)return;
  lastHeartbeatAt=now;
  if(typeof window.api==='function')window.api('/api/session/activity',{},'POST').catch(error=>{
   if(error&&error.status===401)void logoutForInactivity();
  });
 }
 function recordActivity(){
  if(logoutStarted)return;
  const now=Date.now(),previous=latestActivity();
  if(now-previous>=IDLE_TIMEOUT_MS){void logoutForInactivity();return}
  lastActivityAt=now;
  if(now-lastStorageWriteAt>=1000){localStorage.setItem(LAST_ACTIVITY_KEY,String(now));lastStorageWriteAt=now}
  scheduleIdleCheck();
  sendHeartbeat(now);
 }
 function handleStorageActivity(event){
  if(event.key!==LAST_ACTIVITY_KEY||!event.newValue)return;
  const shared=Number(event.newValue);
  if(!Number.isFinite(shared)||shared<=lastActivityAt)return;
  lastActivityAt=shared;
  scheduleIdleCheck();
 }
 function checkOnReturn(){
  if(document.visibilityState==='visible')scheduleIdleCheck();
 }
 const activityEvents=['pointerdown','pointermove','keydown','touchstart','wheel','scroll'];
 for(const eventName of activityEvents)window.addEventListener(eventName,recordActivity,{passive:true});
 window.addEventListener('storage',handleStorageActivity);
 window.addEventListener('focus',recordActivity);
 document.addEventListener('visibilitychange',checkOnReturn);
 window.addEventListener('threavise:logout',stopMonitor);
 cleanup=stopMonitor;
 scheduleIdleCheck();
}

window.addEventListener('threavise:login',startMonitor);
if(document.getElementById('app')&&!document.getElementById('app').classList.contains('hidden'))startMonitor();
})();