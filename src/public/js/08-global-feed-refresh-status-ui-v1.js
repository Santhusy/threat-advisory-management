async function feedSafeApiRequest(path,body){const headers={};if(body===undefined&&['/api/feeds/status','/api/scan/status','/api/inventory-upload/status'].includes(path.split('?')[0]))headers['x-threavise-background']='1';if(body!==undefined)headers['content-type']='application/json';if(typeof token!=='undefined'&&token)headers.authorization='Bearer '+token;const response=await fetch(path,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body),credentials:'same-origin',cache:'no-store'});let payload={};try{payload=await response.json()}catch{}if(!response.ok){const error=new Error(payload.error||('Request failed ('+response.status+')'));error.status=response.status;throw error}return payload};(function globalFeedUi(){
   'use strict';
   if(window.__tasGlobalFeedRefreshUi)return;
   window.__tasGlobalFeedRefreshUi=true;
   var banner=null,wasRunning=false,pollBusy=false,hideTimer=null;
   function formatElapsed(started){if(!started)return '';var seconds=Math.max(0,Math.floor((Date.now()-new Date(started).getTime())/1000));if(!Number.isFinite(seconds))return '';var minutes=Math.floor(seconds/60),remaining=seconds%60;return minutes?minutes+'m '+remaining+'s':remaining+'s'}
   function ensureBanner(){
    if(banner&&document.body.contains(banner))return banner;
    banner=document.getElementById('globalFeedRefreshBanner');
    if(!banner){banner=document.createElement('div');banner.id='globalFeedRefreshBanner';banner.setAttribute('role','status');banner.setAttribute('aria-live','polite');banner.innerHTML='<i class="feed-refresh-spinner"></i><div class="feed-refresh-copy"><strong>Feed refresh is running</strong><small></small></div>';document.body.appendChild(banner)}
    return banner;
   }
   function show(state){
    var el=ensureBanner(),small=el.querySelector('small');
    el.classList.add('is-visible');el.querySelector('strong').textContent='Threat feed refresh in progress';
    var parts=[state.phase||'Refreshing enabled threat sources'];if(state.startedBy)parts.push('Started by '+state.startedBy);
    var elapsed=formatElapsed(state.startedAt);if(elapsed)parts.push('Running for '+elapsed);small.textContent=parts.join(' · ');
   }
   function hide(){if(banner)banner.classList.remove('is-visible')}
   async function poll(){
    if(pollBusy||typeof token==='undefined'||!token||typeof feedSafeApiRequest!=='function')return;
    pollBusy=true;
    try{
     var state=await feedSafeApiRequest('/api/feeds/status');
     if(state.running){if(hideTimer){clearTimeout(hideTimer);hideTimer=null}wasRunning=true;show(state)}
     else if(wasRunning){
      wasRunning=false;var el=ensureBanner(),small=el.querySelector('small');
      el.querySelector('strong').textContent=state.lastError?'Threat feed refresh failed':'Threat feed refresh completed';
      el.querySelector('.feed-refresh-spinner').style.display='none';
      small.textContent=state.lastError?state.lastError:(state.lastCompletedAt?'Completed '+new Date(state.lastCompletedAt).toLocaleTimeString():'Refresh completed');
      el.classList.add('is-visible');
      hideTimer=window.setTimeout(function(){hide();var spinner=el.querySelector('.feed-refresh-spinner');if(spinner)spinner.style.display='';hideTimer=null},6000);
     }
    }catch(e){hide()}
    finally{pollBusy=false}
   }
   function start(){poll();window.setInterval(poll,2000);window.addEventListener('focus',poll);document.addEventListener('visibilitychange',function(){if(!document.hidden)poll()})}
   if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start);else start();
  })();
