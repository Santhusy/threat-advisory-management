(function(){
 var busy=false;
 async function refreshVisibleModuleData(){
  var active=document.querySelector('.page.active');
  if(!active)return false;
  var pageId=active.id;
  if(pageId==='dashboard'){
   if(typeof reload==='function')await reload();
   window.__threaviseKnownWorkspaceRevision=String(db.updatedAt||'');
  }else if(pageId==='products'){
   var inventoryPanel=document.querySelector('#products [data-module-panel="inventory"]');
   if(inventoryPanel&&!inventoryPanel.hidden&&typeof renderInventoryTable==='function')await renderInventoryTable();
   else if(typeof renderProducts==='function')await renderProducts();
  }else if(pageId==='inventory'&&typeof loadInventoryData==='function')await loadInventoryData();
  else if(pageId==='results'&&typeof renderImpactResultsTable==='function')await renderImpactResultsTable();
  else if(pageId==='feeds'){
   if(typeof loadThreatSourceStatus==='function')await loadThreatSourceStatus();
   if(typeof loadCertInLatest==='function')await loadCertInLatest();
   if(typeof loadEpssStatus==='function')await loadEpssStatus();
  }else if(pageId==='sources'&&typeof loadSources==='function')await loadSources();
  else if(pageId==='queue'){
   if(typeof loadQueue==='function')await loadQueue();
   if(typeof loadImpactNotificationControls==='function')await loadImpactNotificationControls();
  }else if((pageId==='users'||pageId==='teams')&&typeof loadAdmin==='function')await loadAdmin();
  else if(pageId==='priority'&&typeof loadPriority==='function')await loadPriority();
  else if(pageId==='reports'&&typeof loadThreaviseReports==='function')await loadThreaviseReports();
  else if(pageId==='configurations'&&typeof loadAuthConfiguration==='function')await loadAuthConfiguration();
  return true;
 }
 window.refreshVisibleModuleData=refreshVisibleModuleData;

 async function refreshCurrentPage(){
  if(busy||!token||document.hidden||window.__threaviseRefreshGate?.paused)return;
  var app=document.getElementById('app');if(!app||app.classList.contains('hidden'))return;
  var active=document.querySelector('.page.active');if(!active)return;
  var modalHost=document.getElementById('modalHost');if(modalHost&&modalHost.querySelector('.modal'))return;
  var focused=document.activeElement;
  if(focused&&active.contains(focused)&&focused.matches('input,textarea,select,[contenteditable=true]'))return;
  busy=true;
  try{
   var states=await Promise.all([feedSafeApiRequest('/api/feeds/status'),feedSafeApiRequest('/api/scan/status')]);
   var scan=states[1],scanBusy=!!scan.running||!!scan.queued||scan.status==='Queued'||scan.status==='Running';
   if(states[0].running||scanBusy){
    if(window.__threaviseRefreshGate)window.__threaviseRefreshGate.paused=true;
    return;
   }
   if(window.__threaviseRefreshGate)window.__threaviseRefreshGate.paused=false;
   var pageId=active.id;
   if(pageId==='dashboard'){
    var revision=await feedSafeApiRequest('/api/workspace/revision');
    var latestRevision=String(revision.updatedAt||'');
    var knownRevision=String(window.__threaviseKnownWorkspaceRevision||db.updatedAt||'');
    if(latestRevision&&latestRevision!==knownRevision)await refreshVisibleModuleData();
   }else{
    // Each non-dashboard module uses its own bounded API. Do not download the
    // entire advisory/results workspace just to refresh a page.
    await refreshVisibleModuleData();
   }
  }catch(err){console.warn('Automatic page refresh skipped:',err&&err.message||err)}
  finally{busy=false}
 }
 document.querySelectorAll('.nav button').forEach(button=>button.addEventListener('click',function(){
  var pageId=button.dataset.page;
  if(pageId==='feeds'){
   Promise.allSettled([
    typeof loadFeedConfig==='function'?loadFeedConfig():Promise.resolve(),
    typeof loadThreatSourceStatus==='function'?loadThreatSourceStatus():Promise.resolve(),
    typeof loadCertInLatest==='function'?loadCertInLatest():Promise.resolve()
   ]);
  }else if(pageId==='sources'&&typeof loadSources==='function')void loadSources();
  else if(pageId==='queue'){
   if(typeof loadQueue==='function')void loadQueue();
   if(typeof loadImpactNotificationControls==='function')void loadImpactNotificationControls();
  }else if((pageId==='users'||pageId==='teams')&&typeof loadAdmin==='function')void loadAdmin();
  else if(pageId==='priority'&&typeof loadPriority==='function')void loadPriority();
  else if(pageId==='configurations'&&typeof loadAuthConfiguration==='function')void loadAuthConfiguration();
 }));
 window.setInterval(refreshCurrentPage,30000);
 window.addEventListener('focus',refreshCurrentPage);
 document.addEventListener('visibilitychange',function(){if(!document.hidden)refreshCurrentPage()});
 window.addEventListener('online',refreshCurrentPage);
})();function updateImpactNotificationHint(){const enabled=!!document.getElementById('impactEmailsEnabled')?.checked,hint=document.getElementById('impactEmailBehaviorHint'),button=document.getElementById('sendImpactReminderButton');if(hint)hint.innerHTML=enabled?'<b>Enabled:</b> When an impact scan identifies a component as IMPACTED or LIKELY IMPACTED, an email is sent automatically to its resolved owner (Product SPOC, Team SPOC or inventory owner). Admins can also send manual reminders. No advisory assignment is required.':'<b>Disabled:</b> Impact scans continue and findings remain visible in Impact Results, but automatic emails and manual reminders are not sent. Pending emails are blocked. Turn this setting ON to resume email notifications.';if(button)button.disabled=!enabled}
async function loadImpactNotificationControls(){try{const [cfg,userData]=await Promise.all([api('/api/admin/impact-email-settings'),api('/api/assignees')]);users=userData.users||users;const settings=cfg.settings||{};document.getElementById('impactEmailsEnabled').checked=!!settings.enabled;document.getElementById('impactSmtpStatus').textContent=cfg.smtpConfigured?'SMTP is configured. Email delivery is available.':'SMTP is not configured. A Super Admin must configure and test SMTP before emails can be delivered.';document.getElementById('impactReminderTeam').innerHTML='<option value="">Not selected</option>'+teams.map(t=>'<option value="'+esc(t.id)+'">'+esc(t.name)+'</option>').join('');document.getElementById('impactReminderUser').innerHTML='<option value="">Not selected</option>'+users.filter(u=>u.active!==false).map(u=>'<option value="'+esc(u.id)+'">'+esc(u.displayName||u.username)+' ('+esc(u.email||'no email')+')</option>').join('');updateImpactNotificationHint()}catch(e){const el=document.getElementById('impactSettingsMessage');if(el)el.textContent='Could not load settings: '+e.message}}
async function saveImpactNotificationSettings(){const payload={enabled:document.getElementById('impactEmailsEnabled').checked};try{const r=await api('/api/admin/impact-email-settings',payload);document.getElementById('impactEmailsEnabled').checked=!!r.settings.enabled;document.getElementById('impactSettingsMessage').textContent='Settings saved. Email notifications and manual reminders are '+(r.settings.enabled?'ENABLED':'DISABLED')+'.';document.getElementById('impactSmtpStatus').textContent=r.smtpConfigured?'SMTP is configured. Email delivery is available.':'SMTP is not configured. A Super Admin must configure and test SMTP before emails can be delivered.';updateImpactNotificationHint()}catch(e){document.getElementById('impactSettingsMessage').textContent='Could not save settings: '+e.message}}
async function sendImpactReminder(){if(!document.getElementById('impactEmailsEnabled').checked){document.getElementById('impactReminderMessageStatus').textContent='Email notifications are disabled. Enable them before sending a reminder.';return}const teamId=document.getElementById('impactReminderTeam').value,userId=document.getElementById('impactReminderUser').value,message=document.getElementById('impactReminderMessage').value,subject=document.getElementById('impactReminderSubject').value;if((teamId&&userId)||(!teamId&&!userId)){document.getElementById('impactReminderMessageStatus').textContent='Select either one team or one user.';return}try{const r=await api('/api/admin/impact-reminder',{teamId,userId,message,subject});document.getElementById('impactReminderMessageStatus').textContent='Reminder queued for '+r.queued+' recipient(s).';document.getElementById('impactReminderMessage').value=''}catch(e){document.getElementById('impactReminderMessageStatus').textContent='Could not send reminder: '+e.message}}
document.querySelector('[data-page="queue"]')?.addEventListener('click',loadImpactNotificationControls);
/* impact-email-notifications-ui-v1 */
