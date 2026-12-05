'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = process.cwd();

// 1) Server-side scheduled feed refresh: 10-minute default, configurable from 10 to 1440.
{
  const file = path.join(root, 'server.js');
  let src = fs.readFileSync(file, 'utf8');

  if (!src.includes('feed-refresh-10m-default-v1')) {
    src = src.replace('refreshMinutes:60,', 'refreshMinutes:10,');
    src = src.replace(
      'settings.refreshMinutes=settings.refreshMinutes??60;',
      "settings.refreshMinutes=settings.refreshMinutes??10;if(!settings.feedRefreshDefaultMigratedV1){if(Number(settings.refreshMinutes)===60)settings.refreshMinutes=10;settings.feedRefreshDefaultMigratedV1=true;}"
    );
    src = src.replace(/Math\.max\(15,\s*Number\(settings\.refreshMinutes\)\s*\|\|\s*(?:60|30)\)/g, 'Math.max(10,Number(settings.refreshMinutes)||10)');
    src = src.replace(/Number\(settings\.refreshMinutes\)\|\|(?:60|30)/g, 'Number(settings.refreshMinutes)||10');
    src = src.replace('mins<15||mins>1440', 'mins<10||mins>1440');
    src = src.replace('Number(b.refreshMinutes)<15||Number(b.refreshMinutes)>1440', 'Number(b.refreshMinutes)<10||Number(b.refreshMinutes)>1440');
    src = src.replaceAll('between 15 and 1440 minutes', 'between 10 and 1440 minutes');
    const scheduleStart = src.indexOf("if(req.method==='GET'&&u.pathname==='/api/schedule')");
    const scheduleEnd = src.indexOf("if(req.method==='GET'&&u.pathname==='/api/certin-latest')", scheduleStart);
    if (scheduleStart < 0 || scheduleEnd < 0) {
      throw new Error('Feed refresh enhancement failed: schedule API routes were not found');
    }
    const block = src.slice(scheduleStart, scheduleEnd);
    if (!block.includes('mins<10') || !block.includes('refreshMinutes:Number(settings.refreshMinutes)||10')) {
      throw new Error('Feed refresh enhancement failed: 10-minute schedule validation/default was not applied');
    }
    src = src.slice(0, scheduleStart) + '/* feed-refresh-10m-default-v1 */\n' + block + src.slice(scheduleEnd);
    fs.writeFileSync(file, src);
    console.log('Set scheduled feed refresh default to 10 minutes and admin-configurable range to 10-1440 minutes');
  }

  const schedulerStart = src.indexOf('function configureAutoRefresh(){');
  const schedulerEnd = src.indexOf('\nconfigureAutoRefresh();', schedulerStart);
  if (schedulerStart < 0 || schedulerEnd < 0) {
    throw new Error('Feed refresh enhancement failed: scheduler function was not found');
  }
  const scheduler = src.slice(schedulerStart, schedulerEnd);
  if (!scheduler.includes('Math.max(10,Number(settings.refreshMinutes)||10)')) {
    throw new Error('Feed refresh enhancement failed: scheduler does not enforce the 10-minute interval');
  }
  if (!src.includes('settings.autoRefresh=settings.autoRefresh??true;')) {
    throw new Error('Feed refresh enhancement failed: automatic refresh default should remain enabled');
  }
}

// 2) UI: change the admin-configurable schedule minimum and validation to 10 minutes.
{
  const file = path.join(root, 'public/index.html');
  let html = fs.readFileSync(file, 'utf8');

  html = html.replace('id="cfgRefreshMinutes" type="number" min="15" max="1440"', 'id="cfgRefreshMinutes" type="number" min="10" max="1440"');
  html = html.replaceAll('interval<15||interval>1440', 'interval<10||interval>1440');
  html = html.replaceAll('between 15 and 1440 minutes', 'between 10 and 1440 minutes');
  html = html.replaceAll('whole number between 15 and 1440 minutes', 'whole number between 10 and 1440 minutes');

  if (!html.includes('id="cfgRefreshMinutes" type="number" min="10" max="1440"')) {
    throw new Error('Feed refresh enhancement failed: administrator interval input was not updated');
  }
  if (html.includes('interval<15||interval>1440')) {
    throw new Error('Feed refresh enhancement failed: a frontend schedule validator still rejects 10 minutes');
  }

  // 3) Refresh the currently open module's data; do not reload the browser page or overwrite active edits.
  const liveLines = [
    "(function(){",
    " var busy=false;",
    " async function refreshCurrentPage(){",
    "  if(busy||!token||document.hidden)return;",
    "  var app=document.getElementById('app');if(!app||app.classList.contains('hidden'))return;",
    "  var active=document.querySelector('.page.active');if(!active)return;",
    "  var modalHost=document.getElementById('modalHost');if(modalHost&&modalHost.querySelector('.modal'))return;",
    "  var focused=document.activeElement;if(focused&&active.contains(focused)&&focused.matches('input,textarea,select,[contenteditable=true]'))return;",
    "  busy=true;",
    "  try{",
    "   var latest=await feedSafeApiRequest('/api/data');",
    "   if(latest.updatedAt&&latest.updatedAt!==db.updatedAt){",
    "    db={...latest,advisories:Array.isArray(latest.advisories)?latest.advisories:[],inventory:Array.isArray(latest.inventory)?latest.inventory:[],results:Array.isArray(latest.results)?latest.results:[],products:Array.isArray(latest.products)?latest.products:[],teams:Array.isArray(latest.teams)?latest.teams:[]};",
    "    teams=db.teams||teams;notifications=Array.isArray(db.notifications)?db.notifications:[];",
    "    var count=document.getElementById('notifyCount');if(count)count.textContent=notifications.length;",
    "    render();",
    "   }",
    "   var pageId=active.id;",
    "   if(pageId==='products'&&typeof renderProducts==='function')renderProducts();",
    "   else if(pageId==='feeds'){if(typeof loadThreatSourceStatus==='function')await loadThreatSourceStatus();if(typeof loadCertInLatest==='function')await loadCertInLatest();}",
    "   else if(pageId==='sources'&&typeof loadSources==='function')await loadSources();",
    "   else if(pageId==='queue'&&typeof loadQueue==='function')await loadQueue();",
    "   else if((pageId==='users'||pageId==='teams')&&typeof loadAdmin==='function')await loadAdmin();",
    "   else if(pageId==='priority'&&typeof loadPriority==='function')await loadPriority();",
    "  }catch(err){console.warn('Automatic page refresh skipped:',err&&err.message||err)}",
    "  finally{busy=false}",
    " }",
    " window.setInterval(refreshCurrentPage,30000);",
    " window.addEventListener('focus',refreshCurrentPage);",
    " document.addEventListener('visibilitychange',function(){if(!document.hidden)refreshCurrentPage()});",
    " window.addEventListener('online',refreshCurrentPage);",
    "})();"
  ];
  const newLiveRefresh = liveLines.join('\n');

  const oldStart = html.indexOf('<script id="dashboard-live-refresh-script">');
  if (oldStart >= 0) {
    const oldEnd = html.indexOf('</script>', oldStart);
    if (oldEnd < 0) throw new Error('Feed refresh enhancement failed: existing live-refresh script was not closed');
    html = html.slice(0, oldStart) +
      '<script id="dashboard-live-refresh-script">' + newLiveRefresh + '</script>' +
      html.slice(oldEnd + '</script>'.length);
  } else {
    html = html.replace('</body>', '<script id="dashboard-live-refresh-script">' + newLiveRefresh + '</script></body>');
  }

  if (!html.includes('window.setInterval(refreshCurrentPage,30000)') ||
      !html.includes("api('/api/data')") ||
      !html.includes("pageId==='sources'") ||
      !html.includes("pageId==='queue'")) {
    throw new Error('Feed refresh enhancement failed: all-page live refresh script is incomplete');
  }

  const scripts = html.split('<script').slice(1).map((part, index) => {
    const open = part.indexOf('>'), close = part.indexOf('</script>');
    return open >= 0 && close > open ? part.slice(open + 1, close) : '';
  }).filter(x => x.trim());
  scripts.forEach((code, index) => new vm.Script(code, { filename: 'feed-page-auto-refresh-' + index + '.js' }));
  fs.writeFileSync(file, html);
  console.log('Extended automatic data refresh to active dashboard, product, inventory, impact, feed, source, queue, user, team and priority pages');
}

// Version bump.
{
  const file = path.join(root, 'package.json');
  if (fs.existsSync(file)) {
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    pkg.version = '4.8.9';
    fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + '\n');
  }
}
