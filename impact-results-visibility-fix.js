'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = process.cwd();
const htmlFile = path.join(root, 'public/index.html');
let html = fs.readFileSync(htmlFile, 'utf8');

if (!html.includes('impact-results-visibility-recovery-v1')) {
  const start = html.indexOf('function page(p){');
  const end = html.indexOf('\nfunction pill(v)', start);
  if (start < 0 || end < 0) {
    throw new Error('Impact Results visibility fix failed: page navigation function not found');
  }

  const replacement = [
    '/* impact-results-visibility-recovery-v1 */',
    'function ensureImpactResultsPanel(){',
    " const section=document.getElementById('results');if(!section)return;",
    " let panel=section.querySelector(':scope > .panel');",
    " if(!panel){panel=document.createElement('div');panel.className='panel';section.appendChild(panel);}",
    " panel.style.setProperty('display','block','important');panel.style.setProperty('visibility','visible','important');panel.style.setProperty('opacity','1','important');panel.style.setProperty('height','auto','important');panel.style.setProperty('min-height','140px','important');",
    " let toolbar=panel.querySelector('.toolbar');",
    " if(!toolbar){toolbar=document.createElement('div');toolbar.className='toolbar';panel.prepend(toolbar);}",
    " if(!toolbar.querySelector('#rq'))toolbar.innerHTML='<input id=\"rq\" placeholder=\"Search results\" oninput=\"render()\"><select id=\"rv\" onchange=\"render()\"><option value=\"\">All verdicts</option><option>IMPACTED</option><option>LIKELY IMPACTED</option><option>VERIFY MATCH</option><option>NOT AFFECTED</option><option>NO PRODUCT USES THIS COMPONENT</option></select><label>Sort by <select id=\"resultSort\" onchange=\"pageState.results=1;render()\"><option value=\"\">Default order</option><option value=\"epss-desc\">EPSS: High to low</option><option value=\"epss-asc\">EPSS: Low to high</option><option value=\"cvss-desc\">CVSS: High to low</option><option value=\"cvss-asc\">CVSS: Low to high</option></select></label><label>Rows per page <select id=\"resultPageSize\" onchange=\"setPageSize(this.value)\"><option>10</option><option>25</option><option selected>50</option><option>100</option><option>200</option></select></label>';",
    " toolbar.style.setProperty('display','flex','important');toolbar.style.setProperty('visibility','visible','important');toolbar.style.setProperty('opacity','1','important');toolbar.style.flexWrap='wrap';toolbar.style.gap='8px';",
    " let host=document.getElementById('resTable');if(!host){host=document.createElement('div');host.id='resTable';panel.appendChild(host);}host.style.setProperty('display','block','important');host.style.setProperty('visibility','visible','important');host.style.setProperty('min-height','48px','important');host.style.width='100%';",
    " if(typeof render==='function'){try{render();}catch(err){console.error('Impact Results render failed:',err);host.innerHTML='<div class=\"notice\">Impact Results could not be rendered: '+(typeof esc==='function'?esc(err&&err.message||err):'Please check the browser console')+'</div>';}}",
    '}',
    "function page(p){document.querySelectorAll('.page').forEach(x=>x.classList.toggle('active',x.id===p));document.querySelectorAll('.nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===p));document.getElementById('title').textContent=({dashboard:'Dashboard',products:'Product Management',inventory:'Product Inventory',results:'Impact Results',feeds:'Threat Feeds',users:'User Management',teams:'Team Management',sources:'Source Catalog',queue:'Email Review Queue',priority:'Risk Prioritization'})[p]||p;if(p==='results')ensureImpactResultsPanel();}"
  ].join('\n');

  html = html.slice(0, start) + replacement + html.slice(end);
}

// Keep the results panel visible even if another style or UI transition hides generic panels.
if (!html.includes('impact-results-visibility-styles')) {
  const css = '<style id="impact-results-visibility-styles">#results.active>.panel{display:block!important;visibility:visible!important;opacity:1!important;height:auto!important;min-height:140px!important;position:relative!important;z-index:1!important}#results.active>.panel>.toolbar{display:flex!important;visibility:visible!important;opacity:1!important;flex-wrap:wrap!important;gap:8px!important}#results.active #resTable{display:block!important;visibility:visible!important;opacity:1!important;min-height:48px!important;width:100%!important}</style>';
  html = html.replace('</head>', css + '</head>');
}

if (!html.includes('impact-results-visibility-recovery-v1') || !html.includes('id="resTable"') || !html.includes('id="rq"')) {
  throw new Error('Impact Results visibility fix failed: required results panel or filters are missing');
}
const scripts = html.split('<script').slice(1).map(part => {
  const open = part.indexOf('>'), close = part.indexOf('</script>');
  return open >= 0 && close > open ? part.slice(open + 1, close) : '';
}).filter(x => x.trim());
scripts.forEach((code, index) => new vm.Script(code, { filename: 'impact-results-visibility-' + index + '.js' }));
fs.writeFileSync(htmlFile, html);

const packageFile = path.join(root, 'package.json');
if (fs.existsSync(packageFile)) {
  const pkg = JSON.parse(fs.readFileSync(packageFile, 'utf8'));
  pkg.version = '4.8.8';
  fs.writeFileSync(packageFile, JSON.stringify(pkg, null, 2) + '\n');
}
console.log('Added Impact Results panel recovery, visibility overrides and page-entry re-render; validated inline JavaScript');
