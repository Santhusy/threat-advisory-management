'use strict';
const fs = require('node:fs');
const path = require('node:path');

const root = process.cwd();
const hardenerFile = path.join(root, 'harden-for-hosting.js');
let hardener = fs.readFileSync(hardenerFile, 'utf8');

if (!hardener.includes('team-impact-comparison-chart-v1')) {
  const chartSection = hardener.indexOf("  const oldRender = \"const teamCounts=sums.filter(x=>x.n>0)");
  const renderStart = hardener.indexOf('  const newRender = "', chartSection);
  const renderEnd = hardener.indexOf('";\n  if (src.includes(\'teamPie\'))', renderStart);
  if (chartSection < 0 || renderStart < 0 || renderEnd < 0) {
    throw new Error('Team impact chart patch failed: source team chart renderer was not found');
  }

  const renderCode = [
    '/* team-impact-comparison-chart-v1 */',
    "const teamImpactRows=teams.map(t=>{",
    " const teamRows=dashRows.filter(x=>x.teamId===t.id);",
    " const impacted=teamRows.filter(x=>['Open','Acknowledged','In Progress','Patch Applied','Validation Pending'].includes(x.status||'Open')&&(['IMPACTED','LIKELY IMPACTED','VERIFY MATCH'].includes(x.verdict)||['Patch Applied','Validation Pending'].includes(x.status))).length;",
    " const patched=teamRows.filter(x=>x.status==='Verified Patched').length;",
    " return {t,impacted,patched,total:impacted+patched};",
    "}).filter(x=>x.total>0).sort((a,b)=>b.total-a.total||a.t.name.localeCompare(b.t.name));",
    "const teamImpactedTotal=teamImpactRows.reduce((n,x)=>n+x.impacted,0),teamPatchedTotal=teamImpactRows.reduce((n,x)=>n+x.patched,0),teamChartMax=Math.max(1,...teamImpactRows.flatMap(x=>[x.impacted,x.patched])),teamChart=document.getElementById('teamBarChart');",
    "if(teamChart){",
    " const series=(label,value,type)=>'<div class=\"team-impact-series\"><span class=\"team-impact-series-label\">'+label+'</span><span class=\"team-impact-track\"><i class=\"team-impact-fill '+type+'\" style=\"width:'+(value/teamChartMax*100).toFixed(1)+'%\"></i></span><b>'+value+'</b></div>';",
    " teamChart.innerHTML=teamImpactRows.length?'<div class=\"team-impact-summary\"><div class=\"team-impact-summary-card impacted\"><span>Impacted / awaiting action</span><strong>'+teamImpactedTotal+'</strong><small>Open, in progress, patch applied or awaiting verification</small></div><div class=\"team-impact-summary-card patched\"><span>Verified patched</span><strong>'+teamPatchedTotal+'</strong><small>Confirmed by the latest inventory/CVE check</small></div></div><div class=\"team-impact-legend\"><span><i class=\"team-impact-legend-dot impacted\"></i>Impacted / pending</span><span><i class=\"team-impact-legend-dot patched\"></i>Verified patched</span></div><div class=\"team-impact-team-list\">'+teamImpactRows.map(x=>'<button type=\"button\" class=\"team-impact-team'+(teamFilter===x.t.id?' is-selected':'')+'\" data-team-filter=\"'+esc(x.t.id)+'\" title=\"Filter dashboard by '+esc(x.t.name)+'\"><span class=\"team-impact-team-name\">'+esc(x.t.name)+'<small>'+x.total+' tracked findings</small></span><span class=\"team-impact-bars\">'+series('Impacted',x.impacted,'impacted')+series('Patched',x.patched,'patched')+'</span></button>').join('')+'</div>':'<div class=\"empty\">No impacted or verified-patched findings for the selected filters.</div>';",
    " teamChart.querySelectorAll('[data-team-filter]').forEach(row=>row.addEventListener('click',()=>{const filter=document.getElementById('dashTeam');if(!filter)return;filter.value=filter.value===row.dataset.teamFilter?'':row.dataset.teamFilter;render()}));",
    "}"
  ].join('\n');

  hardener = hardener.slice(0, renderStart) +
    '  const newRender = ' + JSON.stringify(renderCode) + ';' +
    hardener.slice(renderEnd + 2);

  const cssStart = hardener.indexOf("    const css = '<style id=\"team-horizontal-chart-styles\">");
  const cssContentStart = hardener.indexOf("    const css = '", cssStart) + "    const css = '".length;
  const cssEnd = hardener.indexOf("';\n    if (!src.includes('</head>'))", cssContentStart);
  if (cssStart < 0 || cssContentStart < 0 || cssEnd < 0) {
    throw new Error('Team impact chart patch failed: team chart stylesheet was not found');
  }

  const styleClose = hardener.indexOf('</style>', cssContentStart);
  if (styleClose < 0 || styleClose > cssEnd) {
    throw new Error('Team impact chart patch failed: closing style tag was not found inside the CSS template');
  }
  const additionalCss = '.team-impact-summary{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:8px 0 14px}.team-impact-summary-card{display:grid;gap:4px;min-width:0;padding:12px 14px;border:1px solid var(--line);border-radius:11px;background:var(--surface,transparent)}.team-impact-summary-card span{font-size:12px;color:var(--muted);font-weight:600}.team-impact-summary-card strong{font-size:27px;line-height:1.1;color:var(--ink)}.team-impact-summary-card small{font-size:10px;color:var(--muted);line-height:1.4}.team-impact-summary-card.impacted strong{color:#d97706}.team-impact-summary-card.patched strong{color:#16a34a}.team-impact-legend{display:flex;flex-wrap:wrap;gap:14px;margin:4px 0 12px;font-size:11px;color:var(--muted)}.team-impact-legend>span{display:inline-flex;align-items:center;gap:6px}.team-impact-legend-dot{width:9px;height:9px;border-radius:50%;display:inline-block}.team-impact-legend-dot.impacted{background:#d97706}.team-impact-legend-dot.patched{background:#16a34a}.team-impact-team-list{display:grid;gap:8px}.team-impact-team{display:grid;grid-template-columns:minmax(115px,170px) minmax(0,1fr);align-items:center;gap:14px;width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:transparent;text-align:left;color:inherit;cursor:pointer}.team-impact-team:hover,.team-impact-team:focus-visible,.team-impact-team.is-selected{background:var(--surface,rgba(59,130,246,.06));border-color:var(--accent,#3b82f6);outline:none}.team-impact-team-name{min-width:0;font-size:12px;font-weight:650;overflow-wrap:anywhere}.team-impact-team-name small{display:block;margin-top:3px;font-size:10px;font-weight:400;color:var(--muted)}.team-impact-bars{display:grid;gap:7px;min-width:0}.team-impact-series{display:grid;grid-template-columns:66px minmax(35px,1fr) 28px;align-items:center;gap:8px}.team-impact-series-label{font-size:10px;color:var(--muted)}.team-impact-track{display:block;height:10px;border-radius:999px;background:var(--line);overflow:hidden}.team-impact-fill{display:block;height:100%;min-width:0;border-radius:999px;transition:width .25s ease}.team-impact-fill.impacted{background:#d97706}.team-impact-fill.patched{background:#16a34a}.team-impact-series>b{font-size:11px;text-align:right;color:var(--ink);font-variant-numeric:tabular-nums}@media(max-width:620px){.team-impact-team{grid-template-columns:minmax(0,1fr);gap:9px}.team-impact-summary-card{padding:10px}.team-impact-summary-card strong{font-size:23px}}@media(max-width:380px){.team-impact-summary{gap:7px}.team-impact-series{grid-template-columns:59px minmax(25px,1fr) 23px;gap:6px}}';
  // Insert the chart rules before </style>; putting them after it makes the browser render CSS as page text.
  hardener = hardener.slice(0, styleClose) + additionalCss + hardener.slice(styleClose);

  hardener = hardener.replace('aria-label=\"Flagged impact findings by team\"', 'aria-label=\"Impacted and verified-patched findings by team\"');
  fs.writeFileSync(hardenerFile, hardener);
  console.log('Updated source generator for the team-wise impacted versus verified-patched chart');
}

const packageFile = path.join(root, 'package.json');
if (fs.existsSync(packageFile)) {
  const pkg = JSON.parse(fs.readFileSync(packageFile, 'utf8'));
  pkg.version = '4.8.7';
  fs.writeFileSync(packageFile, JSON.stringify(pkg, null, 2) + '\n');
}
