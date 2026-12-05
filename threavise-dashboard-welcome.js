'use strict';
const fs=require('node:fs'),path=require('node:path');
const root=process.cwd(),htmlFile=path.join(root,'public/index.html'),logoFile=path.join(root,'public/threavise-logo.webp');
let html=fs.readFileSync(htmlFile,'utf8');
const marker='threavise-dashboard-welcome-v5';
if(html.includes(marker)){console.log('Threavise dashboard welcome banner already applied.');process.exit(0);}
if(!fs.existsSync(logoFile))throw Error('Threavise logo asset is missing; run the branding generator first.');
const logo=fs.readFileSync(logoFile);
const logoData='data:image/webp;base64,'+logo.toString('base64');
const dashboardStart='<section class="page active" id="dashboard">';
if(!html.includes(dashboardStart))throw Error('Could not locate the logged-in dashboard page.');
const banner=[
'<section class="threavise-welcome" hidden aria-hidden="true" aria-label="Welcome to Threavise Platform">',
'<div class="threavise-welcome-mark"><img src="'+logoData+'" alt="Threavise logo"></div>',
'<div class="threavise-welcome-copy">',
'<span class="threavise-welcome-eyebrow">YOUR SECURITY INTELLIGENCE WORKSPACE</span>',
'<h2 id="threaviseWelcomeTitle">Welcome to Threavise Platform, <span id="threaviseWelcomeName">there</span></h2>',
'<p>Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk</p>',
'</div>',
'<div class="threavise-welcome-accent" aria-hidden="true"></div>',
'</section>'
].join('');
html=html.replace(dashboardStart,dashboardStart+banner);
const style='<style id="threavise-dashboard-welcome-styles">.threavise-welcome{position:relative;display:flex;align-items:center;gap:17px;min-width:0;overflow:hidden;margin:0 0 21px;padding:17px 20px;border:1px solid #dfe6f6;border-radius:17px;background:radial-gradient(ellipse at 92% 0%,rgba(120,92,226,.13),transparent 36%),linear-gradient(112deg,#fff 0%,#f5f8ff 58%,#f3f1ff 100%);box-shadow:0 5px 20px rgba(24,39,72,.045);opacity:0;transform:translateY(-5px);transition:opacity .3s ease,transform .3s ease}.threavise-welcome[hidden]{display:none!important}.threavise-welcome.is-visible{opacity:1;transform:translateY(0)}.threavise-welcome-mark{display:grid;place-items:center;flex:0 0 66px;width:66px;height:66px;border:1px solid rgba(86,112,218,.15);border-radius:15px;background:rgba(255,255,255,.85)}.threavise-welcome-mark img{display:block;width:60px;height:60px;object-fit:contain}.threavise-welcome-copy{position:relative;z-index:1;min-width:0}.threavise-welcome-eyebrow{display:block;margin-bottom:4px;color:#7785a1;font-size:9px;font-weight:800;letter-spacing:1.25px}.threavise-welcome h2{margin:0;color:#1a2740;font-size:clamp(17px,1.7vw,21px);font-weight:800;letter-spacing:-.55px;line-height:1.25}.threavise-welcome h2 span{background:linear-gradient(100deg,#258fd9,#5268e8 58%,#8153d6);background-clip:text;-webkit-background-clip:text;color:transparent}.threavise-welcome p{margin:5px 0 0;color:#687690;font-size:11px;font-weight:650;letter-spacing:.015em}.threavise-welcome p i{padding:0 3px;color:#8b6ade;font-style:normal}.threavise-welcome-accent{position:absolute;right:-28px;top:-66px;width:180px;height:180px;border:1px solid rgba(90,110,221,.1);border-radius:50%;box-shadow:0 0 0 18px rgba(100,112,220,.035),0 0 0 38px rgba(100,112,220,.025);pointer-events:none}html[data-theme=dark] .threavise-welcome{border-color:#334461;background:radial-gradient(ellipse at 92% 0%,rgba(120,92,226,.2),transparent 36%),linear-gradient(112deg,#141f33 0%,#17253c 58%,#211d3b 100%);box-shadow:0 6px 24px rgba(0,0,0,.16)}html[data-theme=dark] .threavise-welcome-mark{border-color:#3c4d70;background:#1d2b44}html[data-theme=dark] .threavise-welcome h2{color:#edf3ff}html[data-theme=dark] .threavise-welcome-eyebrow{color:#9bacc8}html[data-theme=dark] .threavise-welcome p{color:#b2bfd4}@media(max-width:600px){.threavise-welcome{gap:12px;margin-bottom:16px;padding:13px 14px;border-radius:14px}.threavise-welcome-mark{flex-basis:56px;width:56px;height:56px;border-radius:12px}.threavise-welcome-mark img{width:52px;height:52px}.threavise-welcome-eyebrow{font-size:8px;letter-spacing:.9px}.threavise-welcome h2{font-size:17px}.threavise-welcome p{max-width:100%;font-size:10px;line-height:1.5}.threavise-welcome-accent{right:-100px}}</style>';
if(!html.includes('</head>'))throw Error('Could not locate document head for the dashboard welcome styles.');
html=html.replace('</head>',style+'</head>');
const welcomeScript=[
'<script id="threavise-personalized-welcome">',
'(function(){',
"var welcome=document.querySelector('.threavise-welcome'),nameNode=document.getElementById('threaviseWelcomeName');",
"if(!welcome||!nameNode)return;",
"var shown=false,checking=false;",
"async function showWelcome(){if(shown||checking||window.sessionStorage.getItem('threaviseWelcomePending')!=='1')return;var token=window.localStorage.getItem('tas_token');if(!token)return;checking=true;try{var response=await window.fetch('/api/me',{method:'GET',headers:{authorization:'Bearer '+token},cache:'no-store'});if(!response.ok)return;var data=await response.json(),user=data.user||{},name=String(user.username||user.displayName||user.name||'').trim();if(!name||shown)return;window.sessionStorage.removeItem('threaviseWelcomePending');nameNode.textContent=name;welcome.hidden=false;welcome.setAttribute('aria-hidden','false');window.requestAnimationFrame(function(){welcome.classList.add('is-visible')});shown=true;window.setTimeout(function(){welcome.classList.remove('is-visible');window.setTimeout(function(){welcome.hidden=true;welcome.setAttribute('aria-hidden','true')},320)},2000);}catch(error){}finally{checking=false}}",
"function start(){window.addEventListener('threavise:login',showWelcome);if(window.sessionStorage.getItem('threaviseWelcomePending')==='1')showWelcome()}",
"if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();",
"})();",
'</script>'
].join('');
if(!welcomeScript.includes("fetch('/api/me'")||!welcomeScript.includes("sessionStorage.getItem('threaviseWelcomePending')"))throw Error('Authenticated profile lookup for the personalized welcome is missing.');
if(!html.includes('id="threavise-personalized-welcome"'))html=html.replace('</body>',welcomeScript+'</body>');
html+='\\n<!-- '+marker+' -->';
fs.writeFileSync(htmlFile,html);
const dashboardAt=html.indexOf(dashboardStart),welcomeAt=html.indexOf('class="threavise-welcome"',dashboardAt),dashboardHead=html.indexOf('<div class="head">',dashboardAt);
if(welcomeAt<0||dashboardHead<0||welcomeAt>dashboardHead)throw Error('Welcome banner is not positioned at the top of the logged-in Dashboard.');
if(!html.slice(dashboardAt,html.indexOf('</section>',dashboardAt)).includes('Beyond Detection <i>•</i> Into Context <i>•</i> Ahead of Risk'))throw Error('Selected Threavise tagline is missing from dashboard welcome.');
if(!html.includes('id="threaviseWelcomeTitle"')||!html.includes('id="threaviseWelcomeName"')||!html.includes('id="threavise-personalized-welcome"')||!html.includes("},2000)")||!html.includes('display:flex;align-items:center'))throw Error('Two-second personalized logged-in user greeting is missing.');
console.log('Added the Threavise welcome banner and tagline to the logged-in Dashboard.');
