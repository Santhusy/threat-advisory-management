'use strict';
const fs=require('node:fs'),path=require('node:path');
const root=process.cwd(),publicDir=path.join(root,'public'),htmlFile=path.join(publicDir,'index.html');
let html=fs.readFileSync(htmlFile,'utf8');
const __feedStart=html.indexOf('<section class="page" id="feeds">');
console.log('CERTIN_FULL_FEED_PAGE_BEGIN\\n'+(__feedStart>=0?html.slice(__feedStart,__feedStart+18000):'FEED_PAGE_NOT_FOUND')+'\\nCERTIN_FULL_FEED_PAGE_END');
const __server=fs.readFileSync(path.join(root,'server.js'),'utf8');
for(const __needle of ['async function runAllFeeds','function runAllFeeds','async function fetchJson','function parseRss','parseFeed','configuredSources','feedSources','sourceCatalog','/api/sources']){
 const __at=__server.indexOf(__needle);
 if(__at>=0)console.log('CERTIN_SERVER_'+__needle.replace(/[^A-Za-z]/g,'_')+'\\n'+__server.slice(Math.max(0,__at-500),Math.min(__server.length,__at+6500)));
}
for(const needle of ['CISA KEV','CVE Program','ENISA EUVD','FIRST EPSS']){
 const at=html.indexOf(needle);
 console.log('CERTIN_TILE_DIAG_'+needle.replace(/\\s/g,'_')+'\\n'+(at>=0?html.slice(Math.max(0,at-1200),Math.min(html.length,at+2200)):'NOT_FOUND'));
}
if(html.includes('threavise-premium-ui-v3')){console.log('Threavise branding and premium UI already applied.');process.exit(0);}

const markSvg=[
'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" role="img" aria-labelledby="title desc">',
'<title id="title">Threavise shield</title><desc id="desc">A blue and violet shield with a white T, orange highlight and orbiting line</desc>',
'<defs><linearGradient id="shield" x1="30" y1="30" x2="224" y2="222" gradientUnits="userSpaceOnUse"><stop stop-color="#20b9f2"/><stop offset=".48" stop-color="#245de8"/><stop offset="1" stop-color="#7138db"/></linearGradient><linearGradient id="orbit" x1="18" y1="165" x2="226" y2="80" gradientUnits="userSpaceOnUse"><stop stop-color="#22c4f5"/><stop offset=".55" stop-color="#3182f6"/><stop offset="1" stop-color="#7b43e7"/></linearGradient></defs>',
'<path d="M128 14 220 51v71c0 61-34 100-92 130-58-30-92-69-92-130V51l92-37Z" fill="url(#shield)"/>',
'<path d="M128 39 196 66v56c0 47-24 77-68 101-44-24-68-54-68-101V66l68-27Z" fill="none" stroke="#fff" stroke-opacity=".24" stroke-width="3"/>',
'<path d="M91 83h82v25h-29v72h-28v-72H91V83Z" fill="#fff"/>',
'<path d="M152 83h25l-18 24h-25l18-24Z" fill="#ff9c45"/>',
'<path d="M20 159c39 37 118 29 173-12 20-15 35-32 44-49" fill="none" stroke="url(#orbit)" stroke-width="12" stroke-linecap="round"/>',
'<path d="M19 159c39 37 118 29 173-12 20-15 35-32 44-49" fill="none" stroke="#fff" stroke-opacity=".4" stroke-width="2" stroke-linecap="round"/>',
'<path d="M111 185v20m16-20v28m16-28v20" stroke="#fff" stroke-opacity=".6" stroke-width="5" stroke-linecap="round"/>',
'</svg>'
].join('');
const iconPath=path.join(publicDir,'threavise-mark.svg');
fs.writeFileSync(iconPath,markSvg);
const logoDataUri='data:image/svg+xml,'+encodeURIComponent(markSvg);

// Replace the inherited product labels with a single, responsive brand lockup.
const sidebarBrand='<div class="brand threavise-sidebar-brand" aria-label="Threavise Security Intelligence"><span class="threavise-brand-lockup"><img class="threavise-mark" src="'+logoDataUri+'" alt=""><span class="threavise-wordmark">Threa<span>vise</span></span></span><small>SECURITY INTELLIGENCE</small></div>';
const sidebarBrandPattern=/<div class="brand">[\s\S]*?<\/div>/;
if(!sidebarBrandPattern.test(html))throw Error('Could not locate the application sidebar brand');
html=html.replace(sidebarBrandPattern,sidebarBrand);

// Add the same identity above the sign-in / first-admin form.
const loginBrand='<div class="threavise-login-brand" aria-label="Threavise Security Intelligence"><img src="'+logoDataUri+'" alt=""><div><div class="threavise-wordmark">Threa<span>vise</span></div><div class="threavise-tagline">Threat Intelligence <i>•</i> Impact Assessment <i>•</i> Remediation</div></div></div>';
const loginAnchor='<div class="authbox">';
if(!html.includes(loginAnchor))throw Error('Could not locate the sign-in panel');
if(!html.includes('threavise-login-brand'))html=html.replace(loginAnchor,loginAnchor+loginBrand);

// Product name and browser metadata.
html=html.replace(/<title\b[^>]*>[\s\S]*?<\/title>/i,'<title>Threavise | Security Intelligence</title>');
html=html.replaceAll('Threat Advisory Management Platform','Threavise | Security Intelligence');
html=html.replaceAll('Threat Advisory Management','Threavise');
html=html.replaceAll('SECURITY OPERATIONS PLATFORM','SECURITY INTELLIGENCE');
const favicon='<link rel="icon" type="image/svg+xml" href="'+logoDataUri+'"><meta name="application-name" content="Threavise"><meta name="theme-color" content="#111a2e"><meta name="description" content="Threavise brings threat intelligence, product impact assessment, vulnerability prioritization and remediation tracking into one security workspace.">';
if(!html.includes('href="data:image/svg+xml,')){
 if(!html.includes('</head>'))throw Error('Could not locate document head for Threavise browser branding');
 html=html.replace('</head>',favicon+'</head>');
}

// A mobile drawer is used instead of shrinking the full desktop sidebar into a horizontal strip.
const mobileButton='<button type="button" id="mobileMenuToggle" class="mobile-menu-toggle" aria-label="Open navigation" aria-controls="appSidebar" aria-expanded="false"><span aria-hidden="true">☰</span></button>';
const topAnchor='<header class="top">';
if(!html.includes(topAnchor))throw Error('Could not locate the application header');
if(!html.includes('id="mobileMenuToggle"'))html=html.replace(topAnchor,topAnchor+mobileButton);

const style=[
'<style id="threavise-premium-design-system">',
':root{--bg:#f4f6fb;--panel:#fff;--surface:#f8faff;--ink:#18243a;--muted:#6c7890;--line:#e5eaf3;--nav:#0c162b;--blue:#4d5fe8;--accent:#5b5ce2;--brand-cyan:#20b9f2;--brand-purple:#7138db;--brand-orange:#ff9c45;--radius-sm:10px;--radius-md:15px;--radius-lg:20px;--shadow-sm:0 2px 8px rgba(18,30,55,.045);--shadow-md:0 10px 28px rgba(18,30,55,.075);--shadow-lg:0 26px 72px rgba(10,18,35,.2);--focus:0 0 0 3px rgba(83,104,232,.22)}',
'html{scroll-behavior:smooth}body{font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:radial-gradient(ellipse at 10% 0%,rgba(88,111,232,.055),transparent 36%),var(--bg);color:var(--ink);letter-spacing:-.012em}h1,h2,h3,#title,.threavise-wordmark{font-family:Manrope,Inter,ui-sans-serif,system-ui,sans-serif;letter-spacing:-.035em}button,input,select,textarea{font:inherit}',
'#app.shell{grid-template-columns:260px minmax(0,1fr);min-height:100vh;align-items:start}.side{background:radial-gradient(ellipse at 20% 0%,rgba(51,102,220,.18),transparent 42%),linear-gradient(180deg,#0b1529 0%,#111f39 56%,#142441 100%);padding:22px 15px;box-shadow:8px 0 32px rgba(11,22,44,.08);border-right:1px solid rgba(255,255,255,.055)}.sidehead{align-items:center;gap:10px;min-width:0}.threavise-sidebar-brand{display:grid;gap:7px;margin:3px 8px 0;min-width:0}.threavise-brand-lockup{display:flex;align-items:center;gap:10px;min-width:0}.threavise-mark{width:42px;height:42px;flex:0 0 auto;object-fit:contain}.threavise-wordmark{display:block;white-space:nowrap;font-size:23px;font-weight:820;line-height:1.08;letter-spacing:-1.1px;color:#f8fbff}.threavise-wordmark>span{background:linear-gradient(100deg,#24b9ef 0%,#5878ed 48%,#9a62f0 100%);background-clip:text;-webkit-background-clip:text;color:transparent}.threavise-sidebar-brand small{margin:0 0 0 52px;color:#8fa2c2;font-size:9px;font-weight:700;letter-spacing:1.65px;line-height:1.2}.side-toggle{flex:0 0 32px;width:32px;height:32px;border-radius:10px;border:1px solid rgba(255,255,255,.15);background:rgba(255,255,255,.07);color:#edf3ff}.side-toggle:hover{background:rgba(255,255,255,.14)}',
'.nav{display:flex;flex-direction:column;gap:3px;margin-top:26px}.nav button{display:flex;align-items:center;min-height:42px;padding:10px 12px;margin:0;border:1px solid transparent;border-radius:11px;color:#bdc9dd;font-size:12px;font-weight:620;line-height:1.35;transition:background .18s ease,border-color .18s ease,color .18s ease,transform .18s ease}.nav button:hover{background:rgba(255,255,255,.075);border-color:rgba(255,255,255,.06);color:#fff;transform:translateX(1px)}.nav button.active{background:linear-gradient(100deg,rgba(75,104,225,.26),rgba(113,56,219,.13));border-color:rgba(135,157,255,.3);color:#fff;box-shadow:inset 3px 0 #79a1ff,0 5px 16px rgba(0,0,0,.08)}.nav .nav-group{padding:5px;border-radius:14px;background:rgba(255,255,255,.025);border-color:rgba(255,255,255,.09)}.nav .nav-group:has(.active){background:rgba(255,255,255,.045);border-color:rgba(123,151,255,.27)}.nav .nav-submenu{border-left-color:rgba(160,180,220,.28)}.nav .nav-subitem{min-height:37px;font-size:11px;color:#aebbd1}.nav .nav-subitem.active{background:rgba(113,137,229,.17);color:#fff}',
'.main{min-width:0;min-height:100vh}.top{height:70px;padding:0 clamp(16px,2.5vw,34px);background:rgba(255,255,255,.91);border-bottom:1px solid var(--line);box-shadow:0 5px 22px rgba(19,34,64,.035);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}#title{font-size:14px;font-weight:760;color:var(--ink)}.right{gap:8px}.userchip{padding:7px 10px;border:1px solid var(--line);border-radius:99px;background:var(--surface);font-weight:650}.content{width:100%;max-width:1800px;padding:27px clamp(16px,2.5vw,36px) 44px}.page>.head{position:sticky;top:70px;z-index:20;display:flex;align-items:center;min-height:74px;padding:14px 0 15px;margin:0 0 20px;background:rgba(244,246,251,.94);border-bottom:1px solid rgba(222,229,240,.9);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}.page>.head h1{font-size:clamp(22px,2vw,28px);line-height:1.2;font-weight:790;letter-spacing:-.8px}.page>.head .sub{margin-top:5px;max-width:700px;font-size:12px}.page>.head .actions{justify-content:flex-end}',
'.cards{grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-bottom:17px}.card,.panel{min-width:0;background:var(--panel);border:1px solid var(--line);border-radius:var(--radius-md);box-shadow:var(--shadow-sm);padding:18px;margin-bottom:16px}.card{position:relative;overflow:hidden;transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease}.card:before{content:"";position:absolute;inset:0 0 auto;height:2px;background:linear-gradient(90deg,var(--brand-cyan),var(--accent),var(--brand-purple));opacity:.72}.card:hover{transform:translateY(-2px);border-color:#d4dcef;box-shadow:var(--shadow-md)}.card label{font-size:11px;font-weight:650;color:var(--muted)}.metric{margin-top:6px;font-size:clamp(24px,2.4vw,32px);line-height:1.15;font-weight:820;letter-spacing:-1.1px;font-variant-numeric:tabular-nums}.panel{padding:20px}.panel h2{font-size:15px;font-weight:760;letter-spacing:-.3px;margin:0 0 14px}.empty{padding:42px 18px;border:1px dashed #d7dfec;border-radius:13px;background:var(--surface);color:var(--muted)}',
'.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:38px;padding:9px 14px;border:1px solid #dfe5f0;border-radius:10px;background:#fff;color:#24334c;font-size:12px;font-weight:680;transition:transform .16s ease,box-shadow .16s ease,border-color .16s ease,background .16s ease}.btn:hover:not(:disabled){transform:translateY(-1px);border-color:#cbd5e6;box-shadow:0 5px 14px rgba(18,30,55,.08)}.btn:active:not(:disabled){transform:translateY(0) scale(.985)}.btn.primary{border-color:#5264e8;background:linear-gradient(120deg,#4f65e9,#684bd6);color:#fff;box-shadow:0 5px 13px rgba(83,93,222,.2)}.btn.primary:hover:not(:disabled){background:linear-gradient(120deg,#4359da,#5b40c6);box-shadow:0 8px 18px rgba(83,93,222,.26)}.btn.danger{color:#b42318}.btn:disabled{cursor:not-allowed;opacity:.58;transform:none;box-shadow:none}',
'input,select,textarea{min-height:40px;padding:9px 11px;border:1px solid #dce3ee;border-radius:10px;background:var(--panel);color:var(--ink);font-size:12px;transition:border-color .16s ease,box-shadow .16s ease,background .16s ease}textarea{min-height:90px;resize:vertical}input:hover,select:hover,textarea:hover{border-color:#c4cfe0}input:focus,select:focus,textarea:focus{outline:none;border-color:#6a7bec;box-shadow:var(--focus)}.field label{margin-bottom:6px;color:var(--muted);font-size:11px;font-weight:680}.notice{padding:12px 14px;border:1px solid #dce5ff;border-radius:11px;background:#f1f5ff;color:#344b82}.pill{padding:5px 9px;border-radius:999px;font-size:10px;font-weight:760;letter-spacing:.01em}',
'.tablewrap{max-width:100%;overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel);overscroll-behavior-x:contain;scrollbar-width:thin;scrollbar-color:#c2cde0 transparent}.tablewrap table{width:100%;border-collapse:separate;border-spacing:0;border:0}th{position:sticky;top:0;z-index:1;padding:11px 12px;background:#f5f7fc;color:#65718a;font-size:9px;font-weight:800;letter-spacing:.75px;white-space:nowrap}td{padding:11px 12px;border-bottom:1px solid #edf0f5;color:#27354c;font-size:11px;line-height:1.45;vertical-align:middle}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#f8faff}.toolbar{align-items:center;gap:9px;margin-bottom:13px}.toolbar input{min-width:180px}.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:13px}.modalback,.authback{background:rgba(6,14,30,.66);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px)}.modal{width:min(740px,calc(100vw - 28px));max-height:min(92dvh,900px);padding:24px;border:1px solid rgba(220,229,243,.8);border-radius:20px;box-shadow:0 28px 90px rgba(4,11,27,.32)}.modalfoot{position:sticky;bottom:-24px;padding:14px 0 2px;background:linear-gradient(180deg,transparent,var(--panel) 25%)}',
'.module-tabs{display:flex;gap:6px;flex-wrap:wrap;padding:5px;margin:0 0 17px;border:1px solid var(--line);border-radius:13px;background:var(--surface)}.module-tab{min-height:38px;padding:8px 14px;border:1px solid transparent;border-radius:9px;color:var(--muted);font-size:12px;font-weight:720}.module-tab.active{background:var(--panel);border-color:var(--line);color:var(--accent);box-shadow:0 2px 7px rgba(20,32,55,.055)}.module-tab-panel{min-width:0;width:100%}',
'.threavise-login-brand{display:flex;align-items:center;justify-content:center;gap:12px;margin:0 0 23px;padding-bottom:20px;border-bottom:1px solid var(--line)}.threavise-login-brand>img{width:64px;height:64px;flex:0 0 auto}.threavise-login-brand .threavise-wordmark{font-size:32px;color:#182744}.threavise-login-brand .threavise-tagline{margin-top:5px;color:#7c879c;font-size:9px;font-weight:680;letter-spacing:.06em;white-space:normal}.threavise-tagline i{color:var(--brand-orange);font-style:normal;padding:0 2px}.authback{min-height:100vh;padding:22px;background:radial-gradient(ellipse at 15% 10%,rgba(37,174,235,.16),transparent 36%),radial-gradient(ellipse at 85% 85%,rgba(116,62,220,.17),transparent 40%),linear-gradient(135deg,#0a1429,#152543)}.authbox{width:min(470px,100%);padding:30px 32px;border:1px solid rgba(255,255,255,.75);border-radius:22px;background:rgba(255,255,255,.97);box-shadow:0 30px 95px rgba(0,0,0,.28)}.authbox h1{font-size:21px;font-weight:780;color:var(--ink)}.authbox .notice{margin-top:13px}',
'#toastHost{right:18px;bottom:18px;width:min(390px,calc(100vw - 24px));gap:9px}.ui-toast{padding:13px 15px;border-radius:13px;box-shadow:var(--shadow-lg)}.skip-link{z-index:15050}.page.active{animation:page-in .22s ease both}.tablewrap:focus-visible,:focus-visible{outline:3px solid rgba(92,110,237,.48);outline-offset:2px}',
'#mobileMenuToggle{display:none}.mobile-nav-backdrop{display:none}',
'html[data-theme=dark]{--bg:#0b1221;--panel:#111c2e;--surface:#17243a;--ink:#e8eef9;--muted:#a3b0c6;--line:#293852;--nav:#090f1c;--blue:#8092ff;--accent:#9a8bff;--shadow-sm:0 2px 10px rgba(0,0,0,.2);--shadow-md:0 10px 28px rgba(0,0,0,.3);--shadow-lg:0 26px 72px rgba(0,0,0,.52)}html[data-theme=dark] body{background:radial-gradient(ellipse at 10% 0%,rgba(67,92,190,.15),transparent 36%),var(--bg)}html[data-theme=dark] .top{background:rgba(14,23,40,.93);border-color:var(--line);color:var(--ink)}html[data-theme=dark] .page>.head{background:rgba(11,18,33,.92);border-color:var(--line)}html[data-theme=dark] .card,html[data-theme=dark] .panel,html[data-theme=dark] .modal{background:var(--panel);border-color:var(--line);color:var(--ink)}html[data-theme=dark] .btn:not(.primary){background:#17243a;border-color:#35445d;color:#e3ebf8}html[data-theme=dark] .btn:not(.primary):hover{background:#20314c;border-color:#4a5e7c}html[data-theme=dark] input,html[data-theme=dark] select,html[data-theme=dark] textarea{background:#0e192b;border-color:#3a4a65;color:var(--ink)}html[data-theme=dark] th{background:#17253b;color:#aebbd0}html[data-theme=dark] td{color:#dce5f3;border-color:#26364f}html[data-theme=dark] tbody tr:hover{background:#19283f}html[data-theme=dark] .empty{background:#131f33;border-color:#35465f}html[data-theme=dark] .notice{background:#172b49;border-color:#304c77;color:#cedcff}html[data-theme=dark] .module-tabs{background:#111e32;border-color:var(--line)}html[data-theme=dark] .module-tab.active{background:#223351;border-color:#3b4e6f;color:#bdc8ff}html[data-theme=dark] .threavise-login-brand{border-color:var(--line)}html[data-theme=dark] .threavise-login-brand .threavise-wordmark{color:#edf3ff}html[data-theme=dark] .threavise-login-brand .threavise-tagline{color:#a7b4c9}html[data-theme=dark] .authbox{background:rgba(17,28,46,.97);border-color:#31425d}html[data-theme=dark] .authbox h1{color:var(--ink)}html[data-theme=dark] .authbox .sub{color:var(--muted)}',
'@media(max-width:1050px){.content{padding:22px 20px 36px}.cards{grid-template-columns:repeat(auto-fit,minmax(135px,1fr))}}',
'@media(max-width:950px){#app.shell{display:block!important;grid-template-columns:1fr!important;min-height:100vh}#appSidebar{position:fixed!important;inset:0 auto 0 0!important;z-index:10031;width:min(300px,88vw)!important;max-width:calc(100vw - 42px);height:100dvh!important;min-height:100dvh!important;max-height:100dvh;overflow-y:auto!important;overscroll-behavior:contain;transform:translateX(-106%);transition:transform .25s cubic-bezier(.2,.8,.2,1);box-shadow:22px 0 60px rgba(3,10,24,.3)}#appSidebar.mobile-open{transform:translateX(0)}#appSidebar .side-toggle{display:none}#mobileMenuToggle{display:inline-flex;align-items:center;justify-content:center;width:39px;height:39px;flex:0 0 39px;border:1px solid var(--line);border-radius:11px;background:var(--panel);color:var(--ink);font-size:18px;cursor:pointer}#sidebarExpand{display:none!important}#mobileNavBackdrop{display:block;position:fixed;inset:0;z-index:10030;background:rgba(5,12,27,.62);backdrop-filter:blur(3px);opacity:0;visibility:hidden;transition:opacity .2s ease,visibility .2s ease}#mobileNavBackdrop.is-open{opacity:1;visibility:visible}body.mobile-nav-open{overflow:hidden}.top{height:64px;min-height:64px;padding:0 16px;gap:12px}.top>#title{flex:1;min-width:0}.right{gap:6px}.content{padding:20px 18px 34px}.page>.head{top:64px}.nav{display:flex;flex-direction:column;gap:3px;margin-top:24px;overflow:visible}.nav button{flex:initial;width:100%;min-height:42px;white-space:normal}.nav .nav-group{width:100%}}',
'@media(max-width:600px){.top{height:auto;min-height:60px;padding:8px 11px;gap:8px}.top>#title{font-size:13px}.right{gap:5px;flex-wrap:nowrap}.right .btn{min-height:35px;padding:7px 9px;font-size:10px}.userchip{display:none}#themeToggle{min-width:36px;width:36px;padding:7px}#themeToggle .theme-label{display:none}.content{padding:15px 11px 28px}.page>.head{top:60px;display:block;padding:11px 0 13px;margin-bottom:15px}.page>.head h1{font-size:22px}.page>.head .actions{justify-content:flex-start;margin-top:10px}.cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.card{padding:13px}.metric{font-size:25px}.panel{padding:14px;border-radius:13px}.grid{grid-template-columns:minmax(0,1fr);gap:10px}.toolbar{align-items:stretch}.toolbar>*{min-width:0;max-width:100%;width:100%}.actions{gap:7px}.actions .btn{flex:0 1 auto;min-width:0}.modal{padding:17px;border-radius:16px}.module-tabs{overflow-x:auto;flex-wrap:nowrap;scrollbar-width:thin}.module-tab{flex:0 0 auto}.threavise-login-brand{align-items:center;gap:9px;margin-bottom:19px}.threavise-login-brand>img{width:54px;height:54px}.threavise-login-brand .threavise-wordmark{font-size:27px}.threavise-login-brand .threavise-tagline{font-size:8px;line-height:1.45}.authbox{padding:23px 18px;border-radius:18px}.datecell{white-space:normal}}',
'@media(max-width:360px){.right .notify{font-size:0;width:36px;padding:6px}.right .notify span{font-size:10px}.right>.btn:last-child{font-size:0;width:36px;padding:6px}.cards{gap:7px}.card{padding:11px}.metric{font-size:23px}}',
'@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}',
'</style>'
].join('');
if(!html.includes('id="threavise-premium-design-system"'))html=html.replace('</head>',style+'</head>');

// Accessible mobile drawer behavior; desktop sidebar collapse remains unchanged.
const overlay='<div id="mobileNavBackdrop" class="mobile-nav-backdrop" aria-hidden="true"></div>';
const mobileScript=[
'<script id="threavise-mobile-navigation">',
'(function(){',
"var app=document.getElementById('app'),sidebar=document.getElementById('appSidebar'),toggle=document.getElementById('mobileMenuToggle'),backdrop=document.getElementById('mobileNavBackdrop');",
"if(!app||!sidebar||!toggle||!backdrop)return;",
"function setOpen(open){var active=!!open&&window.matchMedia('(max-width: 950px)').matches;if(active)app.classList.remove('sidebar-collapsed');sidebar.classList.toggle('mobile-open',active);backdrop.classList.toggle('is-open',active);document.body.classList.toggle('mobile-nav-open',active);toggle.setAttribute('aria-expanded',String(active));toggle.setAttribute('aria-label',active?'Close navigation':'Open navigation');backdrop.setAttribute('aria-hidden',String(!active));}",
"toggle.addEventListener('click',function(){setOpen(!sidebar.classList.contains('mobile-open'))});",
"backdrop.addEventListener('click',function(){setOpen(false)});",
"sidebar.querySelectorAll('.nav button').forEach(function(button){button.addEventListener('click',function(){setOpen(false)})});",
"document.addEventListener('keydown',function(event){if(event.key==='Escape')setOpen(false)});",
"window.addEventListener('resize',function(){if(window.innerWidth>950)setOpen(false)});",
"})();",
'</script>'
].join('');
if(!html.includes('id="mobileNavBackdrop"'))html=html.replace('</body>',overlay+mobileScript+'</body>');

// Apply the product name to application-generated email subjects and other visible server copy.
const serverFile=path.join(root,'server.js');
if(fs.existsSync(serverFile)){
 let server=fs.readFileSync(serverFile,'utf8');
 server=server.replaceAll('Threat Advisory Management Platform','Threavise | Security Intelligence');
 server=server.replaceAll('Threat Advisory Management','Threavise');
 fs.writeFileSync(serverFile,server);
}

// Package metadata is private to this app, so align it with the new brand.
const packageFile=path.join(root,'package.json');
if(fs.existsSync(packageFile)){
 const pkg=JSON.parse(fs.readFileSync(packageFile,'utf8'));
 pkg.name='threavise-security-intelligence';
 pkg.version='5.0.0';
 pkg.description='Threavise security intelligence, advisory impact assessment and remediation platform';
 fs.writeFileSync(packageFile,JSON.stringify(pkg,null,2)+'\n');
}

html+='\n<!-- threavise-premium-ui-v3 -->';
fs.writeFileSync(htmlFile,html);

// Validate assets, branding locations and responsive interaction hooks.
const required=[
 '<title>Threavise | Security Intelligence</title>',
 'threavise-sidebar-brand','threavise-login-brand','src="data:image/svg+xml,','href="data:image/svg+xml,',
 'id="mobileMenuToggle"','id="mobileNavBackdrop"','id="threavise-mobile-navigation"',
 'id="threavise-premium-design-system"','Threavise'
];
const missing=required.filter(value=>!html.includes(value));
if(missing.length)throw Error('Threavise branding or responsive UI is incomplete: '+missing.join(', '));
if(!fs.existsSync(iconPath)||!fs.readFileSync(iconPath,'utf8').includes('<svg'))throw Error('Threavise mark SVG was not generated');
if(/Threat Advisory Management/.test(html))throw Error('Legacy product name remains visible in the application UI');
console.log('Applied Threavise identity, SVG logo/favicon, premium design system and responsive mobile navigation.');
