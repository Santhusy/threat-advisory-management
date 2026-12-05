'use strict';
const fs=require('node:fs'),path=require('node:path');
const file=path.join(process.cwd(),'public/index.html');
let html=fs.readFileSync(file,'utf8');
function __diagSection(id){const at=html.indexOf('id="'+id+'"');const start=html.lastIndexOf('<section',at);const end=html.indexOf('</section>',at);return at>=0&&start>=0&&end>=0?html.slice(start,end+10):'MISSING '+id}
console.log('PAGE_DIAG_BEGIN\\n'+['products','inventory','teams','users'].map(__diagSection).join('\\n---PAGE---\\n')+'\\nPAGE_DIAG_END');
for(const term of ['function page(','function page{','function showUser','data-page']){const at=html.indexOf(term);if(at>=0)console.log('JS_DIAG_'+term+'\\n'+html.slice(at,at+1800))}

if(html.includes('nested-navigation-module-groups-v2')){console.log('Product and Team navigation groups already applied.');process.exit(0);}
const start=html.indexOf('<nav class="nav">'),end=html.indexOf('</nav>',start);
if(start<0||end<0)throw Error('Could not locate the sidebar navigation');
let nav=html.slice(start,end+6);
function takeButton(id){
 const expression=new RegExp('<button\\b(?=[^>]*data-page="'+id+'")[^>]*>[\\s\\S]*?<\\/button>');
 const match=nav.match(expression);
 if(!match)throw Error('Could not find navigation button: '+id);
 nav=nav.replace(expression,'');
 return match[0];
}
const dashboard=takeButton('dashboard');
const product=takeButton('products');
const inventory=takeButton('inventory');
const results=takeButton('results');
const feeds=takeButton('feeds');
const sources=takeButton('sources');
const queue=takeButton('queue');
const priority=takeButton('priority');
const users=takeButton('users');
const teams=takeButton('teams');
const config=takeButton('configurations');
const withClass=(button,className)=>{
 if(/\bclass="/.test(button))return button.replace(/\bclass="([^"]*)"/,(_,current)=>'class="'+(current+' '+className).trim()+'"');
 return button.replace('<button ','<button class="'+className+'" ');
};
const productParent=withClass(product,'nav-group-parent');
const teamParent=withClass(teams,'nav-group-parent');
const productChild=withClass(inventory,'nav-subitem');
const teamChild=withClass(users,'nav-subitem');
const productGroup='<div class="nav-group" data-nav-group="products" role="group" aria-label="Product Management">'+productParent+'<div class="nav-submenu">'+productChild+'</div></div>';
const teamGroup='<div class="nav-group" data-nav-group="teams" role="group" aria-label="Team Management">'+teamParent+'<div class="nav-submenu">'+teamChild+'</div></div>';
nav=nav.replace('</nav>',dashboard+productGroup+results+feeds+sources+queue+priority+teamGroup+config+'</nav>');
html=html.slice(0,start)+nav+html.slice(end+6);
const style='<style id="nested-navigation-module-group-styles-v2">.nav .nav-group{display:flex;flex-direction:column;gap:2px;width:100%;min-width:0;box-sizing:border-box;padding:4px;border:1px solid rgba(255,255,255,.13);border-radius:12px;background:rgba(255,255,255,.035);margin:3px 0}.nav .nav-group:has(.active){border-color:rgba(151,174,255,.42);background:rgba(255,255,255,.065)}.nav .nav-group-parent{box-sizing:border-box;width:100%;margin:0;border-radius:8px}.nav .nav-submenu{display:flex;flex-direction:column;gap:2px;margin:1px 4px 3px 12px;padding:2px 0 2px 8px;border-left:1px solid rgba(255,255,255,.22);min-width:0}.nav .nav-subitem{box-sizing:border-box;width:100%;min-width:0;margin:0;padding:8px 10px;border:0;border-radius:7px;background:transparent;font-size:12px;opacity:.94}.nav .nav-subitem:hover{background:rgba(255,255,255,.075)}.nav .nav-subitem.active{background:rgba(137,158,235,.13);opacity:1}</style>';
if(!html.includes('</head>'))throw Error('Could not locate the document head for navigation styling');
html=html.replace('</head>',style+'</head>');
html+='\n<!-- nested-navigation-module-groups-v2 -->';
fs.writeFileSync(file,html);
const finalStart=html.indexOf('<nav class="nav">'),finalEnd=html.indexOf('</nav>',finalStart);
const finalNav=html.slice(finalStart,finalEnd+6);
function groupSlice(id){const s=finalNav.indexOf('data-nav-group="'+id+'"'),e=finalNav.indexOf('</div></div>',s);return s<0||e<0?'':finalNav.slice(s,e+12)}
const productHtml=groupSlice('products'),teamHtml=groupSlice('teams');
const productStart=finalNav.indexOf('data-nav-group="products"'),teamStart=finalNav.indexOf('data-nav-group="teams"'),configAt=finalNav.indexOf('data-page="configurations"');
if(productStart<0||teamStart<0||configAt<0||!(productStart<teamStart&&teamStart<configAt))throw Error('Navigation groups are missing or out of order');
if(!(productHtml.indexOf('data-page="products"')<productHtml.indexOf('class="nav-submenu"')&&productHtml.indexOf('class="nav-submenu"')<productHtml.indexOf('data-page="inventory"')))throw Error('Product Inventory is not physically inside Product Management submenu');
if(!(teamHtml.indexOf('data-page="teams"')<teamHtml.indexOf('class="nav-submenu"')&&teamHtml.indexOf('class="nav-submenu"')<teamHtml.indexOf('data-page="users"')))throw Error('User Management is not physically inside Team Management submenu');
if(!finalNav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'))throw Error('Configurations is not the last navigation item');
console.log('Grouped Product Inventory and User Management inside visually enclosed parent navigation modules.');
