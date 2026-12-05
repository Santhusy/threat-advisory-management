'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const file=path.join(process.cwd(),'public/index.html');
let html=fs.readFileSync(file,'utf8');
if(html.includes('page-level-module-tabs-v1')){console.log('Product and Team modules already use in-page tabs.');process.exit(0);}

function extractSection(source,id){
 const marker='id="'+id+'"';
 const markerAt=source.indexOf(marker);
 if(markerAt<0)throw Error('Could not find page section: '+id);
 const start=source.lastIndexOf('<section',markerAt);
 const openEnd=source.indexOf('>',markerAt)+1;
 const closeAt=source.indexOf('</section>',openEnd);
 if(start<0||openEnd<=0||closeAt<0)throw Error('Could not determine page section boundaries: '+id);
 return {id,start,end:closeAt+'</section>'.length,open:source.slice(start,openEnd),inner:source.slice(openEnd,closeAt),raw:source.slice(start,closeAt+'</section>'.length)};
}
function removeClassToken(opening,token){
 return opening.replace(/\bclass="([^"]*)"/,(_,value)=>{
  const classes=value.split(/\s+/).filter(item=>item&&item!==token);
  return 'class="'+classes.join(' ')+'"';
 });
}
function takeNavButton(nav,id){
 const expression=new RegExp('<button\\b(?=[^>]*data-page="'+id+'")[^>]*>[\\s\\S]*?<\\/button>');
 const match=nav.match(expression);
 if(!match)throw Error('Could not find navigation button: '+id);
 return match[0];
}
function removeNavButton(nav,id){
 const expression=new RegExp('<button\\b(?=[^>]*data-page="'+id+'")[^>]*>[\\s\\S]*?<\\/button>');
 if(!expression.test(nav))throw Error('Could not remove navigation button: '+id);
 return nav.replace(expression,'');
}

// Capture the existing pages; their original controls and table containers stay intact.
const products=extractSection(html,'products');
const inventory=extractSection(html,'inventory');
const teams=extractSection(html,'teams');
const users=extractSection(html,'users');

// Product Inventory becomes a tab inside the Product Management page.
// The parent page is visible to all existing inventory users; Product Management itself
// remains Admin/Super Admin-only, matching its previous permissions.
const productOpen=removeClassToken(products.open,'adminOnly');
const productTabs=[
 '<div class="module-tabs" role="tablist" aria-label="Product Management modules">',
 '<button type="button" class="module-tab adminOnly" role="tab" aria-selected="false" data-module-tab="products" aria-controls="productsModulePanel" onclick="showModuleTab(\'products\',\'products\')">Product Management</button>',
 '<button type="button" class="module-tab" role="tab" aria-selected="false" data-module-tab="inventory" aria-controls="inventoryModulePanel" onclick="showModuleTab(\'products\',\'inventory\')">Product Inventory</button>',
 '</div>'
].join('');
const productPage=productOpen+productTabs+
 '<div class="module-tab-panel adminOnly" id="productsModulePanel" data-module-panel="products" role="tabpanel" hidden>'+products.inner+'</div>'+
 '<div class="module-tab-panel" id="inventoryModulePanel" data-module-panel="inventory" role="tabpanel" hidden>'+inventory.inner+'</div>'+
 '</section>';

// User Management becomes a tab inside Team Management. Both remain Admin/Super Admin-only.
const teamTabs=[
 '<div class="module-tabs" role="tablist" aria-label="Team Management modules">',
 '<button type="button" class="module-tab" role="tab" aria-selected="false" data-module-tab="teams" aria-controls="teamsModulePanel" onclick="showModuleTab(\'teams\',\'teams\')">Team Management</button>',
 '<button type="button" class="module-tab adminOnly" role="tab" aria-selected="false" data-module-tab="users" aria-controls="usersModulePanel" onclick="showModuleTab(\'teams\',\'users\')">User Management</button>',
 '</div>'
].join('');
const teamPage=teams.open+teamTabs+
 '<div class="module-tab-panel" id="teamsModulePanel" data-module-panel="teams" role="tabpanel" hidden>'+teams.inner+'</div>'+
 '<div class="module-tab-panel adminOnly" id="usersModulePanel" data-module-panel="users" role="tabpanel" hidden>'+users.inner+'</div>'+
 '</section>';

// Replace sections from bottom to top so offsets remain valid.
const edits=[
 {start:products.start,end:products.end,replacement:productPage},
 {start:inventory.start,end:inventory.end,replacement:''},
 {start:teams.start,end:teams.end,replacement:teamPage},
 {start:users.start,end:users.end,replacement:''}
].sort((a,b)=>b.start-a.start);
for(const edit of edits)html=html.slice(0,edit.start)+edit.replacement+html.slice(edit.end);

// Remove separate sidebar entries. Product Management becomes visible to inventory-only roles;
// its inner Product Management tab and content remain Admin/Super Admin-only.
const navStart=html.indexOf('<nav class="nav">'),navEnd=html.indexOf('</nav>',navStart);
if(navStart<0||navEnd<0)throw Error('Could not locate application sidebar');
let nav=html.slice(navStart,navEnd+'</nav>'.length);
const productButton=takeNavButton(nav,'products');
const visibleProductButton=removeClassToken(productButton,'adminOnly');
nav=nav.replace(productButton,visibleProductButton);
nav=removeNavButton(nav,'inventory');
nav=removeNavButton(nav,'users');
if(nav.includes('data-page="inventory"')||nav.includes('data-page="users"'))throw Error('A child page remains in the sidebar');
if(!nav.includes('data-page="configurations"')||!nav.trimEnd().endsWith('</nav>'))throw Error('Configurations navigation item is missing');
html=html.slice(0,navStart)+nav+html.slice(navEnd+'</nav>'.length);

// In-page tab behavior. Users with Inventory access but without Product Management access
// enter the Product Inventory tab by default.
const pagePattern=/function page\(p\)\{[^\n]*\}/;
const pageMatch=html.match(pagePattern);
if(!pageMatch)throw Error('Could not find the main page navigation function');
const pageFunction=[
"function showModuleTab(parent,tab){const root=document.getElementById(parent);if(!root)return;root.querySelectorAll('[data-module-panel]').forEach(panel=>{panel.hidden=panel.dataset.modulePanel!==tab});root.querySelectorAll('[data-module-tab]').forEach(button=>{const active=button.dataset.moduleTab===tab;button.classList.toggle('active',active);button.setAttribute('aria-selected',String(active))})}",
"function page(p){document.querySelectorAll('.page').forEach(x=>x.classList.toggle('active',x.id===p));document.querySelectorAll('.nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===p));document.getElementById('title').textContent=({dashboard:'Dashboard',products:'Product Management',inventory:'Product Inventory',results:'Impact Results',feeds:'Threat Feeds',users:'User Management',teams:'Team Management',sources:'Source Catalog',queue:'Email Review Queue',priority:'Risk Prioritization',configurations:'Configurations'})[p]||p;if(p==='products'){const canManage=!!(me&&['admin','superadmin'].includes(String(me.role||'').toLowerCase()));showModuleTab('products',canManage?'products':'inventory')}if(p==='teams')showModuleTab('teams','teams')}"
].join('\n');
html=html.replace(pageMatch[0],pageFunction);

// Redirect any existing in-app navigation calls to the new parent page and selected tab.
html=html.replaceAll("page('inventory')","page('products');showModuleTab('products','inventory')");
html=html.replaceAll('page("inventory")','page("products");showModuleTab("products","inventory")');
html=html.replaceAll("page('users')","page('teams');showModuleTab('teams','users')");
html=html.replaceAll('page("users")','page("teams");showModuleTab("teams","users")');

// Consistent, responsive tabs inside each parent module.
const style='<style id="page-level-module-tabs-styles">.module-tabs{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin:0 0 18px;padding:0 0 8px;border-bottom:1px solid var(--line,rgba(148,163,184,.25))}.module-tab{appearance:none;border:1px solid transparent;border-radius:8px;background:transparent;color:var(--muted,var(--ink));font:inherit;font-size:13px;font-weight:600;padding:9px 14px;cursor:pointer;white-space:nowrap}.module-tab:hover{background:rgba(127,146,190,.10)}.module-tab.active{color:var(--ink);background:rgba(127,146,190,.14);border-color:var(--line,rgba(148,163,184,.25))}.module-tab-panel[hidden]{display:none!important}.module-tab-panel{min-width:0;width:100%}@media(max-width:520px){.module-tabs{gap:4px;margin-bottom:14px}.module-tab{padding:8px 10px;font-size:12px}}</style>';
if(!html.includes('</head>'))throw Error('Could not locate document head for module tab styling');
html=html.replace('</head>',style+'</head>');
html+='\n<!-- page-level-module-tabs-v1 -->';
fs.writeFileSync(file,html);

// Validate page nesting, permissions, and the single-entry sidebar.
const finalProducts=extractSection(html,'products');
const finalTeams=extractSection(html,'teams');
const finalNav=html.slice(html.indexOf('<nav class="nav">'),html.indexOf('</nav>')+'</nav>'.length);
if(!finalProducts.inner.includes('data-module-tab="products"')||!finalProducts.inner.includes('data-module-tab="inventory"')||!finalProducts.inner.includes('id="invTable"'))throw Error('Product Inventory tab was not included inside Product Management');
if(!finalTeams.inner.includes('data-module-tab="teams"')||!finalTeams.inner.includes('data-module-tab="users"')||!finalTeams.inner.includes('id="userTable"'))throw Error('User Management tab was not included inside Team Management');
if(html.includes('id="inventory"')||html.includes('id="users"'))throw Error('A child module remains a standalone page');
if(finalNav.includes('data-page="inventory"')||finalNav.includes('data-page="users"'))throw Error('A child module remains a standalone sidebar entry');
if(finalNav.includes('data-page="authentication"')||!finalNav.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'))throw Error('Configurations is not the final top-level navigation entry');
if(!finalProducts.inner.includes('class="module-tab-panel adminOnly" id="productsModulePanel" data-module-panel="products"'))throw Error('Product Management permissions were not preserved');
if(!finalProducts.inner.includes('class="module-tab-panel" id="inventoryModulePanel" data-module-panel="inventory"'))throw Error('Product Inventory access was not preserved');
if(!html.includes("showModuleTab('products',canManage?'products':'inventory')"))throw Error('Product Inventory is not the default tab for inventory-only roles');
console.log('Moved Product Inventory inside Product Management and User Management inside Team Management as in-page tabs.');
