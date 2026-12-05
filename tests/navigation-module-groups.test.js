'use strict';

const { readFrontendSource } = require('./helpers/application-source');const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=readFrontendSource();
function page(id){const at=html.indexOf('id="'+id+'"');if(at<0)return '';const start=html.lastIndexOf('<section',at),end=html.indexOf('</section>',at);return start<0||end<0?'':html.slice(start,end+10)}
function nav(){const start=html.indexOf('<nav class="nav">'),end=html.indexOf('</nav>',start);return start<0||end<0?'':html.slice(start,end+6)}
test('Product Management and Product Inventory are tabs on one page',()=>{
 const products=page('products'),navigation=nav();
 assert.ok(products.includes('data-module-tab="products"'));
 assert.ok(products.includes('data-module-tab="inventory"'));
 assert.ok(products.includes('id="productTable"'));
 assert.ok(products.includes('id="invTable"'));
 assert.ok(!page('inventory'),'Product Inventory is not a standalone page');
 assert.ok(!navigation.includes('data-page="inventory"'),'Product Inventory is not a sidebar entry');
 assert.ok(!navigation.includes('data-page="products" class="adminOnly"'),'Product Management entry remains available to inventory-only roles');
 assert.ok(products.includes('class="module-tab-panel adminOnly" id="productsModulePanel" data-module-panel="products"'),'Product Management permissions remain restricted');
 assert.ok(products.includes('class="module-tab-panel" id="inventoryModulePanel" data-module-panel="inventory"'),'Product Inventory access remains available');
 assert.ok(html.includes("showModuleTab('products',canManage?'products':'inventory')"));
});
test('Team Management and User Management are tabs on one page',()=>{
 const teams=page('teams'),navigation=nav();
 assert.ok(teams.includes('data-module-tab="teams"'));
 assert.ok(teams.includes('data-module-tab="users"'));
 assert.ok(teams.includes('id="teamTable"'));
 assert.ok(teams.includes('id="userTable"'));
 assert.ok(!page('users'),'User Management is not a standalone page');
 assert.ok(!navigation.includes('data-page="users"'),'User Management is not a sidebar entry');
 assert.ok(teams.includes('class="module-tab-panel adminOnly" id="usersModulePanel" data-module-panel="users"'));
});
test('Configurations remains the last sidebar item',()=>{
 const navigation=nav();
 assert.ok(navigation.includes('data-page="configurations"'));
 assert.ok(navigation.trimEnd().endsWith('data-page="configurations" class="superAdminOnly">⚙ &nbsp; Configurations</button></nav>'));
});
test('Child pages are selected using the in-page tab controller',()=>{
 assert.ok(html.includes('function showModuleTab(parent,tab)'));
 assert.ok(html.includes("showModuleTab('products',canManage?'products':'inventory')"));
 assert.ok(html.includes("showModuleTab('teams','teams')"));
 assert.ok(html.includes("showModuleTab('products','inventory')"));
 assert.ok(html.includes("showModuleTab('teams','users')"));
});
