'use strict';
const fs=require('node:fs');
const path=require('node:path');
const root=process.cwd();
const htmlFile=path.join(root,'public/index.html');
let html=fs.readFileSync(htmlFile,'utf8');
html=html.replaceAll('IT-reported','team-reported');
html=html.replace('Remediation details saved. Inventory verification will confirm the patch.','Remediation status and notes saved successfully. Inventory verification will confirm the patch.');
fs.writeFileSync(htmlFile,html);
const serverFile=path.join(root,'server.js');
let server=fs.readFileSync(serverFile,'utf8');
server=server.replaceAll('IT-reported','team-reported');
fs.writeFileSync(serverFile,server);
const packageFile=path.join(root,'package.json');
if(fs.existsSync(packageFile)){const pkg=JSON.parse(fs.readFileSync(packageFile,'utf8'));pkg.version='4.8.3';fs.writeFileSync(packageFile,JSON.stringify(pkg,null,2)+'\n');}
if(!html.includes('Remediation status and notes saved successfully.'))throw new Error('Remediation save confirmation text is missing');
if(html.includes('IT-reported'))throw new Error('Team-neutral remediation wording was not applied');
if(server.includes('IT-reported'))throw new Error('Team-neutral server wording was not applied');
console.log('Applied team-neutral patch reporting and remediation save confirmation (all assigned owning teams)');
