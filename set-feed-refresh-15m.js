'use strict';
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const root=process.cwd();

// Restore the supported 15-minute minimum and use it as the automatic default.
{
 const file=path.join(root,'server.js');
 let src=fs.readFileSync(file,'utf8');
 src=src.replace('refreshMinutes:10,','refreshMinutes:15,');
 src=src.replace('settings.refreshMinutes=settings.refreshMinutes??10;','settings.refreshMinutes=settings.refreshMinutes??15;');
 src=src.replace('Number(settings.refreshMinutes)===60)settings.refreshMinutes=10','Number(settings.refreshMinutes)===60)settings.refreshMinutes=15');
 src=src.replace('Number(settings.refreshMinutes)===10)settings.refreshMinutes=10','Number(settings.refreshMinutes)===10)settings.refreshMinutes=15');
 src=src.replaceAll('Math.max(10,Number(settings.refreshMinutes)||10)','Math.max(15,Number(settings.refreshMinutes)||15)');
 src=src.replaceAll('mins<10||mins>1440','mins<15||mins>1440');
 src=src.replaceAll('Number(b.refreshMinutes)<10||Number(b.refreshMinutes)>1440','Number(b.refreshMinutes)<15||Number(b.refreshMinutes)>1440');
 src=src.replaceAll('between 10 and 1440 minutes','between 15 and 1440 minutes');
 src=src.replace('feed-refresh-10m-default-v1','feed-refresh-15m-default-v1');
 if(!src.includes('refreshMinutes:15,')||!src.includes('Math.max(15,Number(settings.refreshMinutes)||15)')||!src.includes('mins<15||mins>1440'))throw Error('Server 15-minute schedule validation failed');
 fs.writeFileSync(file,src);
}

// Update the schedule input and browser-side validation to match the server.
{
 const file=path.join(root,'public/index.html');
 let html=fs.readFileSync(file,'utf8');
 html=html.replace('id="cfgRefreshMinutes" type="number" min="10" max="1440"','id="cfgRefreshMinutes" type="number" min="15" max="1440"');
 html=html.replaceAll('interval<10||interval>1440','interval<15||interval>1440');
 html=html.replaceAll('between 10 and 1440 minutes','between 15 and 1440 minutes');
 if(!html.includes('id="cfgRefreshMinutes" type="number" min="15" max="1440"')||html.includes('interval<10||interval>1440'))throw Error('Frontend 15-minute schedule validation failed');
 const scripts=html.split('<script').slice(1).map(part=>{const a=part.indexOf('>'),b=part.indexOf('</script>');return a>=0&&b>a?part.slice(a+1,b):''}).filter(x=>x.trim());
 scripts.forEach((code,i)=>new vm.Script(code,{filename:'15-minute-refresh-ui-'+i+'.js'}));
 fs.writeFileSync(file,html);
}

// Align the smoke test with the new default (15 minutes rather than the old 60).
{
 const file=path.join(root,'tests/smoke-test.js');
 let test=fs.readFileSync(file,'utf8');
 test=test.replace(/(refreshMinutes\s*,\s*)60\b/g,'$1'+'15');
 test=test.replace(/(refreshMinutes\s*:\s*)60\b/g,'$1'+'15');
 if(!/refreshMinutes\s*,\s*15\b/.test(test))throw Error('Could not update the schedule default assertion in smoke test');
 fs.writeFileSync(file,test);
}

{
 const file=path.join(root,'package.json');
 if(fs.existsSync(file)){const pkg=JSON.parse(fs.readFileSync(file,'utf8'));pkg.version='4.9.0';fs.writeFileSync(file,JSON.stringify(pkg,null,2)+'\n');}
}
console.log('Set automatic feed refresh to 15 minutes by default; admin can configure 15-1440 minutes; updated validation and smoke test');
