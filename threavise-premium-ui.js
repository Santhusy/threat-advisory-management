'use strict';
const fs=require('node:fs'),path=require('node:path');
const html=fs.readFileSync(path.join(process.cwd(),'public/index.html'),'utf8');
const head=html.match(/<head\b[^>]*>[\s\S]*?<\/head>/i);
console.log('THREAVISE_HEAD_DIAG_BEGIN\n'+(head?head[0]:'HEAD_NOT_FOUND')+'\nTHREAVISE_HEAD_DIAG_END');
for(const term of ['<aside','class="brand"','class="authbox"','class="authback"','id="login','Sign in','</body>']){
 let at=-1,count=0;
 while((at=html.indexOf(term,at+1))>=0&&count++<3)console.log('THREAVISE_MARKUP_'+term.replace(/[^a-z]/gi,'_')+'\n'+html.slice(Math.max(0,at-500),Math.min(html.length,at+2600)));
}
const css=(html.match(/<style\b[^>]*>[\s\S]*?<\/style>/gi)||[]);
console.log('THREAVISE_STYLE_SUMMARY\n'+css.map(x=>x.slice(0,170)).join('\n---\n'));
