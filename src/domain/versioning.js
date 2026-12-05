'use strict';

function norm(x){return String(x||'').trim().toLowerCase()}
function verCmp(a,b){const aa=String(a||'').replace(/^v/i,'').split(/[.+-]/),bb=String(b||'').replace(/^v/i,'').split(/[.+-]/);for(let i=0;i<Math.max(aa.length,bb.length);i++){let x=aa[i]||'0',y=bb[i]||'0',nx=Number(x),ny=Number(y),c=!Number.isNaN(nx)&&!Number.isNaN(ny)?nx-ny:x.localeCompare(y);if(c)return c>0?1:-1}return 0}
function assess(a,i,match){
 const v=String(i.version||'').trim(),aff=String(a.affected||'').trim(),fix=String(a.fixed||'').trim();
 let verdict='VERIFY MATCH',check='Affected-version details not sufficient';
 if(!aff&&!fix)check='Affected versions / fixed version not provided';
 else if(!v)check='Inventory version missing';
 else if(fix&&verCmp(v,fix)>=0){verdict='NOT AFFECTED';check='Version is at or above fixed version'}
 else if(aff.toLowerCase()==='all'){verdict='IMPACTED';check='All versions are affected'}
 else if(aff){
  const ranges=aff.split(';').map(x=>x.trim()).filter(Boolean);let evaluated=false,hit=false;
  for(const range of ranges){
   if(range.toLowerCase()==='all'){evaluated=true;hit=true;break}
   const tokens=range.match(/(>=|<=|>|<|=)\s*([\w.+*-]+)/g)||[];
   if(!tokens.length)continue;
   let ok=true;
   for(const token of tokens){const m=token.match(/(>=|<=|>|<|=)\s*([\w.+*-]+)/);if(!m)continue;const c=verCmp(v,m[2]);if(m[1]==='>='&&c<0||m[1]==='<='&&c>0||m[1]==='>'&&c<=0||m[1]==='<'&&c>=0||m[1]==='='&&c!==0)ok=false}
   evaluated=true;if(ok){hit=true;break}
  }
  if(evaluated){verdict=hit?'IMPACTED':'NOT AFFECTED';check=hit?'Version matches affected-version range':'Version is outside affected-version ranges'}
  else check='Affected-version statement requires manual verification';
 }
 if(match==='Partial'&&verdict==='IMPACTED')verdict='LIKELY IMPACTED';
 return {verdict,versionCheck:check};
}

module.exports = { norm, verCmp, assess };
