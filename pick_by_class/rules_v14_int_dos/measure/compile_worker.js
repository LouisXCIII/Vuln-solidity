// usage: node compile_worker.js JOBS.jsonl OUTDIR I N   jobs: {id, path, versions:[..]} -> OUTDIR/id.json.gz {version, ast} or {err}
const fs=require('fs'),zlib=require('zlib'),wrapper=require('/home/user/work/node/node_modules/solc/wrapper');
const [,,jobs,out,I,N]=process.argv;const S={};let lastv=null;
const get=v=>{if(!S[v]){for(const k in S)delete S[k];for(const k in require.cache)if(k.includes('soljson'))delete require.cache[k];S[v]=wrapper(require('/home/user/work/solc/soljson-v'.replace('-v','-')+v+'.js'));}return S[v]};
const drop=new Set(['documentation','nameLocation','nameLocations','memberLocation','exportedSymbols','functionSelector','lValueRequested','isLValue','isPure','argumentTypes','typeIdentifierX']);
const trim=n=>{if(Array.isArray(n))return n.map(trim);if(n&&typeof n==='object'){const o={};for(const k in n){if(drop.has(k))continue;if(k==='AST')continue;o[k]=trim(n[k]);}return o}return n};
let js=fs.readFileSync(jobs,'utf8').trim().split('\n').map(JSON.parse).filter((_,i)=>i%N==I);
js.sort((a,b)=>a.versions[0]<b.versions[0]?-1:1);
for(const j of js){const f=out+'/'+j.id+'.json.gz';if(fs.existsSync(f))continue;let r={err:'none'};
 const src=fs.readFileSync(j.path,'utf8').replace(/SPDX-License-Identifier:/g,'SPDX-License-Identifier.').replace(/^[ \t]*import\s[^;]*;/gm,m=>m.replace(/[^\n]/g,' '));
 for(const v of j.versions){try{const o=JSON.parse(get(v).compile(JSON.stringify({language:'Solidity',sources:{'a.sol':{content:src}},settings:{outputSelection:{'*':{'':['ast']}}}})));
  const e=(o.errors||[]).filter(e=>e.severity==='error');if(e.length){r={err:(e[0].formattedMessage||e[0].message||'').slice(0,200),version:v};continue}
  r={version:v,ast:trim(o.sources['a.sol'].ast)};break}catch(e){r={err:'EXC '+String(e).slice(0,150),version:v};for(const k in S)delete S[k]}}
 fs.writeFileSync(f,zlib.gzipSync(JSON.stringify(r),{level:1}))}
