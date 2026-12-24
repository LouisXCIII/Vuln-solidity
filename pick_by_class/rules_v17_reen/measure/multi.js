// node multi.js SRCFY.json OUT.json.gz VERSION : standard-json compile of a verified multi-file source, ASTs only
const fs=require('fs'),zlib=require('zlib'),wrapper=require('/home/user/work/node/node_modules/solc/wrapper');
const [,,f,out,v]=process.argv;const j=JSON.parse(fs.readFileSync(f));const s=wrapper(require('/home/user/work/solc/soljson-'+v+'.js'));
const src={};for(const k in j.sources)src[k]={content:j.sources[k].content};
const o=JSON.parse(s.compile(JSON.stringify({language:'Solidity',sources:src,settings:{remappings:(j.compilation.compilerSettings||{}).remappings||[],viaIR:(j.compilation.compilerSettings||{}).viaIR,outputSelection:{'*':{'':['ast']}}}})));
const e=(o.errors||[]).filter(e=>e.severity==='error');if(e.length)console.log(f,e.length,e[0].formattedMessage.slice(0,300));
const n=Object.keys(o.sources||{}).filter(k=>o.sources[k].ast);fs.writeFileSync(out,zlib.gzipSync(JSON.stringify({version:v,names:n,asts:n.map(k=>o.sources[k].ast),sources:n.map(k=>j.sources[k].content)})));console.log(f,v,n.length)
