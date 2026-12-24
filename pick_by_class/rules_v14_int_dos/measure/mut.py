# mut.py: SAFE_INT functions with one bounding check deleted; kept when the byte code then wraps -> mut.exec
import json,re,sys,glob,subprocess,random
sys.path[:0]=['rule','.']; sys.setrecursionlimit(8000)
X=[json.loads(l) for f in glob.glob('s[1-9].jsonl') for l in open(f)]
random.Random(3).shuffle(X); jobs=[];n=0;seen=set()
for x in X:
    c=x['code']
    ch=[m for m in re.finditer(r'\brequire\s*\((?:[^()]|\([^()]*\))*\)\s*;|\bassert\s*\((?:[^()]|\([^()]*\))*\)\s*;',c) if re.search(r'[<>]',m.group(0))]
    if not ch or x['id'] in seen: continue
    for m in ch[:3]:
        b=open('norm/'+x['id']+'.sol','rb').read(); a,k=map(int,x['fsrc'].split(':')[:2]); t=b[a:a+k].decode()
        if t!=c: break
        i='mut%d_%s'%(n,x['id'][:50]); n+=1; seen.add(x['id'])
        open('norm/'+i+'.sol','wb').write(b[:a]+(t[:m.start()]+t[m.end():]).encode()+b[a+k:]); jobs.append(dict(id=i,path='norm/'+i+'.sol',src=x['path'],versions=[x['version']],fn=x['function']))
    if n>90: break
open('mut.jobs','w').write('\n'.join(map(json.dumps,jobs))+'\n'); print(len(jobs))
