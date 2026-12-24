# python3 recall.py prep | score
import os,re,json,sys,subprocess,glob,gzip
sys.path.insert(0,'bin')
RS='/home/user/inpluslab/reentrancystudy-data/reentrant_contracts';SB='/home/user/smartbugs/smartbugs-curated/dataset'
SETS={'icse':(RS,''),'sbr':(SB,'reentrancy'),'sbb':(SB,'bad_randomness'),'sbt':(SB,'time_manipulation')}
FN=re.compile(r'\b(?:function\s*([\w$]*)|(constructor|receive|fallback))\s*\(')
if sys.argv[1]=='prep':
    js='';lab={}
    for t,(root,sub) in SETS.items():
        fs=[os.path.relpath(p,root) for p in sorted(glob.glob(os.path.join(root,sub,'*.sol')))]
        open('rc.jsonl','w').write('\n'.join(json.dumps(dict(path=f)) for f in fs))
        subprocess.run([sys.executable,'bin/jobs.py','rc.jsonl','rc.jobs'],env=dict(os.environ,ROOT=root,TAG=t+'_'),check=True); js+=open('rc.jobs').read()
        for f in fs:
            s=open(os.path.join(root,f),encoding='utf-8',errors='replace').read(); L=[]
            for m in re.finditer(r'//\s*<yes>[^\n]*',s):
                a=[x for x in FN.finditer(s,0,m.start())]; b=FN.search(s,m.end())
                nx=re.match(r'\s*(?://[^\n]*\s*)*function',s[m.end():])
                g=b if nx else a[-1] if a else None
                if g: L.append(g.group(1) or g.group(2) or 'fallback')
            lab[t+'_'+f]=L
    open('recall.jobs','w').write(js);json.dump(lab,open('recall.lab.json','w'));print(len(lab),sum(map(len,lab.values())))
else:
    from collections import Counter
    lab=json.load(open('recall.lab.json'));H=json.load(open('recall.hits.json'));C={}
    for l in open('recall.jobs'):
        j=json.loads(l);d=json.load(gzip.open('ast/'+j['id']+'.json.gz')); t=j['src'].split('_')[0];c=C.setdefault(t,Counter());c['files']+=1
        if 'ast' not in d: c['not compiled']+=1;continue
        src=open(j['path'],errors='replace').read();want='TIME' if t in('sbb','sbt') else 'REEN'
        h={x['function'] for x in H if x['id']==j['id'] and x['pid'].startswith(want)}
        L=lab[j['src']]; ok=any(f in h for f in L)
        pot=bool(re.search(r'\bAddMessage\b|LogFile|\bLog\b\s+\w*[lL]og|TransferLog|\.AddMessage',src))
        c['hit' if ok else 'miss, logs to an outside contract' if pot else 'miss']+=1
        if not ok: print(t,'MISS',j['src'][-60:],L,'LOG' if pot else '','alerts elsewhere '+str(h) if h else '')
    for t in C: print(t,dict(C[t]))
