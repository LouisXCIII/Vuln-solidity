"""python3 -I sum.py : screens, families, union clusters, era split -> label_census_r1_sanctuary.json + screen_keys.jsonl.gz"""
import json,gzip,collections,subprocess,sys
W='/home/user/w/';PAT=['C%d'%i for i in range(1,9)]
cg=[json.loads(l) for l in open(W+'cgt.jsonl')]
ca={r['addr'][2:].lower() for r in cg if r.get('addr')};cf={r['fp_sol'] for r in cg if r.get('fp_sol')};vi=set(open(W+'victims.txt').read().split())
E=lambda e:'unknown' if e<0 else '<0.5' if e<5 else '0.5-0.7' if e<8 else '>=0.8'
files=[];G={};AB={};scr=collections.Counter();n=collections.Counter();err=0;FN={}   # FN[exact] -> {src:{era:cnt}}
for src in ('eth','disl'):
    try: fh=gzip.open(W+src+'.out.gz','rt')
    except FileNotFoundError: continue
    for l in fh:
        a,e,f,r,h=json.loads(l);n[src]+=1
        if e is None: err+=1;n[src+'_err']+=1;continue
        why='cgt_holdout_address' if a in ca else 'cgt_holdout_source_hash' if h in cf else 'victim_2025_26_address' if a in vi else ''
        for c,x,b,g in r:
            if g is not None and x not in G: G[x]=g;AB[x]=b
        files.append((src,a,E(e),f,[(c,x) for c,x,b,g in r],why))
print(n,len(G),len(files))
badfn={x for s,a,e,f,r,w in files if w for c,x in r};badab={AB[x] for x in badfn}
out=[];keys=collections.defaultdict(set)
def clusters(ids):
    ids=sorted(ids);am={};s=[str(len(ids))]
    for x in ids: s.append('%d %d %s'%(am.setdefault(AB[x],len(am)),len(G[x]),' '.join(map(str,G[x]))))
    r=subprocess.run([W+'clu'],input='\n'.join(s),capture_output=True,text=True,check=True).stdout.split()
    return dict(zip(ids,r))
def part(p,srcs):
    F=[t for t in files if t[0] in srcs]
    hit=[t for t in F if p in t[3]]
    fns=[(t,x) for t in F for c,x in t[4] if p in c]
    allx={x for t,x in fns};cl=clusters(allx) if allx else {}
    d={'files':collections.Counter(),'fns':collections.Counter()}
    good=[]
    for t in hit:
        if t[5]: d['files'][t[5]]+=1
    for t,x in fns:
        w=t[5] or ('same_code_as_screened_file' if x in badfn or AB[x] in badab else '')
        if w: d['fns'][w]+=1
        else: good.append((t,x))
    gx={x for t,x in good}
    dirty={cl[x] for x in allx-gx}
    gc=collections.defaultdict(collections.Counter)
    for t,x in good: gc[cl[x]][t[2]]+=1
    clean={k:v for k,v in gc.items() if k not in dirty}
    es=lambda C:{k:C.get(k,0) for k in ('<0.5','0.5-0.7','>=0.8','unknown')}
    return {'files':len(hit)-sum(d['files'].values()),'fns':len(good),'fns_distinct_text':len(gx),'abs_fams':len({AB[x] for x in gx}),'union_clusters_clean':len(clean),'union_clusters_before_same_code_screen':len({cl[x] for t,x in fns if not t[5]}),
      'era_split':{'files':es(collections.Counter(t[2] for t in hit if not t[5])),'fns':es(collections.Counter(t[2] for t,x in good)),'union_clusters_clean':es(collections.Counter(v.most_common(1)[0][0] for v in clean.values()))},
      'screens_dropped':{'files':dict(d['files']),'fns':dict(d['fns']),'union_clusters':{'touches_screened_code':len(dirty)},
        'val_v2.3':'not run','eval_gold_carves':'not run','sealed':'not run'}},[(t,x,cl[x]) for t,x in good if cl[x] in clean]
NAME=dict(zip(PAT,['TxOriginAuth','DelegatecallUntrusted','UnprotectedSelfdestruct','BadRandomness','UninitStoragePtr','LockedEther','SigReplay','ArbitrarySend']))
srcs=sorted({t[0] for t in files},reverse=False)
with gzip.open(W+'screen_keys.jsonl.gz','wt') as k:
    for p in PAT:
        tot,good=part(p,srcs)
        r={'pattern_id':p,'name':NAME[p],'ast_needed':p in('C5','C6'),**tot,'by_source':{s:{q:v for q,v in part(p,[s])[0].items() if q in('files','fns','abs_fams','union_clusters_clean')} for s in srcs}}
        out.append(r);print(p,r['files'],r['fns'],r['fns_distinct_text'],r['abs_fams'],r['union_clusters_clean'],r['era_split']['union_clusters_clean'],r['screens_dropped']['files'],r['by_source'],flush=True)
        S=collections.defaultdict(lambda:[None,None,0,set()])
        for t,x,c in good:
            z=S[x];z[0]=c;z[1]=AB[x];z[2]+=1
            if len(z[3])<3: z[3].add(t[0]+':0x'+t[1])
        for x,z in S.items(): k.write(json.dumps({'pattern_id':p,'fn_sha1':x,'abs_sha1':z[1],'cluster':z[0],'n':z[2],'addr':sorted(z[3])})+'\n')
json.dump({'n':n,'results':out},open(W+'sum.json','w'),indent=1)
