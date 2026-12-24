"""pick.py CAND.jsonl PICK.jsonl [KNOWN.jsonl.gz ...] : filters, clone clusters, and a draw per kind of effect. Every step is counted."""
import sys,json,gzip,re,collections,random,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import sol_helpers as H
R=[json.loads(l) for l in open(sys.argv[1])]; C=collections.defaultdict(collections.Counter); rnd=random.Random(20261224); keep=[]
USER={'b0b0'+'0'*32+'100%d'%i:n for i,n in ((1,'A'),(2,'B'),(3,'C'))}
def granted(seq):
    '''people who may hold rights: named in a call of the owner or of somebody who holds rights'''
    g={'owner'}
    for t in seq[:-1]:
        if t.split(' ',1)[0] in g: g|={n for a,n in USER.items() if a in t}
    return g
TOTAL=int(os.environ.get('MAX_GRADED','125'))                          # the common kinds STUCK and PARAM share what the rare kinds leave
CAP=dict(WRAP=250,REFUSE=100,FORCED=40,COPY=40,SHIFT=60,GROW=80,DELEG=80,ANYCALL=50,STUCK=0,PARAM=0)
REFUSER='b0b0'+'0'*32+'1003'                # the participant that turns into a refusing contract
for r in R:
    C[r['cls']]['1 functions with an effect']+=1
    ok=[]
    for x in r['evidence']:
        k=x['kind']
        if x.get('trusted'): x['why']='caller was given rights by the owner'; continue
        if k in('WRAP','DELEG','ANYCALL','COPY','SHIFT','PARAM','STUCK') and x['seq'][-1].split(' ',1)[0] in granted(x['seq']): x['why']='caller was given rights by the owner'; continue
        if k=='STUCK' and x['self'] or k=='STUCK' and re.search(r'init|setup',x['fn'],re.I): x['why']='works once by design (set-up or a second call of itself)'; continue
        if k=='SHIFT' and not (re.match(r'\(true, [1-9]',x['alone']) and (x['after'][:6]=='(false' or int(x['after'][7:-1])<int(x['alone'][7:-1]))): x['why']='the pending call does not lose ether'; continue
        if k=='WRAP' and x['how']=='guard': x['tier']=2
        if k=='STUCK' and (x['variants']<3 or x['victims']<2): x['why']='fewer than 3 working calls or 2 people'; continue
        if k=='REFUSE' and REFUSER in x['seq'][-1]: x['why']='the caller names the refusing receiver himself'; continue
        ok.append(x)
    if not ok: C[r['cls']]['2 dropped: '+(r['evidence'][0].get('why') or '?')]+=1; continue
    r['kinds']=sorted({x['kind'] for x in ok}); r['ok']=ok; keep.append(r)
for r in keep: r['sh']=H.shingles(r['code'])
known=collections.defaultdict(list)
for p in sys.argv[3:]:
    for l in (gzip.open(p,'rt') if p.endswith('.gz') else open(p)):
        o=json.loads(l)
        known[o['cls']].append((H.shingles(o['code']),o['label'],o['id']))
out=[];STR=collections.defaultdict(list)
for c in sorted({r['cls'] for r in keep}):
    L=[r for r in keep if r['cls']==c]; C[c]['3 pass the filters']=len(L)
    nr=H.near([r['sh'] for r in L],[k[0] for k in known[c]]) if known[c] else {}
    for i,r in enumerate(L): r['known']=known[c][nr[i][0]][2] if i in nr else None
    C[c]['4 dropped: near copy of a labelled function']=len(nr); L=[r for r in L if not r['known']]
    g=H.clusters([r['sh'] for r in L]); G=collections.defaultdict(list)
    for r,q in zip(L,g): G[q].append(r)
    C[c]['5 clusters']=len(G); reps=[]
    for q,m in G.items(): m.sort(key=lambda r:(min(x.get('tier',1) for x in r['ok']),r['path'])); r=m[0]; r['copies']=len(m); reps.append(r)
    for r in reps: STR[min(r['kinds'],key=lambda k:list(CAP).index(k)),c].append(r)
for (k,c),m in sorted(STR.items()): m.sort(key=lambda r:r['path']); rnd.shuffle(m); C[c]['6 clusters by '+k]=len(m)
left=TOTAL-sum(min(len(m),CAP[k]) for (k,_),m in STR.items())
a,b=(sum(len(m) for (k,_),m in STR.items() if k==x) for x in ('STUCK','PARAM')); CAP['STUCK']=min(a,max(0,left*2//5)); CAP['PARAM']=min(b,max(0,left-CAP['STUCK']))
for (k,c),m in sorted(STR.items()): C[c]['7 sent to grading '+k]=len(m[:CAP[k]]); out+=[dict(r,stratum=k,stratum_size=len(m)) for r in m[:CAP[k]]]
for i,r in enumerate(out): r.pop('sh'); r['id']='f_%s_%s_%s'%(r['cls'],r['adr'][:10],r['key'][:6])
with open(sys.argv[2],'w') as o: o.writelines(json.dumps(r)+'\n' for r in out)
for c in C:
    print(c); [print('   ',k,v) for k,v in sorted(C[c].items())]
json.dump({c:dict(v) for c,v in C.items()},open(sys.argv[2]+'.stages.json','w'),indent=1); print(len(out))
