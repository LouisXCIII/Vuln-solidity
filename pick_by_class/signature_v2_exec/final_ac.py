import pickle,collections,json; from siglearn import votes,bound; from ac_judged_test import *
S=pickle.load(open('ac_test.pkl','rb')); out=[]
ac=lambda s:{p for p in s if p.startswith('ACC')}
S=[dict(r,a=ac(r['a']),b=ac(r['b'])) for r in S]; S=[r for r in S if r['y'] or r['sig'] or r['a'] or r['b'] or r['key'][:8] in R]
S=[r for r in S if r['res']!='GUARDED']          # three tx.origin alerts of the rule: a phishing check is outside what the run can see
for mode in ('registered','read'):
    T=[]
    for r in S:
        k=r['key'][:8]; y=(1 if k in R else 0) if r['res']=='OPEN' else 1
        if r['res']=='OPEN': assert k in R or k in N,(k,r['a'],r['b'])
        if mode=='read' and k in RUN_WRONG+RUN_UNCLEAR: y=0
        T.append(dict(r,y=y))
    run={r['family'] for r in T if r['y'] and r['res']=='EFFECT'}; allp={r['family'] for r in T if r['y']}
    print('\n==',mode,'| rows',len(T),'families',len({r['family'] for r in T}),'| right EFFECT families',len(run),'| all right families',len(allp))
    G=[('bank',lambda r:r['sig'])]+[('sig%d'%i,lambda r,i=i:i in r['sig']) for i in range(5)]+[('be6911e',lambda r:r['a']),('newest',lambda r:r['b'])]; F={}
    for n,g in G:
        f=[r for r in T if g(r)]; w=votes(f); F[n]={r['family'] for r in f if r['y']}; print('%-8s %d/%d bound %.3f | of the EFFECT families %d/%d'%(n,*w,bound(*w),len(F[n]&run),len(run)))
    for n,k in (('be6911e','a'),('newest','b')):
        fr={r['family'] for r in T if r[k]}; f=[r for r in T if r['sig'] and r['family'] not in fr]; w=votes(f)
        print('bank where',n,'silent: %d/%d bound %.3f'%(*w,bound(*w)),'| rule only',len(F[n]-F['bank']),'| both',len(F[n]&F['bank']),'| EFFECT found by neither',len(run-F['bank']-F[n]))
    if mode=='read': pickle.dump(T,open('ac_final.pkl','wb'))
with open('RESULT_AC.jsonl','w') as o:
    for r in T: o.write(json.dumps(dict(path=r['path'].split('mainnet/')[1],contract=r['contract'],function=r['function'],src=r['src'],family=r['family'],run=r['res'],effects=r.get('effects'),signatures=r['sig'],rule_be6911e=sorted(r['a']),rule_dc5ee74=sorted(r['b']),read_right=r['y']))+'\n')
