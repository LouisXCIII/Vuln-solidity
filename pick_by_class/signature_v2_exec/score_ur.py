from siglearn import *; from ur1 import load_ur
import os; sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','signature_v1')); import accept_signatures as G
L=load_ur('urlf.jsonl'); reps=families(L); old=len(reps[1]); E=load_ur('uref.jsonl'); families(E,reps=reps)
E=[r for r in E if r['family']>=old]; print('test rows',len(E),'families',len({r['family'] for r in E}),'positive families',len({r['family'] for r in E if r['y']}))
B=json.load(open('bank_ur.json')); sig={x['id']:x['all'] for x in B['cover'] if x['keep']}; sig.update({'main:'+'&'.join(a[2:] for a in x['all']):x['all'] for x in B['main']})
pf={r['family'] for r in E if r['y']}; fires=lambda a:(lambda r:set(a)<=set(r['features']))
ru=[r for r in E if r['rule']]; rf={r['family'] for r in ru if r['y']}
print('rule v13 4ae8fc8',votes(ru),'found',len(rf),'of',len(pf))
for i,a in sig.items():
    f=[r for r in E if fires(a)(r)]; w=votes(f); g={r['family'] for r in f if r['y']}
    print(i,a,'votes',w,'bound %.3f'%bound(*w),'found',len(g),'only signature',len(g-rf),'only rule',len(rf-g))
    if i.startswith('ur'):
        for r in f:
            if not r['y']: print('  WRONG',r['res'],r['rule'],r['path'][-46:],r['line'],' '.join(r['code'].split())[:200])
        nr=[r for r in f if r['y'] and not r['rule']]; print('  right by the run, silent rule:',len(nr))
        for r in nr: print('   +',r['path'].split('mainnet/')[1][:9],r['contract'],r['line'],r['kind'],r['function'])
        json.dump([dict(r,ys=0) for r in nr],open('ur_new.json','w'))
