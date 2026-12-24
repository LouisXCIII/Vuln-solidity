import json,glob,sys,collections; sys.path.insert(0,'/home/user/s'); from norm import lb
R={('K' if r['keep'] else 'D')+'%03d'%r['order']:r for r in map(json.loads,open('/home/user/fresh/filt.jsonl'))}; out=[]
for kit in sys.argv[1:]:
    A={}
    for g in('opus','sonnet'):
        for f in glob.glob(f'{kit}/graders/{g}/*/answers.tsv'):
            for l in open(f):
                p=l.rstrip('\n').split('\t')
                if p[0]!='uid': A[g,p[0]]=(p[1],p[2],p[-1])
    for l in open(kit+'/key/KEY.jsonl'):
        k=json.loads(l)
        if k['truth']:
            for g in('opus','sonnet'):
                v=A[g,k['uid'][g]]
                if v[0]!=k['truth']: print('decoy',k['id'],k['truth'],g,v[0],v[2][:150])
            continue
        r=R[k['id']]; r['id']=k['id']; r['cls']=k['cls']; r['v']={g:A[g,k['uid'][g]] for g in('opus','sonnet')}; r['ok']=all(x[0]=='VULN' for x in r['v'].values()); out.append(r)
f=lambda S:f"{sum(r['ok'] for r in S)}/{len(S)}"+(f" = {sum(r['ok'] for r in S)/len(S):.1%} lb {lb(sum(r['ok'] for r in S),len(S)):.1%}" if S else '')
for t in 'KD':
    S=[r for r in out if r['id'][0]==t]; print(t,f(S)); 
    for c in sorted({r['cls'] for r in S}): print('   ',c,f([r for r in S if r['cls']==c]))
    for c in sorted({r['pid'] for r in S}): print('       ',c,f([r for r in S if r['pid']==c]))
    for r in S:
        if not r['ok']: print('  -',r['id'],r['pid'],r['contract']+'.'+r['function'],*('\n      '+g+' '+r['v'][g][0]+' '+r['v'][g][2][:230] for g in r['v']))
json.dump(out,open('/home/user/fresh/graded.json','w'))
