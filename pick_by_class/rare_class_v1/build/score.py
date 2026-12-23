import json,glob,csv,collections
K=[json.loads(l) for l in open('KIT/key/KEY.jsonl')]; R=json.load(open('rows.json')); A={}
for g in('opus','sonnet'):
    for f in glob.glob('/tmp/grade/%s/*/answers.tsv'%g):
        for r in csv.DictReader(open(f),delimiter='\t',quoting=csv.QUOTE_NONE): A[g,r['uid']]=(r['verdict'],r['note'])
T=collections.defaultdict(collections.Counter); V={}; notes=[]
for k in K:
    o,s=[A.get((g,k['uid'][g]),('MISSING',''))for g in('opus','sonnet')]
    row=R[int(k['id'].split('r')[-1])] if not k['id'].startswith('v24') else None
    tier=(row['tier'] if row else 'v24') + ('/'+k['truth'] if k['truth'] else '')
    v=o[0] if o[0]==s[0] else 'SPLIT'; T[k['cls'],tier][v]+=1; T[k['cls'],tier]['opus '+o[0]]+=1; T[k['cls'],tier]['sonnet '+s[0]]+=1
    V[k['id']]=dict(cls=k['cls'],opus=o[0],sonnet=s[0],opus_note=o[1],sonnet_note=s[1])
    want=k['truth'] or 'VULN'
    if v!=want: notes.append((k['cls'],tier,k['id'],row and row['contract'],row and row['function'],o[0],o[1][:170],s[0],s[1][:170]))
json.dump(V,open('verdicts.json','w'),indent=0)
if __name__=='__main__':
    print(len(A)); [print(k,dict(v)) for k,v in sorted(T.items())]
    for n in sorted(notes,key=str): print(*n,sep=' | ')
