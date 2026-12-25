import json,csv,glob,collections,math
K=[json.loads(l) for l in open('KIT/key/KEY.jsonl')];V={};N={}
for g in('opus','sonnet'):
    for f in glob.glob('KIT/graders/%s/*/answers.tsv'%g):
        for r in csv.reader(open(f),delimiter='\t',quoting=csv.QUOTE_NONE):
            if r and r[0]!='uid': V[g,r[0]]=r[1].strip();N[g,r[0]]=' | '.join(r[2:])
src={'kx':'VULN run','kv':'VULN CrySol','kg':'SAFE guard','kr':'SAFE reader'}
for g in('opus','sonnet'):
    c=collections.Counter()
    for k in K:
        if k['truth']: c[(src.get(k['id'][:2],k['cls']+' '+k['truth']),V[g,k['uid'][g]])]+=1
    print(g,dict(c))
S=[(k['id'],V['opus',k['uid']['opus']],V['sonnet',k['uid']['sonnet']],k) for k in K if k['truth'] is None]
print(collections.Counter((a,b) for _,a,b,_ in S))
def wil(k,n,z=1.96):
    p=k/n;d=1+z*z/n;c=p+z*z/2/n;h=z*math.sqrt(p*(1-p)/n+z*z/4/n/n);return round((c-h)/d,3),round((c+h)/d,3)
ag=sum(a==b!='UNSURE' for _,a,b,_ in S);v=sum(a==b=='VULN' for _,a,b,_ in S);print('agree',ag,wil(ag,300),'vuln',v,wil(v,300))
q=[(a=='VULN')+(b=='VULN') for _,a,b,_ in S]
cat=['VULN','SAFE','UNSURE'];pi=[sum((a==c)+(b==c) for _,a,b,_ in S)/600 for c in cat];pe=sum(p*(1-p) for p in pi)/2;pa=sum(a==b for _,a,b,_ in S)/300;print('AC1',round((pa-pe)/(1-pe),3))
for i,a,b,k in S:
    if a!=b or a=='UNSURE': print(i,a,'/',b,'\n  O:',N['opus',k['uid']['opus']],'\n  S:',N['sonnet',k['uid']['sonnet']])
print('--- wrong on known')
for k in K:
    if k['truth']:
        for g in('opus','sonnet'):
            if V[g,k['uid'][g]]!=k['truth']: print(k['id'],k['cls'],k['truth'],g,V[g,k['uid'][g]],N[g,k['uid'][g]][:330])
print('--- EXTERNAL')
x=lambda g,k:'EXTERNAL' in N[g,k['uid'][g]][:40]
st=0
for i,a,b,k in S:
    if x('opus',k) or x('sonnet',k): print(i,a,b,x('opus',k),x('sonnet',k),N['opus',k['uid']['opus']][:200])
    elif a==b!='UNSURE': st+=1
print('G1s',st,wil(st,300))
