import json,collections,pages,random
T=pages.T
P=json.load(open('pages.json')); TW=json.load(open('twins.json')); V=json.load(open('vcand.json'))
def other(h):
    n=open('norm/'+h['path'].replace('/','_'),encoding='utf-8').read(); v=tuple(map(int,h['v'].split('.')))
    a=pages.scan.U._solc(v,{'a.sol':n},(),60)[0]['a.sol']
    x=next(x for x in T.findings([a],[n],v,[],raw=True) if x['pid'].endswith('SELLER_PRICE') and x['entry_src']==h['entry_src'])
    oname=x['_x']['other']['src']; u,_,_=pages.load(h['path'],h['v']); leaf,f,r=pages.runs(u,h)
    return pages.render(u,leaf,f,r,h['v'],next(q for q in leaf.entries if q['src']==oname))
Z=[0,1,2,3,4,8,9,10,13,14,15,16,17,18,19,20,21,22,25,27,28,29,77,78,79,80,30,31,33,34,37,38,39,42,43,45,47,49,51,53,54,55,57,58,64,65,66,67,68,73,74,75,76]+list(range(87,99))+[99,101]
Y=[2,3,4,5,7,11,12,14,18,19,20,22,25,26,28,30,31,32,36,39,60,63,64,67,68,71,75,77,78,83,138,139,145,147,149,153,154,156,173,174,177,182,183,98,99,103,113,115,117,122,128,129,132,191,193,196,198,202,204]
al=[]
for i,x in enumerate(P):
    if x['shape']=='SELLER_PRICE': x['page']=other(x)
    al.append(dict(id='A%03d'%i,**{'class':'TOD'},code=x['page'],context=''))
de=[dict(id='S%03d'%i,**{'class':'TOD'},code=TW[i]['page'],context='',truth='SAFE',source='edit: '+TW[i]['kind'],shape=TW[i]['shape'],path=TW[i]['path'],entry=TW[i]['entry']) for i in Z]
for i in Y:
    x=V[i]
    if x['shape']=='SELLER_PRICE': x['page']=other(x)
    de.append(dict(id='V%03d'%i,**{'class':'TOD'},code=x['page'],context='',truth='VULN',source='development alert read by Claude',shape=x['shape'],path=x['path'],entry=x['entry']))
json.dump(P,open('pages.json','w'))
for n,L in(('alerts',al),('decoys',de)): open(n+'.jsonl','w').writelines(json.dumps(x)+'\n' for x in L)
c=collections.Counter(x['code'] for x in al+de); print(len(al),len(de),collections.Counter((d['truth'],d['shape']) for d in de),'dup pages',[k for k in c.values() if k>1])
