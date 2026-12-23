import json,sys,urllib.request,concurrent.futures as cf,os,pickle,re,time
O='/home/user/src2'; os.makedirs(O,exist_ok=True)
P,held=pickle.load(open('/home/user/w/idx.pkl','rb'))
def get(u):
    for i in range(3):
        try: return urllib.request.urlopen(urllib.request.Request(u,headers={'User-Agent':'research-client'}),timeout=40).read()
        except urllib.error.HTTPError as e:
            if e.code==404: return None
            time.sleep(2*(i+1))
        except Exception: time.sleep(2)
    return False
def one(a):
    a=a.lower()
    if a in held: return a,'HELD'
    f=f'{O}/{a}.sol'
    if os.path.exists(f): return a,'have'
    if a in P:
        import urllib.parse
        b=get('https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-ethereum/015d0105102504dc8733a18c3543f87f1829a5e8/'+urllib.parse.quote(P[a]))
        if b: open(f,'wb').write(b); return a,'sanctuary'
    b=get(f'https://sourcify.dev/server/v2/contract/1/0x{a}?fields=sources,compilation')
    if b is None: return a,'none'
    if b is False: return a,'err'
    r=json.loads(b); s=r.get('sources') or {}
    if not s: return a,'nosrc'
    json.dump(r,open(f'{O}/{a}.json','w'))
    open(f,'w').write('\n'.join('// FILE '+k+'\n'+v['content'] for k,v in s.items())); return a,'sourcify'
if __name__=='__main__':
    A=[x.strip() for x in open(sys.argv[1])]
    with cf.ThreadPoolExecutor(6) as e: R=dict(e.map(one,A))
    import collections; print(collections.Counter(R.values())); json.dump(R,open(sys.argv[1]+'.res','w'))
