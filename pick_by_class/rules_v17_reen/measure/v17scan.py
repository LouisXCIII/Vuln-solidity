import sys,json,gzip,os,hashlib,re,collections;sys.setrecursionlimit(9000);sys.path.insert(0,'/home/user/Vuln-solidity/pick_by_class/rules_v17_reen')
import reen_attacks as Q
from multiprocessing import Pool
import signal
def one(i):
    signal.alarm(60)
    try:
        d=json.load(gzip.open('ast/'+i+'.json.gz'))
        if 'ast' not in d: return i,None,None
        s=open('norm/'+i+'.sol',encoding='utf-8',errors='replace').read();er=[]
        h=Q.findings([d['ast']],[s],tuple(map(int,d['version'].split('.'))),er);b=s.encode()
        for x in h:
            a,n=map(int,x['fsrc'].split(':')[:2]);c=b[a:a+n].decode(errors='replace');x.update(id=i,code=c,fh=hashlib.md5(re.sub(r'\s+','',c).encode()).hexdigest()[:12],node=None)
        return i,h,er[:1]
    except TimeoutError: return i,None,['timeout']
    except Exception as e: return i,None,[repr(e)[:150]]
    finally: signal.alarm(0)
def al(*a): raise TimeoutError
if __name__=='__main__':
    signal.signal(signal.SIGALRM,al)
    held={l.strip().lower() for l in open('held.addr')}
    ids=[]
    for f in sys.argv[2:]:
        for l in open(f):
            j=json.loads(l)['id']
            if os.path.exists('ast/'+j+'.json.gz') and not any(a.lower() in held for a in re.findall(r'[0-9a-fA-F]{40}',j)): ids.append(j)
    ids=list(dict.fromkeys(ids));n=collections.Counter();U={}
    with Pool(3,maxtasksperchild=150) as p:
        for i,h,e in p.imap_unordered(one,ids,10):
            n['none' if h is None else 'ok']+=1
            if e: n[e[0][:80]]+=1
            for x in h or []: U.setdefault((x['pid'],x['fh']),x)
    json.dump(list(U.values()),open(sys.argv[1],'w'));print(len(ids),n.most_common(8),collections.Counter(k[0] for k in U))
