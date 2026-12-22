import sys,json,gzip,os;sys.path.insert(0,'/home/user/work/rule');sys.setrecursionlimit(8000)
import hashlib,re
from multiprocessing import Pool
import time_reen_typed as R
def one(l):
    j=json.loads(l);f='ast/'+j['id']+'.json.gz'
    if not os.path.exists(f): return j['id'],'missing',[],[]
    d=json.load(gzip.open(f))
    if 'ast' not in d: return j['id'],'ERR '+d['err'][:80],[],[]
    s=open(j['path'],encoding='utf-8',errors='replace').read(); b=s.encode('utf-8','replace'); er=[]
    h=R.findings([d['ast']],[s],tuple(map(int,d['version'].split('.'))),errors=er)
    for x in h:
        a,k=map(int,(x['fsrc']).split(':')[:2])
        x['code']=b[a:a+k].decode('utf-8','replace'); x['fh']=hashlib.md5(re.sub(r'\s+','',re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',x['code'])).encode()).hexdigest()[:12]; x['path']=j['src'];x['id']=j['id']
    return j['id'],'ok',h,er
if __name__=='__main__':
    from collections import Counter
    st,pc,u=Counter(),Counter(),{}
    with Pool(3) as p:
        for i,s,h,er in p.imap(one,open(sys.argv[1]),4):
            st[s[:3]]+=1
            for e in er[:1]: print('EXC',i,e)
            for x in h:
                k=(x['pid'],x['fh'])
                if k not in u: u[k]=x; pc[x['pid']]+=1
    json.dump(list(u.values()),open(sys.argv[2],'w'))
    print(st,pc)
