# round 5: streams the repository archive once; only candidate files of the chosen folders are written, files of held incidents are skipped by name before they are read.
# fetch5.py CHAIN SHA LO HI TAG [LIST_TO_LEAVE_OUT]
import sys,re,os,json,tarfile,urllib.request;sys.path.insert(0,'bin')
import cand17 as K
from multiprocessing import Pool
chain,sha,lo,hi,tag=sys.argv[1:6];lo,hi=int(lo,16),int(hi,16);ROOT='/home/user/round5/%s/'%chain;K.ROOT=ROOT
held={l.strip().lower() for l in open('held.addr')};out={l.strip().lower() for l in open(sys.argv[6])} if len(sys.argv)>6 else set()
n=dict(files=0,held=0,listed=0,kept=0);seen=set()
def scan(x):
    p,b=x;f='/dev/shm/r5_%d.sol'%os.getpid();open(f,'wb').write(b);r=K.one(f);return p,b if r else None,r and r[2]
def stream():
    t=tarfile.open(fileobj=urllib.request.urlopen('https://codeload.github.com/tintinweb/smart-contract-sanctuary-%s/tar.gz/%s'%(chain,sha)),mode='r|gz')
    for m in t:
        q=m.name.split('/')
        if not m.isfile() or len(q)!=5 or q[1:3]!=['contracts','mainnet'] or not re.fullmatch('[0-9a-f]{2}',q[3]) or not lo<=int(q[3],16)<=hi or not q[4].endswith('.sol'): continue
        n['files']+=1
        if q[4][:40].lower() in held: n['held']+=1;continue
        if (q[3]+'/'+q[4]).lower() in out: n['listed']+=1;continue
        yield q[3]+'/'+q[4],t.extractfile(m).read()
if __name__=='__main__':
    os.makedirs(ROOT,exist_ok=True);C=[]
    with Pool(3) as p:
        for path,b,r in p.imap(scan,stream(),20):
            if b is None: continue
            C.append((path,r));os.makedirs(ROOT+path[:2],exist_ok=True);open(ROOT+path,'wb').write(b)
    with open('h5%s.cand'%tag,'w') as o:
        for path,r in sorted(C):
            if set(r)-seen: seen|=set(r);n['kept']+=1;o.write(json.dumps(dict(path=path,t=[],r=r))+'\n')
    print(chain,n)
