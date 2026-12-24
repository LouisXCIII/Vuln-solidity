# scan.py JOBS OUT.json [workers]: rule on compiled files
import orjson,sys,json,gzip,os,re,hashlib,time,signal
sys.path.insert(0,'/home/user/work/rule'); sys.setrecursionlimit(8000)
from multiprocessing import Pool
from collections import Counter
from cand import CM
CAND={}
class TO(Exception): pass
def one(l):
    import facts as F, int_dos as I
    j=json.loads(l); f='ast/'+j['id']+'.json.gz'
    if not os.path.exists(f): return j['id'],'missing',[],0
    d=orjson.loads(gzip.open(f).read())
    if 'ast' not in d: return j['id'],'ERR',[],0
    s=open(j['path'],encoding='utf-8',errors='replace').read(); b=s.encode('utf-8','replace'); t=time.time()
    def h(*a): raise TO()
    pass
    try:
        u=F.Unit({'a.sol':d['ast']},{'a.sol':s}); C=CAND.get(j['src']); memo={}
        def fresh(g):
            k=g['id']
            if k not in memo:
                q=hashlib.md5(re.sub(r'\s+','',CM.sub(' ',u.text(g))).encode()).hexdigest()[:12]; memo[k]={a for a in 'id' if q in C[a]}
            return memo[k]
        H=I.findings(u,tuple(map(int,d['version'].split('.'))),fresh if C else None)
    except TO: return j['id'],'TIMEOUT',[],60
    except Exception as e:
        import traceback; return j['id'],'EXC '+traceback.format_exc()[-300:],[],0
    finally: pass
    for x in H:
        a,k=map(int,x['fsrc'].split(':')[:2]); x['code']=b[a:a+k].decode('utf-8','replace')
        x['fh']=hashlib.md5(re.sub(r'\s+','',re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',x['code'])).encode()).hexdigest()[:12]; x['id']=j['id']; x['path']=j['src']; x['version']=d['version']
    return j['id'],'ok',H,time.time()-t
if __name__=='__main__':
    import resource,tempfile,shutil
    n=int(sys.argv[3]) if len(sys.argv)>3 else 4; LIM=45
    import facts,int_dos
    for l in (open(sys.argv[1].replace('.jobs','.cand')) if os.path.exists(sys.argv[1].replace('.jobs','.cand')) else []):
        q=json.loads(l); CAND[q['path']]=q
    st,pc,u,T=Counter(),Counter(),{},[]; J=list(open(sys.argv[1])); __import__("random").Random(1).shuffle(J); tmp=tempfile.mkdtemp(); live={}; k=0; full=len(sys.argv)>4
    def take(i,s,h,t):
        st[s[:3]]+=1; T.append((round(t,1),i))
        if s[:3]=='EXC': print(i,s,flush=True)
        for x in h:
            q=(x['pid'],x['fh'])
            if q not in u: u[q]=x; pc[x['pid']]+=1
    while k<len(J) or live:
        while k<len(J) and len(live)<n:
            pid=os.fork()
            if pid==0:
                resource.setrlimit(resource.RLIMIT_AS,(3<<30,3<<30))
                try: r=one(J[k])
                except BaseException as e: r=(json.loads(J[k])['id'],'CRASH '+str(e)[:100],[],0)
                json.dump(r,open(tmp+'/%d'%k,'w')); os._exit(0)
            live[pid]=(k,time.time()); k+=1
        pid,_=os.waitpid(-1,os.WNOHANG)
        if pid:
            i,_=live.pop(pid)
            f=tmp+'/%d'%i
            try: take(*json.load(open(f)))
            except Exception: take(json.loads(J[i])['id'],'KILLED',[],LIM)
            if (sum(st.values()))%400==0: print(sum(st.values()),dict(st),dict(pc),flush=True)
        else:
            for p,(i,t) in list(live.items()):
                if time.time()-t>LIM: os.kill(p,9)
            time.sleep(.01)
    shutil.rmtree(tmp)
    json.dump(list(u.values()),open(sys.argv[2],'w'))
    print(st,pc,sorted(T)[-5:],sum(t for t,_ in T))
