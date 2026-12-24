"""controls.py OUT.jsonl SEED ADDON_DIR RARE.jsonl.gz WORK : controls whose answer is known from running the code or from a proof, with the same page layout as the candidates."""
import sys,json,gzip,random,re,os,subprocess,urllib.parse,urllib.request,concurrent.futures as cf
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[HERE,HERE+'/../rare_class_v1/build']
from candidates import Src; from flat import flat
rnd=random.Random(int(sys.argv[2])); A,RARE,WORK=sys.argv[3:6]
R=[json.loads(l) for l in gzip.open(A+'/addon_rows.jsonl.gz')]; Q=[json.loads(l) for l in gzip.open(RARE)]
want=[('IntegerOU',1,8),('DoS',1,8),('TOD',1,8),('CallToUnknown',1,4),('DoSGas',1,8),('IntegerOU',0,15),('DoS',0,15),('TOD',0,12),('CallToUnknown',0,10),('DoSGas',0,14)]
X=float(os.environ.get('CONTROL_SCALE','1')); want=[(c,y,round(n*X+.49)) for c,y,n in want]   # the kit needs 30 % controls
DROP=set(re.findall(r'v24_\w+',open(os.environ['DROP_ROWS']).read())) if os.environ.get('DROP_ROWS') else set()     # old rows found wrong later
pool={}
for r in R:
    if r['use'].startswith('reserve') or r['tier'] not in('V24-P1','V24-N2') or r['id'] in DROP: continue
    pool.setdefault((r['cls'],int(r['label'])),[]).append(dict(r,src='v24',how=r.get('how') or r['tier']))
for r in Q:
    if r['status']=='keep' and (r['chain']=='eth' or r['cls']=='TOD'): pool.setdefault((r['cls'],r['label']),[]).append(dict(r,src='rare',func=r['function'],how='run: '+r['tier']))
need=[]
for c,y,n in want:
    L=pool.get((c,y),[]); rnd.shuffle(L); need.append((c,y,n,L[:n*3]))
F={}; ask={r['sha'] for *_,L in need for r in L if r['src']=='v24'}
for l in gzip.open(A+'/files_addon.jsonl.gz'):
    r=json.loads(l); k=r['sha']
    if k in ask: F[k]=r['text']
def listing(chain,commit,sub):
    c=WORK+'/clone_'+chain
    if not os.path.isdir(c): subprocess.run(['git','clone','-q','--filter=blob:none','--no-checkout','--depth','1','https://github.com/tintinweb/smart-contract-sanctuary-'+chain,c],check=True)
    return subprocess.run(['git','-C',c,'ls-tree','-r','--name-only',commit]+sub,capture_output=True,text=True,check=True).stdout.split('\n')
# BSC: only folders 30-4f, where the known TOD controls came from
L=listing('ethereum','015d0105102504dc8733a18c3543f87f1829a5e8',['contracts/mainnet'])+['BSC:'+p for p in listing('bsc','74cf9ca766e80dc7fc2af7aee4ff6d896002b636',['contracts/mainnet/%02x'%i for i in range(0x30,0x50)])]
ix={p.split('/')[-1][:40].lower():p for p in L}
def get(a):
    if a not in ix: return a,None
    try: return a,urllib.request.urlopen('https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-'+('bsc/74cf9ca766e80dc7fc2af7aee4ff6d896002b636/' if ix[a][:4]=='BSC:' else 'ethereum/015d0105102504dc8733a18c3543f87f1829a5e8/')+urllib.parse.quote(ix[a].replace('BSC:','')),timeout=30).read().decode('utf-8','replace')
    except Exception: return a,None
with cf.ThreadPoolExecutor(16) as e: F.update(e.map(get,{r['address'] for *_,L in need for r in L if r['src']=='rare'}))
out=[];norm=lambda s:re.sub(r'\s+','',re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',s))
for c,y,n,L in need:
    k=0;seen=set()
    for r in L:
        t=F.get(r['sha'] if r['src']=='v24' else r['address'])
        if k==n or not t or r['address'] in seen: continue
        try: S=Src(flat(t),r['contract'] or ix[r['address']].split('/')[-1][41:-4])
        except Exception: continue
        f=next((f for f in S.F if norm(f['code'])==norm(r['code'])),None)
        if not f: continue
        seen.add(r['address']); k+=1; out.append({'id':'d_%s_%d_%d'%(c,y,k),'class':c,'code':f['code'],'context':S.context(f),'truth':'VULN' if y else 'SAFE','source':r['how'],'row':r['id'],'adr':r['address']})
    print(c,y,k,'of',n)
open(sys.argv[1],'w').writelines(json.dumps(x)+'\n' for x in out)
