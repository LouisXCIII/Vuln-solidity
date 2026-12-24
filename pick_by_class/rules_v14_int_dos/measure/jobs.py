import sys,json,re,os,hashlib
sys.path.insert(0,'/home/user/Vuln-solidity/pick_by_class/rules_v13')
import ur_typed as U
ROOT=os.environ.get('ROOT','/home/user/data/sanct/contracts/mainnet').rstrip('/')+'/'
V=sorted(tuple(map(int,f[8:-3].split('.'))) for f in os.listdir('solc'))
V=[v for v in V if v>(0,4,12)]
n=0;TAG=os.environ.get('TAG','')
os.makedirs('norm',exist_ok=True)
MASK=re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
UNIT=re.compile(r'\b(?:abstract\s+contract|contract|interface|library)\s+([A-Za-z_$][\w$]*)\s*(?:is\s+([^{]*))?\{')
def norm(s):
    """imports and version pragmas dropped, bases moved before derived contracts, repeated units dropped"""
    m=MASK.sub(lambda x:re.sub(r'[^\n]',' ',x.group(0)),s)
    abi=re.findall(r'pragma\s+(?:abicoder|experimental)\s+[^;]+;',m)
    units,pos,free=[],0,[]
    while True:
        x=UNIT.search(m,pos)
        if not x: free.append((pos,len(m)));break
        d,j=1,x.end()
        while d and j<len(m):
            d+=(m[j]=='{')-(m[j]=='}'); j+=1
        free.append((pos,x.start())); units.append((x.group(1),re.findall(r'([A-Za-z_$][\w$]*)\s*(?:\([^{]*?\))?\s*(?:,|$)',re.sub(r'\([^()]*\)','',x.group(2) or '').strip()),x.start(),j)); pos=j
    fr=''
    for a,b in free:
        t,q=s[a:b],m[a:b]
        for y in reversed(list(re.finditer(r'\b(?:import|pragma)\b[^;]*;',q))): t,q=t[:y.start()]+t[y.end():],q[:y.start()]+q[y.end():]
        if q.strip(): fr+=q+'\n'
    by={};
    for u in units: by.setdefault(u[0],u)
    out,done=[],set()
    def put(n,seen=()):
        if n in done or n not in by or n in seen: return
        for b in by[n][1]: put(b,seen+(n,))
        done.add(n); out.append(s[by[n][2]:by[n][3]])
    for u in units: put(u[0])
    return '\n'.join((abi[-1:] if abi else [])+([fr] if fr.strip() else [])+out)
with open(sys.argv[2],'w') as o:
    for l in open(sys.argv[1]):
        j=json.loads(l); s=open(ROOT+j['path'],encoding='utf-8',errors='replace').read()
        sp=re.findall(r'\bpragma\s+solidity\s+([^;]+);',U.V12.strip(s))
        fit=[v for v in V if all(U._satisfies(v,x) for x in sp)]
        if not fit:
            z=[tuple(map(int,y)) for x in sp for y in re.findall(r'(\d+)\.(\d+)\.(\d+)',x)]
            fit=[v for v in V if z and v[:2]==max(z)[:2] and v>=max(z)]
        if not fit: n+=1; continue
        i=TAG+re.sub(r'\W','_',j['path'])[:70]; open('norm/'+i+'.sol','w').write(norm(s))
        vs=[fit[-1]]+([fit[0]] if len(fit)>1 else [])
        o.write(json.dumps(dict(id=TAG+re.sub(r'\W','_',j['path'])[:70],path='norm/'+i+'.sol',src=TAG+j['path'],versions=['%d.%d.%d'%v for v in vs]))+'\n')
print('skipped',n)
