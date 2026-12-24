import sys,json,gzip,re;sys.path.insert(0,'/home/user/work/rule');sys.setrecursionlimit(8000)
import time_reen_typed as R
class Rec(R.Run):
    def __init__(s,*a): s.used=[]; super().__init__(*a)
    def call_fn(s,f,args):
        if f.get('body') and f not in s.used: s.used.append(f)
        return super().call_fn(f,args)
    def _mods(s,f,mods):
        for m in mods[:1]:
            d=s.F.id.get((m.get('modifierName') or {}).get('referencedDeclaration'))
            if d and d.get('nodeType')=='ModifierDefinition':
                d=s.resolve(d)
                if d not in s.used: s.used.append(d)
        super()._mods(f,mods)
def load(i):
    d=json.load(gzip.open('ast/'+i+'.json.gz')); src=open('norm/'+i+'.sol',encoding='utf-8',errors='replace').read()
    return R.File([d['ast']],[src],tuple(map(int,d['version'].split('.')))),d['version']
def public(F,con):
    return '// other public functions of the contract: '+', '.join(sorted({f.get('name') or 'receive' for f in R.entries(F,con)}))
def render(F,con,fn,version,cap=7000,ts=False,via=None,slot=None):
    r=Rec(F,con,fn); used=r.used[1:]; evs=list(r.ev)
    if via:                                                        # a second entry function that the alert depends on
        g=next(f for f in R.entries(F,con) if f['src']==via)
        if g is not fn:
            q=Rec(F,con,g); evs+=q.ev; used+=[f for f in q.used if f not in used and f is not fn]
    vs=[]
    for e in evs:
        if 'loc' in e and e['loc'][0] not in vs: vs.append(e['loc'][0])
    # helpers that touch the relevant values first; pure library arithmetic last
    trivial=re.compile(r'^(add|sub|mul|div|mod|toString|current|increment|_msgSender|_msgData|sendValue)$')
    out='pragma solidity %s;\n// state\n'%version+'\n'.join(F.text(F.id[v])+';' for v in vs[:25])+'\n\n// the function to judge (contract %s)\n'%con['name']+F.text(fn)+'\n\n'+public(F,con)+'\n// functions and modifiers it uses\n'
    left=[]; T={id(f):re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',F.text(f)) for f in used}
    key={id(f) for f in used if re.search(r'\b(?:keccak256|sha3|sha256)\b',T[id(f)]) and re.search(r'timestamp|\bnow\b',T[id(f)])} if ts else set()
    for _ in range(9):
        names={f.get('name') for f in used if id(f) in key}
        key|={id(f) for f in used if key and any(re.search(r'\b'+re.escape(n)+r'\s*\(',T[id(f)]) for n in names if n)}
    for f in sorted(used,key=lambda f:(id(f) not in key,bool(trivial.match(f.get('name') or '')))):
        t=F.text(f)
        if id(f) in key or len(out)+len(t)<cap: out+=t+'\n'
        else: left.append(f.get('name') or '?')
    if slot:                                                       # round 4: other public functions that write the slots of the alert (round 3 lost two items for want of them)
        names={m for m in re.findall(r'[A-Za-z_]\w*',re.sub(r'\[.*','',slot))}|{F.id[l[0]]['name'] for e in evs if e['k']=='COND' for l in R._st(e['at']) if l[1]}; more=[]
        for f in R.entries(F,con):
            if f is fn or f in used or re.fullmatch(r'(?:safe)?(?:batch)?transfer(?:From)?|safeBatchTransferFrom|approve|setApprovalForAll|burn\w*|permit',f.get('name') or '',re.I): continue
            try: q=R.Run(F,con,f)
            except Exception: continue
            if any(e['k']=='WRITE' and F.id[e['loc'][0]]['name'] in names for e in q.ev): more.append(F.text(f))
        more.sort(key=len); keep=[]
        for t in more:
            if len(keep)<5 and sum(map(len,keep))+len(t)<5000: keep.append(t)
        if keep: out+='// other public functions that change the same state (their helpers are not shown)\n'+'\n'.join(keep)+'\n'
    return re.sub(r'\n\s*\n+','\n',re.sub(r'//(?! (?:state|the fun|other public|functions and))[^\n]*|/\*[\s\S]*?\*/','',out)),left,r
def find(F,h):
    con=next(c for c in F.top if c['name']==h['contract'])
    return con,next(f for f in R.entries(F,con) if f['src']==h['fsrc'])
if __name__=='__main__':
    h=[x for x in json.load(open('dev2.hits.json')) if x['pid'].startswith(sys.argv[1])][int(sys.argv[2])]
    F,v=load(h['id']); t,left,_=render(F,*find(F,h),v); print(t,left,len(t))
