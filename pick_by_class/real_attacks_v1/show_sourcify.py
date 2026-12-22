"""Print dev incidents of the Sourcify batch for reading: no args = index; numbers = PoC text without interfaces."""
import json,re,os,sys
d=json.load(open('pre2025.json')); by={i['record_id']:i for i in d['inc']}; seen={}
for l in open('ra/split_sourcify.jsonl'):
    r=json.loads(l)
    if r['split']=='dev': seen.setdefault(r['id'],[]).append(r)
L=list(seen.items())
def own(r):
    j=json.load(open('srcfy/%d_%s.json'%(r['chain_id'],r['address'])))
    return {p:s['content'] for p,s in j['sources'].items()}
if __name__=='__main__':
    n=int(os.environ.get('N','60'))
    if len(sys.argv)==1:
        for k,(i,rs) in enumerate(L):
            b=by[i]; print(k,i,'|',b['vuln_class'],'|',' '.join(r['contract'].split(':')[-1]+('*' if r['role']!='victim' else '')+':'+str(r['files']) for r in rs),'|',(b['description'] or '')[:90],'|',(b['loss_text'] or '')[:20])
    for a in sys.argv[1:]:
        i,rs=L[int(a)]; b=by[i]; p='DeFiHackLabs/'+(b['poc_path'] or 'x')
        print('\n########',a,i,b['description'],'|',[(r['contract'].split(':')[-1],r['role'][:1],r['address'][:8]) for r in rs])
        if os.path.isfile(p):
            t=re.sub(r'\n(?:interface|library) \w+[^{]*\{[\s\S]*?\n\}','',open(p).read())
            o=[re.sub(r'\s+',' ',l)[:140] for l in t.splitlines() if l.strip(' {})\t;') and not re.search(r'^\s*import|emit log|console|vm\.|SPDX|pragma|cheats\.|CheatCodes|twitter|https?://|^\s*(I?\w+|address|uint\d*|bytes\d*) (public |private |constant |immutable )*\w+ ?=|^\s*//? ?=+|\.approve\(|modifier|_;|function \w+\(.*(view|pure)',l)]
            print('\n'.join(o[:n]))
