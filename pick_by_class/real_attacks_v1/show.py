import json,re,os,sys
R=json.load(open('ra/split.json')); seen={}
for r in R:
    if r['split']=='dev': seen.setdefault(r['id'],[]).append(r)
L=list(seen.items())
if __name__=='__main__':
    if len(sys.argv)==1:
        for k,(i,rs) in enumerate(L):
            r=rs[0]; p='DeFiHackLabs/'+(r['poc'] or 'x')
            ln=len(open(p).read().splitlines()) if os.path.isfile(p) else 0
            print(k,i[4:] if i.startswith('dhl') else i,'|',r['ext_class'],'|',' '.join(sorted({os.path.basename(x['file'])[41:]+':'+str(x['lines']) for x in rs})),'P' if r['proxy'] else '','|',(r['pragma'] or '')[:8],'| poc',ln,'|',(r['desc'] or '')[:120],'|',(r['loss'] or '')[:30])
    for a in sys.argv[1:]:
        i,rs=L[int(a)]; r=rs[0]; p='DeFiHackLabs/'+(r['poc'] or 'x')
        print('\n########',a,i,r['desc'],'|',[x['file'] for x in rs])
        if os.path.isfile(p):
            t=open(p).read()
            # comments + body without imports, interfaces, blank lines, logging
            t=re.sub(r'\ninterface \w+[^{]*\{[\s\S]*?\n\}','',t)
            o=[l.rstrip()[:170] for l in t.splitlines() if l.strip() and not re.search(r'^\s*import|emit log|console\.log|vm\.label|SPDX|pragma|cheats\.label|createSelectFork',l)]
            print('\n'.join(o[:110]))
