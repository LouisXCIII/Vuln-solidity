"""Hypothesis for ACC_V11_PRIV_FUNDS's false positives, measured before any rule change:
a function that debits or clears a ledger entry KEYED BY THE CALLER is settling the caller's own claim,
whatever the mapping is called. The shipped exclusion only knows `balances[msg.sender]` and
`_balanceOf[msg.sender]`."""
import sys, os, re, json, gzip, collections
sys.path.insert(0,'/home/user/Vuln-solidity/pick_by_class/rules_v11')
import acc_v11 as A
CALLER = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))'
IDX = r'(?:\[[^\[\]\n]*\])*'
# (a) X[...][msg.sender][...] written / decremented / deleted - any mapping name, any depth
OWN_W = re.compile(r'\b[A-Za-z_]\w*' + IDX + r'\[\s*' + CALLER + r'\s*\]' + IDX + r'(?:\s*\.\s*\w+)*\s*(?:=(?!=)|-=|\+=)'
                   r'|\bdelete\s+[A-Za-z_]\w*' + IDX + r'\[\s*' + CALLER + r'\s*\]')
# (b) a storage alias bound to a caller-keyed entry, then written through
ALIAS = re.compile(r'\bstorage\s+([A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*' + IDX + r'\[\s*' + CALLER + r'\s*\]')
def own(rest):
    if OWN_W.search(rest): return True
    for m in ALIAS.finditer(rest):
        if re.search(r'\b' + re.escape(m.group(1)) + r'\s*\.\s*\w+\s*(?:=(?!=)|-=|\+=)', rest): return True
    return False
CORP = {'DAppSCAN':('v22_dappscan/ext_lf_spec.jsonl.gz','/home/user/inpluslab/dappscan'),
        'Salzano':('v22_salzano/ext_lf_spec.jsonl.gz','/home/user/fsalzano/salzano'),
        'SmartBugs':('v22_smartbugs/ext_lf_spec.jsonl.gz','/home/user/smartbugs/smartbugs-curated'),
        'cve_v1':('cve_lf/ext_lf_spec_pos.jsonl.gz','/home/user')}
READ = (len(sys.argv)>1 and sys.argv[1]=='--read')
for name,(lf,base) in CORP.items():
    t=collections.Counter(); src={}; removed_tp=[]
    for ln in gzip.open(lf,'rt'):
        r=json.loads(ln)
        if r.get('excluded'): continue
        if 'AccessControl/ACC_V11_PRIV_FUNDS' not in r['fired']: continue
        p=r['path']
        if p not in src:
            try: src[p]=open(os.path.join(base,p),encoding='utf-8',errors='replace').read().split('\n')
            except Exception: src[p]=None
        if not src[p]: continue
        a,b=r['span']; body='\n'.join(src[p][a-1:b]); decl,rest=A.split_decl(body)
        g='TP' if 'AccessControl' in (r.get('gold') or []) else 'FP'
        o=own(rest); t[g]+=1; t[g+'_own']+=o
        if o and g=='TP': removed_tp.append((p.split('/')[-1], r.get('fn'), ' '.join(body.split())[:240]))
    tp,fp=t['TP'],t['FP']; tpk,fpk=tp-t['TP_own'],fp-t['FP_own']
    print('%-10s PRIV_FUNDS  TP %3d FP %5d  P %.3f   ->  with caller-ledger exclusion: TP %3d FP %5d  P %.3f   (FP removed %d, TP removed %d)'
          %(name,tp,fp,tp/max(tp+fp,1),tpk,fpk,tpk/max(tpk+fpk,1),t['FP_own'],t['TP_own']))
    if READ and name in ('DAppSCAN','cve_v1'):
        for x in removed_tp: print('      REMOVED TP  %-28s %-22s %s'%x)
