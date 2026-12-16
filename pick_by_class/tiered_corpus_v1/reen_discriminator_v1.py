#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Reentrancy precision discriminator v1 (post-filter on VA Reentrancy firings).

Root cause (measured): REEN_V10_CALLONLY fires on ANY external call -> fires on guarded
multisig calls and benign approveAndCall callbacks (verified-SAFE) -> precision 0.49.

Fix = require the actual exploit CONDITION per function, not just a call:
  (a) a REENTRANCY-CAPABLE external call: `.call(`/`.call.value`/`.call{`/`.delegatecall`
      — EXCLUDE `.transfer(`/`.send(` (2300-gas stipend cannot reenter);
  (b) a STATE WRITE AFTER that call in the same function (CEI violation): assignment/
      += / -= / delete to a (non-local) variable at a source offset > the call offset;
  (c) NO reentrancy guard: function lacks a nonReentrant-style modifier and no mutex
      (require(!locked)+locked=true) around the body.
Keep as Reentrancy iff (a) & (b) & (c); else suppress (treat as not-reentrancy).

Single-function heuristic: cross-function/read-only reentrancy may be missed (recall
cost) in exchange for precision. Measured on CGT (verified VULN vs SAFE) below.
Post-filter only — does NOT modify vulnerability_analyzer. Prototype for local to fold in.
"""
import os,sys,csv,re,signal,collections,random
sys.path.insert(0,'/home/user/Vuln-solidity')
import logging; logging.disable(logging.CRITICAL)
os.environ.update(dict(ANALYZER_RULES_V4='1',RULES_REEN_V2='1',RULES_REEN_V2_BTIER='none',RULES_TOD_V2='1',
  RULES_ACC_V2='1',EMIT_SAFE_ANCHORS='0',REEN_P4_FIX='1',TOD_T401='1',TOD_G4_COLS='1',AST_OK_COL='1',
  RULES_DOS_V2='1',RULES_V10='1',SOLC_BIN_DIR='/opt/solc',CUDA_VISIBLE_DEVICES=''))
import vulnerability_analyzer as VA
CGT='/home/user/ext_raw/cgt'

CALL_RE   = re.compile(r'\.call\s*[\({.]|\.call\.value|\.delegatecall\s*[\({]')
STIPEND_RE= re.compile(r'\.(transfer|send)\s*\(')          # cannot reenter (2300 gas)
WRITE_RE  = re.compile(r'(\b[A-Za-z_]\w*\s*(\[[^\]]*\])?\s*(=|\+=|-=)[^=]|delete\s+\w)')
GUARD_MOD = re.compile(r'\b(nonReentrant|noReentrancy|nonReentrantGuard|lock)\b')
MUTEX_RE  = re.compile(r'require\s*\(\s*!?\s*\w*(locked|entered|_mutex|reentr)', re.I)

def extract_functions(src):
    """yield (name, body_text) by brace matching."""
    out=[]
    for m in re.finditer(r'function\s+([A-Za-z_]\w*)\s*\(', src):
        i=src.find('{', m.end())
        if i<0: continue
        depth=0; j=i
        while j<len(src):
            c=src[j]
            if c=='{': depth+=1
            elif c=='}':
                depth-=1
                if depth==0: break
            j+=1
        out.append((m.group(1), src[i:j+1]))
    return out

def is_true_reentrancy(body):
    calls=[m.start() for m in CALL_RE.finditer(body)]
    if not calls: return False                     # (a) no reentrancy-capable call
    last=calls[-1]
    after=body[last:]
    if not WRITE_RE.search(after): return False    # (b) no state write after call (CEI ok)
    if GUARD_MOD.search(body) or MUTEX_RE.search(body): return False  # (c) guarded
    return True

def discriminate(src, fired_fns):
    """given fns VA flagged Reentrancy, keep only those passing the condition."""
    bodies=dict(extract_functions(src))
    kept=set()
    for fn in fired_fns:
        b=bodies.get(fn)
        if b is None:
            # fallback: whole-source check if we can't isolate the fn
            b=src
        if is_true_reentrancy(b): kept.add(fn)
    return kept

# ---- evaluate on CGT Reentrancy (verified) ----
if __name__=='__main__':
    DASP2CL={'1':'Reentrancy'}
    perc=collections.defaultdict(lambda:collections.defaultdict(set))
    for r in csv.DictReader(open(f'{CGT}/consolidated.csv',encoding='utf-8',errors='replace'),delimiter=';'):
        if r['dataset'] in ('SBcurated','SolidiFI'): continue
        if (r.get('dasp') or '').strip()=='1': perc[r['fp_sol']][r['property_holds']].add('R')
    def lab(fp):
        h=perc[fp]
        if 't' in h: return 'VULN'
        if 'f' in h: return 'SAFE'
    cands=[fp for fp in perc if lab(fp) and os.path.isfile(f'{CGT}/source/{fp}.sol')]
    random.Random(7).shuffle(cands)
    K=int(sys.argv[1]) if len(sys.argv)>1 else 80
    v=[fp for fp in cands if lab(fp)=='VULN'][:K]; s=[fp for fp in cands if lab(fp)=='SAFE'][:K]
    sample=v+s
    signal.signal(signal.SIGALRM, lambda *a:(_ for _ in ()).throw(Exception()))
    base=dict(tp=0,fn=0,fp=0,tn=0); disc=dict(tp=0,fn=0,fp=0,tn=0)
    done=0
    for fp in sample:
        f=f'{CGT}/source/{fp}.sol'; src=open(f,encoding='utf-8',errors='replace').read()
        signal.alarm(25)
        try: res=VA.UltimateVulnerabilityAnalyzer(f).analyze_functions() or {}
        except Exception: signal.alarm(0); continue
        signal.alarm(0); done+=1
        fired=[fn for fn,vs in res.items() for vv in vs if getattr(vv,'vuln_type',None)=='Reentrancy']
        base_hit=len(fired)>0
        kept=discriminate(src, set(fired))
        disc_hit=len(kept)>0
        y=lab(fp)
        for tag,hit,d in (('b',base_hit,base),('d',disc_hit,disc)):
            if y=='VULN': d['tp']+=hit; d['fn']+=(not hit)
            else: d['fp']+=hit; d['tn']+=(not hit)
    def rpf(d):
        rec=d['tp']/(d['tp']+d['fn']) if d['tp']+d['fn'] else float('nan')
        prec=d['tp']/(d['tp']+d['fp']) if d['tp']+d['fp'] else float('nan')
        fpr=d['fp']/(d['fp']+d['tn']) if d['fp']+d['tn'] else float('nan')
        return rec,prec,fpr
    print(f"CGT Reentrancy eval, {done} contracts ({len(v)} VULN / {len(s)} SAFE)")
    for name,d in (('BASELINE (REEN_V10 call-only)',base),('DISCRIMINATOR v1 (CEI+guard+callkind)',disc)):
        rec,prec,fpr=rpf(d)
        print(f"  {name:38} recall={rec:.2f}  precision={prec:.2f}  FP-rate={fpr:.2f}  (tp{d['tp']} fp{d['fp']} fn{d['fn']} tn{d['tn']})")
