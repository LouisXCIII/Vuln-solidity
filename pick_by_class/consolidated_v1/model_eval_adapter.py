#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MODEL-vs-RULE adapter: run the trained model on the SAME DeFiHackLabs exploit-confirmed
victims used by the rule tests, emit MODEL recall + P_strict per class in the same schema,
so PER_CLASS_REPORT's MODEL columns can be filled and compared to the rules directly.

Faithful to the project's own inference chain (no re-implementation):
  raw .sol -> v11_repro.ast_of/slice_at (FunctionEntry slice, window 800, PIPELINE_FIX_V3)
           -> v11_repro.encode (token ids + VULN_START/END)
           -> slice_graph_v9.parse_slice_graph / build_item  (line_ids, line_rel graph)
           -> model_graph_bilinear.GraphBilinearVulnModel(cfg)   forward(seq, aux, line_ids, line_rel)
           -> sigmoid(logit) >= per-class thresholds  (multi-label; CL10 order below)

Charter: this RUNS a human/exploit-labelled TEST; it produces no gold labels. The model
checkpoint is NOT in this tree -> set MODEL_CHECKPOINT to the local fold .pt
({'state_dict','cfg','thresholds'} as saved by cloud_train/train_cloud_v9.py).

Usage:
  # validate the slice+encode half HERE (no checkpoint needed):
  python3 model_eval_adapter.py --self-check
  # full model eval on local (with the checkpoint):
  MODEL_CHECKPOINT=/path/fold0_epoch14_f10.9661.pt python3 model_eval_adapter.py
"""
import os, sys, json, signal, argparse, collections

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.dirname(os.path.dirname(HERE))                      # repo root (.../dataset)
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(D)))
# same import shims as pick_by_class/demo/run_one_contract.py
for p in [os.path.join(PROJ, 'tools', 'solc_env', 'shim'), D, os.path.join(D, 'vocab_v10'),
          os.path.join(D, 'e3_qaq'), os.path.join(D, 'vocab_v9')]:
    if p not in sys.path: sys.path.insert(0, p)
import logging; logging.disable(logging.CRITICAL)

# ---- constants copied verbatim from cloud_train/train_cloud_v9.py ----
CL10 = ['IntegerOU','DoS','Reentrancy','CallToUnknown','DoSGas','UncheckedCall','TOD','Timestamp','UnusedReturn','AccessControl']
SPECIALS = {'<pad>':0,'<unk>':1,'<sos>':2,'<eos>':3,'<mask>':4}
VULN_START, VULN_END = 29, 30
SOLC_IDS = [4547,4548,4549,4550,4551,4552,4553]
VOCAB_SIZE = 4566
REL_LMAX = 192
# model CL10 -> report CL10 (UncheckedCall & UnusedReturn both map to UnusedReturn)
MODEL2REPORT = {'UncheckedCall':'UnusedReturn'}
def rep(c): return MODEL2REPORT.get(c, c)

def graph_cfg(max_len):
    import types
    return types.SimpleNamespace(
        vocab_size=VOCAB_SIZE, embedding_dim=256, num_bilinear_heads=3, num_attn_sub_heads=2, num_layers=4,
        max_length=max_len, dropout=0.2, fft_gate_init_bias=-2.0, rope_base=10000.0, rope_scaling=None,
        special_tokens=SPECIALS, aux_projection_dim=0, num_classes=10, num_aux_features=2,
        anchor_token_id=VULN_START, end_token_id=VULN_END, selected_aux_names=['a0','a1'],
        gb_anchor_input=False, m2_two_tier_groups=0, gb_use_fft=False, gb_sdpa=True,
        gb_mask_token_ids=SOLC_IDS, gb_pool='mean+marker')

import v11_repro as V
import slice_graph_v9 as SG

ROOTS=(os.getenv("DFHL_SOURCE_ROOTS","").split(":") if os.getenv("DFHL_SOURCE_ROOTS")
       else ["/home/user/dfhl_sources","/home/user/dfhl_sources_sfy","/home/user/dfhl_sources_px"])
ROOTS=[r for r in ROOTS if r]
def resolve(p):
    for r in ROOTS:
        q=os.path.join(r,p)
        if os.path.isfile(q): return q
def base(n): return str(n).split("::")[-1].split(".")[-1].strip().lower()
class TO(Exception): pass
signal.signal(signal.SIGALRM, lambda *a:(_ for _ in ()).throw(TO()))

def functions_of(content):
    """(name, line) for every FunctionDefinition, via v11_repro AST (compact or legacy)."""
    import bisect
    ast=V.ast_of(content)
    if ast is None: return []
    offs=[0]
    for i,ch in enumerate(content.encode('utf-8','ignore')):
        if ch==10: offs.append(i+1)
    def line(n): return bisect.bisect_right(offs,int(str(n.get('src','0:0:0')).split(':')[0]))
    def walk(n):
        if isinstance(n,dict):
            yield n
            for v in n.values(): yield from walk(v)
        elif isinstance(n,list):
            for v in n: yield from walk(v)
    out=[]
    for n in walk(ast):
        if not isinstance(n,dict): continue
        at=n.get('attributes') or {}
        t=n.get('nodeType') if 'nodeType' in n else n.get('name')
        if t=='FunctionDefinition':
            nm=n.get('name') if n.get('nodeType') else at.get('name')
            out.append((nm or 'function', line(n)))
    return out

def encode_item(content, fnname, fnline, max_len):
    """raw -> FunctionEntry slice -> (seq,li,rel) exactly as V9Data builds a row."""
    import numpy as np
    txt, lines, meth = V.slice_at(content, fnname, fnline, 'FunctionEntry')
    if not txt: return None
    indices = V.encode(txt)
    rec = {'indices': indices, 'edges': [], 'line_order': lines, 'slice_lines': lines}
    g = SG.parse_slice_graph(rec, lines)
    ids, lid, R = SG.build_item(list(indices), g, max_len, VULN_START, None)
    n=min(len(ids),max_len)
    seq=np.zeros((1,max_len),np.int64); li=np.zeros((1,max_len),np.int64)
    rel=np.zeros((1,REL_LMAX,REL_LMAX),np.int64)
    seq[0,:n]=ids[:n]; li[0,:n]=np.clip(lid[:n],0,REL_LMAX-1)
    L=min(R.shape[0],REL_LMAX); rel[0,:L,:L]=R[:L,:L]
    return seq, li, rel

def load_model(ckpt_path):
    import torch
    from model_graph_bilinear import GraphBilinearVulnModel
    ck=torch.load(ckpt_path, map_location='cpu', weights_only=False)
    import types
    cfgd=ck.get('cfg')
    cfg=types.SimpleNamespace(**cfgd) if isinstance(cfgd,dict) else graph_cfg(int(os.getenv('MAX_LEN','800')))
    model=GraphBilinearVulnModel(cfg); model.load_state_dict(ck['state_dict']); model.eval()
    thr=ck.get('thresholds') or [0.5]*len(CL10)
    return model, [float(t) for t in thr], int(getattr(cfg,'max_length',800))

def predict(model, thr, seq, li, rel):
    import torch
    with torch.no_grad():
        aux=torch.zeros(seq.shape[0],2)
        logit=model(torch.from_numpy(seq), aux, line_ids=torch.from_numpy(li), line_rel=torch.from_numpy(rel))
        p=torch.sigmoid(logit)[0].tolist()
    return {rep(CL10[i]) for i in range(len(CL10)) if p[i]>=thr[i]}

def load_incidents():
    v2=json.load(open(os.path.join(D,'pick_by_class/dfhl_mech_v2/dfhl_mech_v2.json')))
    v2b=json.load(open(os.path.join(D,'pick_by_class/dfhl_mech_v2/dfhl_mech_v2b.json')))
    seen=set(); inc=[]
    for it in v2+v2b:
        k=(str(it.get('chain')),(it.get('victim') or '').lower())
        if k in seen: continue
        seen.add(k)
        if it.get('cl10') in ('OtherLogic',None): continue
        inc.append(it)
    return inc

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--self-check', action='store_true')
    ap.add_argument('--max-len', type=int, default=int(os.getenv('MAX_LEN','800')))
    a=ap.parse_args()
    inc=load_incidents()
    if a.self_check:
        # validate slice+encode+build_item HERE (no checkpoint/torch-model)
        it=next(x for x in inc)
        path=resolve((it.get('spans') or [{}])[0].get('path'))
        content=open(path,encoding='utf-8',errors='replace').read()
        fns=functions_of(content)
        ok=0
        for nm,ln in fns[:5]:
            r=encode_item(content,nm,ln,a.max_len)
            if r: ok+=1; print(f"  encoded fn {nm!r}: seq{r[0].shape} li{r[1].shape} rel{r[2].shape}")
        print(f"SELF-CHECK: {it.get('name')} -> {len(fns)} functions, encoded {ok}/5 sampled. Pipeline OK (no model).")
        return
    ckpt=os.getenv('MODEL_CHECKPOINT')
    if not ckpt or not os.path.exists(ckpt):
        print("MODEL_CHECKPOINT not set / not found. Run on local with the fold .pt. "
              "(Use --self-check to validate the slice+encode path here.)"); sys.exit(2)
    model,thr,max_len=load_model(ckpt)
    rec=collections.defaultdict(lambda:[0,0]); tot=0; on_fn=0; strict=0; per=collections.defaultdict(lambda:[0,0])
    for it in inc:
        path=resolve((it.get('spans') or [{}])[0].get('path'))
        if not path: continue
        content=open(path,encoding='utf-8',errors='replace').read()
        truefns={base(s.get('fn')) for s in (it.get('spans') or []) if s.get('fn')} | {base(f) for f in (it.get('entry_functions') or [])}
        want=it['cl10']; hit=False
        for nm,ln in functions_of(content):
            signal.alarm(60)
            try: r=encode_item(content,nm,ln,max_len)
            except Exception: signal.alarm(0); continue
            signal.alarm(0)
            if r is None: continue
            try: preds=predict(model,thr,*r)
            except Exception: continue
            fn_hit=base(nm) in truefns
            for c in preds:
                tot+=1; per[c][1]+=1
                if fn_hit: on_fn+=1
                if fn_hit and c==want: strict+=1; per[c][0]+=1
            if want in preds and fn_hit: hit=True
        rec[want][1]+=1
        if hit: rec[want][0]+=1
    print("MODEL recall (coarse, file-level) + P_strict by class:")
    for c in sorted(rec,key=lambda k:-rec[k][1]):
        h,t=rec[c]; tp,n=per[c]
        print(f"  {c:14} recall {h}/{t}={h/t:.2f}  P_strict {tp}/{n}={tp/n:.3f}" if t and n else f"  {c:14} recall {h}/{t}")
    print(f"\n  OVERALL P_fn {on_fn}/{tot}={on_fn/tot:.3f}  P_strict {strict}/{tot}={strict/tot:.3f}" if tot else "  no alerts")

if __name__=='__main__':
    main()
