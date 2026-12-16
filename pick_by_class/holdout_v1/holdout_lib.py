#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
holdout_v1 — blind-adjudication precision holdout toolkit.

Three stages, matching PREREG_holdout_v1.md:
  dedup_guard(alerts, consolidated_manifest)  -> alerts disjoint from mined families
  sample_holdout(alerts, nonalerts, n0, seed) -> blind packets + sealed key + assignment
  score_holdout(sealed_key, adjudications)     -> precision + one-sided CP lower bound

The formal machine supplies: the detector's alert emissions on population P, the
non-alert pool, the frozen operating point, and the human adjudications. This file
is pure logic (no project deps) so it runs anywhere with scipy.

CP lower bound is identical to precision_gate_v8:
    LCB = beta.ppf(alpha, tp, n - tp + 1)   where n = tp + fp  (UNSURE handled explicitly)
"""
import json, math, hashlib, random, argparse, sys, os

def _sha(s): return hashlib.sha256(s.encode("utf-8","replace")).hexdigest()
def read_jsonl(p): return [json.loads(l) for l in open(p) if l.strip()]
def write_jsonl(p, rows):
    with open(p,"w") as f:
        for r in rows: f.write(json.dumps(r,ensure_ascii=False)+"\n")

def min_zero_fp(alpha, target):
    """Minimum alert-families with 0 FP for LCB >= target."""
    return math.ceil(math.log(alpha)/math.log(target))

# ---------- dedup_guard ----------
def load_mined_families(manifest_path):
    fams=set()
    for r in read_jsonl(manifest_path):
        if r.get("family"): fams.add(r["family"])
    return fams

def dedup_guard(alerts, mined_families):
    """Return (kept, dropped). An alert is dropped if its family is a mined family."""
    kept=[a for a in alerts if a.get("family") not in mined_families]
    dropped=[a for a in alerts if a.get("family") in mined_families]
    return kept, dropped

# ---------- sample_holdout ----------
def collapse_one_per_family(alerts):
    seen={}
    for a in alerts:
        fam=a.get("family") or a.get("uid")
        if fam not in seen: seen[fam]=a
    return list(seen.values())

def sample_holdout(alerts, nonalerts, n0, seed, out_dir, min_raters=2):
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(os.path.join(out_dir,"packets"), exist_ok=True)
    rng=random.Random(seed)
    af=collapse_one_per_family(alerts)
    rng.shuffle(af)
    chosen=af[:n0] if n0 and n0 < len(af) else af
    # non-alert sample at natural prevalence (context only; not in precision numerator)
    naf=collapse_one_per_family(nonalerts); rng.shuffle(naf)
    nonsel=naf[:len(chosen)]  # 1:1 for packet mixing; adjust to true prevalence in prod
    sealed=[]; assign={}; packets=[]
    pool=[("ALERT",a) for a in chosen]+[("NONALERT",a) for a in nonsel]
    rng.shuffle(pool)
    for i,(kind,a) in enumerate(pool):
        uid=f"H{seed}-{i:05d}"
        sealed.append({"uid":uid,"kind":kind,"family":a.get("family"),
                       "detector_verdict":a.get("detector_verdict"),
                       "cl10":a.get("cl10"),"provenance":a.get("provenance")})
        packets.append({"uid":uid,"code_ref":a.get("code_ref"),"cl10_def":a.get("cl10")})
    write_jsonl(os.path.join(out_dir,"sealed_key.jsonl"), sealed)
    write_jsonl(os.path.join(out_dir,"packets_index.jsonl"), packets)
    # round-robin >=min_raters per unit
    raters=[f"R{j+1}" for j in range(max(2,min_raters))]
    for p in packets:
        for r in raters[:min_raters]:
            assign.setdefault(r,[]).append(p["uid"])
    write_jsonl(os.path.join(out_dir,"assignment.jsonl"),
                [{"rater":r,"uids":u} for r,u in assign.items()])
    manifest={"seed":seed,"n0_budget":n0,"alert_families_available":len(af),
              "alert_families_drawn":len(chosen),"nonalert_drawn":len(nonsel),
              "min_raters":min_raters,
              "sealed_key_sha256":_sha(open(os.path.join(out_dir,"sealed_key.jsonl")).read())}
    json.dump(manifest, open(os.path.join(out_dir,"sample_manifest.json"),"w"), indent=2)
    return manifest

# ---------- score_holdout ----------
def _beta_ppf(alpha, a, b):
    try:
        from scipy.stats import beta
        return float(beta.ppf(alpha, a, b))
    except Exception:
        # bisection on regularized incomplete beta via math.lgamma series is overkill;
        # require scipy in prod. Fallback: Wilson-ish is NOT CP, so refuse.
        raise RuntimeError("scipy required for exact Clopper-Pearson bound")

def score_holdout(sealed_key, adjudications, alpha=0.05, target=0.98):
    """
    sealed_key: list of {uid, kind, family, cl10, ...}
    adjudications: dict uid -> consensus label in {VULN, SAFE, UNSURE}
    Returns per-class + overall precision and one-sided CP lower bound,
    UNSURE handled two ways (worst-case FP, and excluded).
    """
    by_class={}
    for row in sealed_key:
        if row["kind"]!="ALERT": continue   # precision numerator = alerts only
        lab=adjudications.get(row["uid"],"MISSING")
        c=row.get("cl10","_all")
        d=by_class.setdefault(c,{"tp":0,"fp":0,"unsure":0,"missing":0,"n_families":0})
        d["n_families"]+=1
        if lab=="VULN": d["tp"]+=1
        elif lab=="SAFE": d["fp"]+=1
        elif lab=="UNSURE": d["unsure"]+=1
        else: d["missing"]+=1
    out={"alpha":alpha,"target":target,"min_zero_fp":min_zero_fp(alpha,target),"classes":{}}
    for c,d in sorted(by_class.items()):
        tp,fp,uns=d["tp"],d["fp"],d["unsure"]
        res={}
        for mode,fp_eff,n_eff in (("unsure_as_fp",fp+uns,tp+fp+uns),
                                  ("unsure_excluded",fp,tp+fp)):
            if n_eff==0:
                res[mode]={"precision":None,"lcb":None,"n":0}; continue
            prec=tp/n_eff
            lcb=_beta_ppf(alpha, tp, n_eff-tp+1) if tp>0 else 0.0
            res[mode]={"precision":round(prec,4),"lcb":round(lcb,4),"tp":tp,"fp":fp_eff,"n":n_eff,
                       "pass": lcb>=target}
        res["coverage_adjudicated"]=round((tp+fp+uns)/d["n_families"],4) if d["n_families"] else None
        res["unsure"]=uns; res["missing"]=d["missing"]
        out["classes"][c]=res
    # overall PASS = every claimed class passes under unsure_as_fp (conservative)
    passes=[v["unsure_as_fp"].get("pass") for v in out["classes"].values()
            if v["unsure_as_fp"]["n"]>0]
    out["overall_pass_conservative"]= bool(passes) and all(passes)
    return out

# ---------- CLI ----------
if __name__=="__main__":
    ap=argparse.ArgumentParser()
    sub=ap.add_subparsers(dest="cmd")
    g=sub.add_parser("guard"); g.add_argument("--alerts"); g.add_argument("--manifest"); g.add_argument("--out")
    s=sub.add_parser("sample"); s.add_argument("--alerts"); s.add_argument("--nonalerts")
    s.add_argument("--n0",type=int,default=0); s.add_argument("--seed",type=int,required=True); s.add_argument("--out")
    c=sub.add_parser("score"); c.add_argument("--sealed"); c.add_argument("--adj")
    c.add_argument("--alpha",type=float,default=0.05); c.add_argument("--target",type=float,default=0.98)
    a=ap.parse_args()
    if a.cmd=="guard":
        alerts=read_jsonl(a.alerts); mined=load_mined_families(a.manifest)
        kept,dropped=dedup_guard(alerts,mined)
        write_jsonl(a.out,kept)
        print(json.dumps({"kept":len(kept),"dropped_mined_overlap":len(dropped)},indent=2))
    elif a.cmd=="sample":
        alerts=read_jsonl(a.alerts); non=read_jsonl(a.nonalerts) if a.nonalerts else []
        print(json.dumps(sample_holdout(alerts,non,a.n0,a.seed,a.out),indent=2))
    elif a.cmd=="score":
        sealed=read_jsonl(a.sealed); adj={r["uid"]:r["label"] for r in read_jsonl(a.adj)}
        print(json.dumps(score_holdout(sealed,adj,a.alpha,a.target),indent=2))
    else:
        ap.print_help()
