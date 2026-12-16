#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Build consolidated_v1 CANDIDATE corpus manifest.

Merges in-hand NATURAL, function-level, human/exploit-labelled sources
(NO LLM-gold, NO synthetic) into one unified manifest carrying:
  source, tier, cl10, label_state, provenance(repo/commit/path/fn/span/ref),
  exact+abstract sha256 (when local source present), family, license +
  redistribute flag, has_poc/has_fix, train/eval candidacy, split=quarantine,
  gates_before_use.

HONEST SCOPE: positive-heavy audit/exploit corpus -> feeds RECALL / TRAIN /
CHALLENGE and candidate generation. It does NOT estimate PPV/precision.
PPV@98 requires the pre-registered blind-adjudication holdout (prevalence
representative, independent human raters): 149 alert-families @0FP for a
single-class 95% CP lower bound >=.98, or 183/class for simultaneous UR+TOD
(Bonferroni alpha=.025/class). Every row here is split=quarantine until the
formal machine de-duplicates it against the protected/sealed sets.

Run with: python3 -I build_consolidated_v1.py <out_dir>
"""
import json, csv, os, sys, re, hashlib, glob, collections

DFHL_V2   = "/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2.json"
DFHL_V2B  = "/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v2/dfhl_mech_v2b.json"
DFHL_SRC_ROOTS = ["/home/user/dfhl_sources", "/home/user/dfhl_sources_sfy", "/home/user/dfhl_sources_px"]
CF_MANIFEST = "/home/user/Vuln-solidity/pick_by_class/ext_datasets_v1/coinfabrik/labels_manifest.json"
CF_REPO = "/home/user/ext_raw/solidity-rnd"
POP_META  = "/home/user/ext_raw/proof-of-patch/dataset_metadata.json"
MSC_VULN  = "/home/user/datasets_ext/msc_vuln_functions/db-vulnerable.csv"
MSC_VERIF = "/home/user/datasets_ext/msc_vuln_functions/db-verified.csv"

CL10 = {"IntegerOU","AccessControl","Reentrancy","UnusedReturn","Timestamp",
        "DoSGas","TOD","DoS","CallToUnknown","OtherLogic"}

def sha(s): return hashlib.sha256(s.encode("utf-8","replace")).hexdigest()
def abstract(src):
    # crude structural normaliser: strip // and /* */ comments, collapse ws, lowercase
    s = re.sub(r"/\*.*?\*/","",src,flags=re.S)
    s = re.sub(r"//[^\n]*","",s)
    s = re.sub(r"\s+"," ",s).strip().lower()
    return s
def fam_norm(name):
    return re.sub(r"[^a-z0-9]","", (name or "").lower())

def read_span(root_abs, span):
    try:
        lines = open(root_abs, encoding="utf-8", errors="replace").read().splitlines()
    except Exception:
        return None
    a,b = span
    a=max(1,a); b=min(len(lines),b)
    if a>b: return None
    return "\n".join(lines[a-1:b])

def resolve_dfhl(path):
    for r in DFHL_SRC_ROOTS:
        p=os.path.join(r,path)
        if os.path.isfile(p): return p
    return None

TEXT_CL_MAP = {  # free-text -> CL10 for proof-of-patch / msc
    "reentrancy":"Reentrancy","access control":"AccessControl","logic error":"OtherLogic",
    "denial of service":"DoS","unchecked external calls":"UnusedReturn",
    "flash loan":"OtherLogic","price oracle manipulation":"OtherLogic",
}

rows=[]

# ---------- 1. DeFiHackLabs mech v2 + v2b (T1-EXPLOIT) ----------
v2=json.load(open(DFHL_V2)); v2b=json.load(open(DFHL_V2B))
seen=set()
for tag,arr,has_vsrc in (("v2",v2,False),("v2b",v2b,True)):
    for it in arr:
        vkey=(str(it.get("chain")),(it.get("victim") or "").lower())
        if vkey in seen:   # cross-file dedup by (chain,victim)
            continue
        seen.add(vkey)
        cl=it.get("cl10"); spans=it.get("spans") or []
        excluded = cl=="OtherLogic"
        # one manifest row per (incident) ; keep spans list inside provenance
        prov_spans=[]; exact=None; absh=None
        for sp in spans:
            ap=resolve_dfhl(sp.get("path",""))
            txt=read_span(ap, sp.get("span",[0,0])) if ap else None
            e=sha(txt) if txt else None
            prov_spans.append({"path":sp.get("path"),"fn":sp.get("fn"),"span":sp.get("span"),
                               "exact_sha256":e,"abstract_sha256":sha(abstract(txt)) if txt else None,
                               "local_source":bool(ap)})
            if exact is None and e: exact=e; absh=sha(abstract(txt))
        rows.append({
            "uid": f"dfhl:{it.get('chain')}:{(it.get('victim') or '')[:10]}",
            "source":"defihacklabs_mech", "source_file":tag,
            "tier":"T1-EXPLOIT", "cl10":cl,
            "label_state": "excluded" if excluded else "confirmed",
            "label_basis":"exploit_poc_runs",
            "provenance":{"repo":"DeFiHackLabs","incident":it.get("name"),"date":it.get("date"),
                          "chain":it.get("chain"),"victim":it.get("victim"),
                          "poc":it.get("poc"),"spans":prov_spans,
                          "label_source":it.get("label_source"),"labeller":it.get("labeller")},
            "exact_sha256":exact,"abstract_sha256":absh,
            "family": f"dfhl:{fam_norm(it.get('name'))}",
            "license":"DeFiHackLabs(AGPL-3.0, PoC repo); victim bytecode/source on-chain public",
            "redistribute_source": False,   # provenance+hash only; re-materialise locally
            "has_poc": True, "has_fix": False,
            "train_candidate": not excluded, "eval_candidate": not excluded,
            "split":"quarantine",
            "gates_before_use":["protected_set_family_dedup","license_review_redistribution"],
            "notes": "entry_functions="+",".join(it.get("entry_functions") or [])[:0] or "exploit-confirmed",
        })

# ---------- 2. CoinFabrik (T1-FIX) ----------
cf_items=json.load(open(CF_MANIFEST))   # list of 81 findings
for it in cf_items:
    ds=(it.get("derived_status") or "NEEDS_HUMAN_REVIEW")
    if ds=="TARGET_MATCH": lstate="uncertain"
    elif str(ds).startswith("OUT_OF_SCOPE"): lstate="excluded"
    else: lstate="uncertain"
    has_fix = bool(it.get("patched_path") or it.get("patched_sha256"))
    rows.append({
        "uid": f"coinfabrik:{it.get('idx')}",
        "source":"coinfabrik","source_file":"labels_manifest.json",
        "tier":"T1-FIX","cl10": it.get("cl10"),
        "label_state":lstate,"label_basis":"audit_finding_fix_pair; DEF="+(it.get("def_cl10") or "?"),
        "provenance":{"repo":"github.com/CoinFabrik/solidity-rnd","commit":"efd7094",
                      "audit":it.get("audit"),"file":it.get("file"),"function":it.get("function"),
                      "vulnerable_functions":it.get("vulnerable_functions"),
                      "resolved_lines":it.get("resolved_lines") or it.get("lines"),
                      "loc":it.get("loc"),"derived_status":ds,
                      "derived_evidence":it.get("derived_evidence"),
                      "def_cl10":it.get("def_cl10"),"def_reason":it.get("def_reason")},
        "exact_sha256": it.get("fn_exact_hash") or it.get("vulnerable_sha256"),
        "abstract_sha256": it.get("fn_abstract_hash"),
        "family": f"coinfabrik:{fam_norm((it.get('audit') or '')+(it.get('title') or ''))}",
        "license":"solidity-rnd MIT; upstream audited sources mixed (incl BUSL-1.1/UNLICENSED)",
        "redistribute_source": False,
        "has_poc": False, "has_fix": has_fix,
        "train_candidate": bool(it.get("derived_train_eligible")),   # authoritative flag (all false so far)
        "eval_candidate": False,
        "split":"quarantine",
        "gates_before_use":["human_adjudication_label","protected_set_family_dedup","license_review_redistribution"],
        "notes": f"{ds}; raw={it.get('raw_class')}; loc={it.get('loc')}",
    })

# ---------- 3. Proof-of-Patch (T1-FIX, metadata only, no LICENSE) ----------
pop=json.load(open(POP_META))
for fid,v in pop.items():
    ev=(v.get("expected_vulnerability") or "").lower().strip()
    cl=TEXT_CL_MAP.get(ev,"OtherLogic")
    rows.append({
        "uid": f"proofofpatch:{fid}",
        "source":"proof_of_patch","source_file":"dataset_metadata.json",
        "tier":"T1-FIX","cl10":cl,
        "label_state":"confirmed","label_basis":"human_audit_plus_merged_patch",
        "provenance":{"repo":v.get("code_repo"),"repo_name":v.get("repo_name"),
                      "main_contract":v.get("main_contract"),"patch_ref":v.get("patch_ref"),
                      "finding_link":v.get("finding_link"),"poc_ref":v.get("poc_ref"),
                      "expected_vulnerability":v.get("expected_vulnerability"),"impact":v.get("impact")},
        "exact_sha256": None, "abstract_sha256": None,   # metadata only; no local redistribution
        "family": f"pop:{fam_norm(v.get('repo_name'))}",
        "license":"UNKNOWN (no LICENSE file) -> metadata/provenance only, NO source",
        "redistribute_source": False,
        "has_poc": bool(v.get("poc_path") or v.get("poc_ref")),
        "has_fix": True,
        "train_candidate": False,  # cannot materialise source under unknown license here
        "eval_candidate": False,
        "split":"quarantine",
        "gates_before_use":["license_resolution(no LICENSE)","source_materialisation","protected_set_family_dedup"],
        "notes": f"impact={v.get('impact')}",
    })

# ---------- 4. MSC vulnerable + verified functions (T2-AUDIT, MIT) ----------
def msc_cl(name,desc):
    t=((name or "")+" "+(desc or "")).lower()
    if "reentran" in t: return "Reentrancy"
    if "access" in t or "authoriz" in t or "owner" in t or "privile" in t: return "AccessControl"
    if "overflow" in t or "underflow" in t or "integer" in t: return "IntegerOU"
    if "timestamp" in t or "block.timestamp" in t: return "Timestamp"
    if "unchecked" in t and ("call" in t or "return" in t): return "UnusedReturn"
    if "denial" in t or "dos" in t or "gas" in t and "loop" in t: return "DoS"
    if "front" in t and "run" in t: return "TOD"
    if "oracle" in t or "front-run" in t or "transaction order" in t: return "TOD"
    return "OtherLogic"
with open(MSC_VULN, encoding="utf-8", errors="replace") as fh:
    for i,r in enumerate(csv.DictReader(fh)):
        fn=r.get("function") or ""; nm=r.get("name"); ds=r.get("description")
        cl=msc_cl(nm,ds)
        rows.append({
            "uid": f"msc_vuln:{i}",
            "source":"msc","source_file":"db-vulnerable.csv",
            "tier":"T2-AUDIT","cl10":cl,
            "label_state":"uncertain","label_basis":"audit_firm_finding_via_solodit",
            "provenance":{"repo":"HF:msc_vuln_functions","name":nm,"severity":r.get("severity"),
                          "impact":(r.get("impact") or "")[:200]},
            "exact_sha256": sha(fn) if fn else None,
            "abstract_sha256": sha(abstract(fn)) if fn else None,
            "family": f"msc:{sha(abstract(fn))[:12]}" if fn else f"msc:row{i}",
            "license":"MIT",
            "redistribute_source": True,   # MIT; function text is in the csv
            "has_poc": False, "has_fix": False,
            "train_candidate": True, "eval_candidate": False,
            "split":"quarantine",
            "gates_before_use":["cl10_map_review(heuristic)","protected_set_family_dedup","near_dup_collapse"],
            "notes": f"severity={r.get('severity')}",
        })
with open(MSC_VERIF, encoding="utf-8", errors="replace") as fh:
    for i,r in enumerate(csv.DictReader(fh)):
        fn=r.get("function") or ""
        rows.append({
            "uid": f"msc_verified:{i}",
            "source":"msc","source_file":"db-verified.csv",
            "tier":"T2-AUDIT","cl10":"OtherLogic",
            "label_state":"negative_candidate","label_basis":"audit_verified_nonvuln_function",
            "provenance":{"repo":"HF:msc_vuln_functions"},
            "exact_sha256": sha(fn) if fn else None,
            "abstract_sha256": sha(abstract(fn)) if fn else None,
            "family": f"mscv:{sha(abstract(fn))[:12]}" if fn else f"mscv:row{i}",
            "license":"MIT","redistribute_source": True,
            "has_poc": False,"has_fix": False,
            "train_candidate": True, "eval_candidate": False,
            "split":"quarantine",
            "gates_before_use":["protected_set_family_dedup","near_dup_collapse"],
            "notes":"verified non-vulnerable (negative candidate for train balance only)",
        })

# ---------- 5. Code4rena findings (T2-AUDIT; vuln_class = CLASSIFIER, not human) ----------
C4_PARQUET="/home/user/datasets_ext/c4_findings_zenodo/findings_classified.parquet"
C4_MAP={"reentrancy":"Reentrancy","access_control":"AccessControl","arithmetic_precision":"IntegerOU",
        "dos_griefing":"DoS","frontrun_mev":"TOD","oracle_price":"OtherLogic","signature_replay":"OtherLogic",
        "upgrade_init":"OtherLogic","accounting_logic":"OtherLogic","liquidation_collateral":"OtherLogic",
        "token_integration":"OtherLogic","input_validation":"OtherLogic","other":"OtherLogic","untitled":"OtherLogic"}
try:
    import pyarrow.parquet as _pq
    c4=_pq.read_table(C4_PARQUET).to_pylist()
    for i,r in enumerate(c4):
        vc=(r.get("vuln_class") or "other")
        cl=C4_MAP.get(vc,"OtherLogic")
        sn=r.get("snippet") or ""
        rows.append({
            "uid": f"c4:{i}","source":"code4rena","source_file":"findings_classified.parquet",
            "tier":"T2-AUDIT","cl10":cl,
            "label_state":"uncertain","label_basis":"code4rena_confirmed_finding; cl10 by CLASSIFIER(vuln_class), not human",
            "provenance":{"findings_repo":r.get("findings_repo"),"num":r.get("num"),"title":r.get("title"),
                          "url":r.get("url"),"severity":r.get("severity"),"status":r.get("status"),
                          "platform":r.get("platform"),"raw_vuln_class":vc},
            "exact_sha256": sha(sn) if sn else None,
            "abstract_sha256": sha(abstract(sn)) if sn else None,
            "family": f"c4:{fam_norm(r.get('findings_repo'))}:{cl}",
            "license":"Code4rena findings (public contest repos); Zenodo deposit — verify per-contest",
            "redistribute_source": False,   # snippet excerpt not redistributed; provenance+hash only
            "has_poc": False, "has_fix": False,
            "train_candidate": True, "eval_candidate": False, "split":"quarantine",
            "gates_before_use":["cl10_label_is_classifier_output->human_review","protected_set_family_dedup","near_dup_collapse"],
            "notes": f"sev={r.get('severity')}; status={r.get('status')}",
        })
except Exception as _e:
    print("WARN c4 skipped:", _e, file=sys.stderr)

# ---------- 6. CVE-Smart-Contracts (CC-BY-4.0; human SWC/CWE annotation + fn localization) ----------
CVE_BASE="/home/user/datasets_ext/cve_smart_contracts_zenodo/x/CVE-Smart-Contracts-2026-08-14"
SWC_CL={"SWC-101":"IntegerOU","SWC-107":"Reentrancy","SWC-114":"TOD","SWC-104":"UnusedReturn",
        "SWC-113":"DoS","SWC-128":"DoSGas","SWC-116":"Timestamp","SWC-105":"AccessControl",
        "SWC-106":"AccessControl","SWC-115":"AccessControl","SWC-112":"CallToUnknown"}
CWE_CL={"CWE-190":"IntegerOU","CWE-191":"IntegerOU","CWE-862":"AccessControl","CWE-863":"AccessControl",
        "CWE-841":"TOD","CWE-362":"TOD","CWE-703":"UnusedReturn","CWE-252":"UnusedReturn","CWE-400":"DoS"}
try:
    cvej=json.load(open(f"{CVE_BASE}/cve.json"))["records"]
    decided={os.path.splitext(os.path.basename(p))[0] for p in glob.glob(f"{CVE_BASE}/labeling/decisions/*.json")}
    def _prim(lab,ns):
        v=(lab or {}).get(ns,{}).get("primary")
        if isinstance(v,dict): return v.get("id")
        return v
    for cid,rec in cvej.items():
        lab=rec.get("labels") or {}
        swc=_prim(lab,"SWC"); cwe=_prim(lab,"CWE")
        cl=SWC_CL.get(swc) or CWE_CL.get(cwe) or "OtherLogic"
        art=(rec.get("artifacts") or {}).get("source") or {}
        loc=rec.get("localization") or {}
        locs=loc.get("locations") or []
        fn=locs[0].get("function",{}) if locs else {}
        # hash the localized function from the local .sol if resolvable
        exact=absh=None
        spath=os.path.join(CVE_BASE,"data","contract_sources",f"{cid}.sol")
        if os.path.isfile(spath) and fn.get("start_line"):
            txt=read_span(spath,[fn["start_line"],fn.get("end_line",fn["start_line"])])
            if txt: exact=sha(txt); absh=sha(abstract(txt))
        confirmed = cid in decided
        class_source = "manual_decision" if confirmed else "automatic_rule"
        rows.append({
            "uid": f"cve:{cid}","source":"cve_smart_contracts","source_file":"cve.json",
            "tier":"T1-FIX" if confirmed else "T1.5-CVE-POSITIVE","cl10":cl,
            "label_state":"confirmed" if confirmed else "positive_class_uncertain",
            "class_source": class_source,
            "positive_attestation":"human_cve_issued",   # a CVE id is a human attestation of a real vuln
            "label_basis":("human_adjudicated_decision; " if confirmed else "human_cve_positive+machine_class("+class_source+"); ")+f"SWC={swc};CWE={cwe}",
            "provenance":{"cve_id":cid,"chain":art.get("chain"),"address":art.get("address"),
                          "contract":art.get("contract"),"source_path":art.get("path"),
                          "fn":fn.get("signature"),"span":[fn.get("start_line"),fn.get("end_line")],
                          "localization_summary":(loc.get("summary") or "")[:200]},
            "exact_sha256":exact,"abstract_sha256":absh,
            "family": f"cve:{art.get('chain')}:{(art.get('address') or cid)[:12]}",
            "license":"CC-BY-4.0 (dataset/annotations); contract source third-party (verify)",
            "redistribute_source": False,
            "has_poc": False, "has_fix": False,
            "train_candidate": True, "eval_candidate": False, "split":"quarantine",
            "gates_before_use":(["protected_set_family_dedup","near_dup_collapse"] if confirmed
                                else ["annotation_not_formal_decision->review","protected_set_family_dedup"]),
            "notes": f"SWC={swc} CWE={cwe} decided={confirmed}",
        })
except Exception as _e:
    print("WARN cve skipped:", _e, file=sys.stderr)

# ---------- internal family dedup (collapse exact abstract-hash duplicates) ----------
by_abs=collections.defaultdict(list)
for r in rows:
    if r.get("abstract_sha256"): by_abs[r["abstract_sha256"]].append(r)
dups=0
for h,g in by_abs.items():
    if len(g)>1:
        for r in g[1:]:
            r["internal_dup_of"]=g[0]["uid"]; r["train_candidate"]=False; r["eval_candidate"]=False
            dups+=1

# ---------- write ----------
out=sys.argv[1] if len(sys.argv)>1 else "."
os.makedirs(out, exist_ok=True)
with open(os.path.join(out,"manifest.jsonl"),"w") as fh:
    for r in rows: fh.write(json.dumps(r,ensure_ascii=False)+"\n")

# summary
def tally(pred):
    c=collections.Counter()
    for r in rows:
        if pred(r): c[r["cl10"]]+=1
    return dict(c)
summary={
 "total_rows":len(rows),
 "by_source":dict(collections.Counter(r["source"] for r in rows)),
 "by_tier":dict(collections.Counter(r["tier"] for r in rows)),
 "by_label_state":dict(collections.Counter(r["label_state"] for r in rows)),
 "internal_abstract_dups_flagged":dups,
 "detector_positive_confirmed_by_cl10":tally(lambda r:r["label_state"]=="confirmed"),
 "train_candidates_by_cl10":tally(lambda r:r.get("train_candidate")),
 "distinct_families":len({r["family"] for r in rows}),
 "distinct_families_confirmed":len({r["family"] for r in rows if r["label_state"]=="confirmed"}),
 "manifest_sha256": sha(open(os.path.join(out,"manifest.jsonl")).read()),
}
json.dump(summary, open(os.path.join(out,"SUMMARY.json"),"w"), indent=2, ensure_ascii=False)
print(json.dumps(summary, indent=2, ensure_ascii=False))
