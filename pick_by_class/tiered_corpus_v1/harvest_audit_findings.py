#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Harvest audit-contest findings into a per-class candidate manifest for the clone-leaked classes.
Source now = the c4_findings parquet (Code4rena + Sherlock, 2021-22, on disk). Sherlock findings are
clone-free vs the Code4rena-derived train; Code4rena findings are overlap-risk (local clone-checks).
The SAME schema takes the live 2024-26 Solodit/Sherlock stream when local scrapes it.

Per finding: CL10, platform, clone_free_hint, findings_repo + derived code-repo (to materialize),
title/severity/status/url, snippet + its abstract hash (for dedup). Metadata only.
Run: python3 -I harvest_audit_findings.py --classes access_control,reentrancy
"""
import re, json, hashlib, argparse
import pandas as pd

PARQUET = '/home/user/datasets_ext/c4_findings_zenodo/findings_classified.parquet'
TC = 'pick_by_class/tiered_corpus_v1/'
VC2CL = {'access_control': 'AccessControl', 'reentrancy': 'Reentrancy', 'dos_griefing': 'DoS',
         'token_integration': 'CallToUnknown', 'arithmetic_precision': 'IntegerOU',
         'upgrade_init': 'AccessControl'}

def absh(s):
    s = re.sub(r'\s+', ' ', str(s)).strip().lower()
    return hashlib.sha256(s.encode()).hexdigest() if s else ''

def code_repo(findings_repo, platform):
    r = str(findings_repo or '')
    if platform == 'code4rena':
        return 'code-423n4/' + re.sub(r'-findings$', '', r)
    if platform == 'sherlock':
        return 'sherlock-audit/' + re.sub(r'-judging$', '', r)
    return r

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--classes', default='access_control,reentrancy')
    ap.add_argument('--out', default=TC + 'ENRICH_audit_findings_manifest.jsonl')
    a = ap.parse_args()
    want = set(a.classes.split(','))
    df = pd.read_parquet(PARQUET)
    df = df[df['vuln_class'].isin(want)]
    n = 0
    by = {}
    with open(a.out, 'w') as w:
        for _, r in df.iterrows():
            cl = VC2CL.get(r['vuln_class'])
            if not cl:
                continue
            platform = str(r.get('platform', ''))
            snip = str(r.get('snippet', '') or '')
            clone_free = (platform == 'sherlock')  # vs Code4rena-derived train
            row = {'uid': f"audit:{platform}:{r.get('findings_repo','')}:{r.get('num','')}",
                   'cl10': cl, 'source': 'audit_finding', 'platform': platform,
                   'clone_free_hint': clone_free, 'findings_repo': str(r.get('findings_repo', '')),
                   'code_repo_guess': code_repo(r.get('findings_repo'), platform),
                   'title': str(r.get('title', ''))[:200], 'severity': str(r.get('severity', '')),
                   'status': str(r.get('status', '')), 'url': str(r.get('url', '')),
                   'has_snippet': len(snip) > 40, 'snippet_abstract_sha256': absh(snip) if len(snip) > 40 else '',
                   'tier': 'AUDIT-EXPERT', 'label': 'VULN', 'split': 'quarantine',
                   'gates_before_use': ['materialize_from_code_repo@commit', 'map_CL10_on_source',
                                        'dedup_vs_train(code4rena=overlap_risk)', 'dedup_vs_protected_holdout',
                                        'human_review_for_gold']}
            w.write(json.dumps(row, ensure_ascii=False) + '\n')
            n += 1
            by.setdefault(cl, {}).setdefault('sherlock' if clone_free else 'code4rena', 0)
            by[cl]['sherlock' if clone_free else 'code4rena'] += 1
    print(f'audit-finding rows: {n} -> {a.out}')
    for cl, d in by.items():
        print(f'  {cl}: sherlock(clone-free)={d.get("sherlock",0)} code4rena(overlap-risk)={d.get("code4rena",0)}')

if __name__ == '__main__':
    main()
