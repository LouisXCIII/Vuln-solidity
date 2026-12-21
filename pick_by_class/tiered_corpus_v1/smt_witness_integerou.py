#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Manufacture SMT-witnessed GOLD for IntegerOU: run Mythril (symbolic execution + z3) over the
CVE-IntegerOU contracts; keep only those where Mythril finds a REACHABLE SWC-101 overflow WITH a
discovery transaction sequence = a concrete witness. A witness is non-LLM gold by construction
(the overflow is proven reachable), the IntegerOU analogue of Gas Gauge's runtime witness.

Emits provenance+hash metadata only (no source). Resumable. Per-contract hard timeout.
Mythril runs from the venv; solc 0.4/0.5 are wired into ~/.solcx (local, no download).
Run (pilot): python3 -I smt_witness_integerou.py --srcdir <dir> --limit 10 --exec-timeout 90
"""
import os, re, sys, json, subprocess, hashlib, argparse, glob

MYTH = '/tmp/claude-0/s/831440846204/scratchpad/myth_venv/bin/myth'
OUT = 'pick_by_class/tiered_corpus_v1/ENRICH_integerou_smt_witnessed.jsonl'
RE_PRAGMA = re.compile(r'pragma\s+solidity\s*[^;]*?(\d+\.\d+\.\d+)')
RE_PRAGMA_MINOR = re.compile(r'pragma\s+solidity\s*[^;]*?(\d+\.\d+)')
INSTALLED = sorted(os.path.basename(p)[6:] for p in glob.glob(os.path.expanduser('~/.solcx/solc-v*')))

def pick_solc(src):
    m = RE_PRAGMA.search(src)
    if m and m.group(1) in INSTALLED:
        return m.group(1)
    mm = RE_PRAGMA_MINOR.search(src)
    if mm:  # highest installed patch of that minor (e.g. 0.4 -> 0.4.26)
        cands = [v for v in INSTALLED if v.startswith(mm.group(1) + '.')]
        if cands:
            return sorted(cands, key=lambda s: int(s.split('.')[-1]))[-1]
    return None

def analyze(path, solv, exec_to):
    try:
        p = subprocess.run([MYTH, 'analyze', path, '--solv', solv, '-o', 'jsonv2',
                            '--execution-timeout', str(exec_to), '--solver-timeout', '8000'],
                           capture_output=True, text=True, timeout=exec_to + 90)
        out = p.stdout
    except subprocess.TimeoutExpired:
        return 'timeout', False, False
    except Exception as e:
        return 'error:' + str(e)[:40], False, False
    try:
        d = json.loads(out)
        issues = d[0].get('issues', []) if isinstance(d, list) else d.get('issues', [])
    except Exception:
        return ('compile_error' if 'Solc experienced' in (p.stderr + out) or not out.strip()
                else 'parse_error'), False, False
    swc101 = [i for i in issues if str(i.get('swcID', '')).endswith('101')]
    if not swc101:
        return 'no_swc101', False, False
    witnessed = any((i.get('extra') or {}).get('discoveryTxSequence') or i.get('tx_sequence')
                    for i in swc101)
    return ('witnessed' if witnessed else 'swc101_no_witness'), True, witnessed

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--srcdir', required=True)
    ap.add_argument('--limit', type=int, default=0)
    ap.add_argument('--exec-timeout', type=int, default=90)
    a = ap.parse_args()
    done = set()
    if os.path.exists(OUT):
        for l in open(OUT):
            try: done.add(json.loads(l)['cve_id'])
            except Exception: pass
    files = sorted(glob.glob(os.path.join(a.srcdir, 'CVE-*.sol')))
    if a.limit: files = [f for f in files if os.path.basename(f)[:-4] not in done][:a.limit]
    w = open(OUT, 'a')
    n = wit = 0
    for f in files:
        cve = os.path.basename(f)[:-4]
        if cve in done: continue
        src = open(f, encoding='utf-8', errors='replace').read()
        solv = pick_solc(src)
        if not solv:
            status, found, witness = 'no_solc', False, False
        else:
            status, found, witness = analyze(f, solv, a.exec_timeout)
        n += 1; wit += int(witness)
        row = {'uid': f'cve:{cve}', 'cve_id': cve, 'cl10': 'IntegerOU', 'swc': '101',
               'tool': 'mythril-0.24.8', 'solc': solv, 'status': status,
               'swc101_found': found, 'smt_witness': witness,
               'tier': 'GOLD-SMT' if witness else 'SILVER-CVE-rule',
               'label': 'VULN' if witness else 'VULN_UNCONFIRMED',
               'label_basis': 'reachable-overflow SMT witness (discoveryTxSequence)' if witness
                              else 'mythril ' + status,
               'src_sha256': hashlib.sha256(src.encode('utf-8', 'replace')).hexdigest(),
               'redistribute_source': False, 'split': 'quarantine',
               'gates_before_use': ['dedup_vs_CVE-holdout', 'dedup_vs_protected']}
        w.write(json.dumps(row, ensure_ascii=False) + '\n'); w.flush()
        print(f'{cve} solc={solv} -> {status}' + ('  [WITNESS]' if witness else ''), flush=True)
    w.close()
    print(f'\nprocessed {n} | SMT-witnessed GOLD: {wit}', flush=True)

if __name__ == '__main__':
    main()
