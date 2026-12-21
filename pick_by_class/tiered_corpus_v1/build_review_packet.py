#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize a human-review packet from adjudicated VULN candidates, to promote agent-gold
-> true GOLD. Resolves each row to CGT source (fp_sol = filename stem in ext_raw/cgt/source),
extracts the mechanism function(s), and writes a review sheet with a blank human verdict field.

Two modes:
  --decisions PATH : read a local decisions jsonl (rows with uid/addr/family + final_label);
                     keep final_label==VULN and resolve to CGT source.
  --cgt-swc SWC    : no decisions file yet -> build the packet straight from the CGT manifest's
                     swc==SWC & label==VULN rows (e.g. 112 = the CTU-vs-AC reconcile positives).

NEVER touches holdout/protected paths; resolves only cgt: rows to ext_raw/cgt/source.
Run: python3 -I build_review_packet.py --cgt-swc 112 --out REVIEW_PACKET_ctu_cgt_swc112
"""
import os, re, json, sys, argparse

TC = 'pick_by_class/tiered_corpus_v1/'
CGT_MANIFEST = TC + 'GOLD_cgt_manifest.jsonl'
ENRICH_MANIFEST = TC + 'ENRICH_rareclass_manifest.jsonl'
CGT_SRC = '/home/user/ext_raw/cgt/source'
GG_DIRS = ['/home/user/ext_raw/gasgauge/Benchmark/loops', '/home/user/ext_raw/gasgauge/contracts']
RE_FUNC = re.compile(r'\b(function\s+\w+|fallback|receive)\s*\(', re.I)
RE_DELEG = re.compile(r'(\.\s*(delegatecall|callcode)\s*(\{|\())|(\bdelegatecall\s*\()')
RE_LOOP = re.compile(r'\b(for|while)\b\s*\(')

def iter_funcs(src):
    for m in RE_FUNC.finditer(src):
        i = src.find('{', m.end())
        if i < 0: continue
        d, j = 0, i
        while j < len(src):
            c = src[j]
            if c == '{': d += 1
            elif c == '}':
                d -= 1
                if d == 0: break
            j += 1
        yield src[m.start():i].strip(), src[i:j + 1]

def load_cgt_by_fp():
    by_fp, by_addr = {}, {}
    for l in open(CGT_MANIFEST):
        r = json.loads(l)
        if r.get('fp_sol'): by_fp[r['fp_sol']] = r
        if r.get('addr'): by_addr[r['addr'].lower()] = r
    return by_fp, by_addr

def resolve_source(row, by_addr):
    fp = row.get('fp_sol')
    if not fp:
        uid = str(row.get('uid', ''))
        m = re.search(r'0x[0-9a-fA-F]{40}', uid) or re.search(r'0x[0-9a-fA-F]{40}', str(row.get('addr', '')))
        if m:
            ar = by_addr.get(m.group(0).lower())
            fp = ar.get('fp_sol') if ar else None
    if not fp: return None, None
    p = os.path.join(CGT_SRC, fp + '.sol')
    if not os.path.isfile(p): return fp, None
    try: return fp, open(p, encoding='utf-8', errors='replace').read()
    except Exception: return fp, None

_GG_INDEX = None
def _gg_index():
    global _GG_INDEX
    if _GG_INDEX is None:
        _GG_INDEX = {}
        import glob as _g
        for d in GG_DIRS:
            for p in _g.glob(d + '/*.sol'):
                _GG_INDEX.setdefault(os.path.basename(p)[:-4].lower(), p)
    return _GG_INDEX

def resolve_gasgauge(addr):
    for d in GG_DIRS:
        p = os.path.join(d, addr + '.sol')
        if os.path.isfile(p): return addr, open(p, encoding='utf-8', errors='replace').read()
    p = _gg_index().get(addr.lower())   # case-insensitive (checksummed filenames in contracts/)
    if p: return addr, open(p, encoding='utf-8', errors='replace').read()
    return addr, None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--decisions'); ap.add_argument('--cgt-swc'); ap.add_argument('--gasgauge', action='store_true')
    ap.add_argument('--mech', choices=['deleg', 'loop', 'auto'], default='auto')
    ap.add_argument('--sample', type=int, default=0, help='cap source-bearing .md to N rows (verdict sheet still covers all)')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    by_fp, by_addr = load_cgt_by_fp()
    gasgauge = a.gasgauge
    if a.gasgauge:
        rows = [json.loads(l) for l in open(ENRICH_MANIFEST)
                if json.loads(l).get('tier') == 'GOLD-RUNTIME' and json.loads(l).get('cl10') == 'DoSGas']
        if a.mech == 'auto': a.mech = 'loop'
    elif a.cgt_swc:
        rows = [json.loads(l) for l in open(CGT_MANIFEST)
                if str(json.loads(l).get('swc')) == a.cgt_swc and str(json.loads(l).get('label')) == 'VULN']
        if a.mech == 'auto': a.mech = 'loop' if a.cgt_swc == '128' else 'deleg'
    elif a.decisions:
        rows = [r for r in (json.loads(l) for l in open(a.decisions))
                if str(r.get('final_label', r.get('label', ''))).upper() == 'VULN']
    else:
        sys.exit('need --decisions, --cgt-swc or --gasgauge')
    MECH = RE_LOOP if a.mech == 'loop' else RE_DELEG

    md = open(TC + a.out + '.md', 'w'); sheet = open(TC + a.out + '.verdicts.jsonl', 'w')
    md.write(f'# Human-review packet: {a.out}\n\nPromote agent-gold -> GOLD. For each contract, '
             'confirm the mechanism on the source, then set human_verdict in the .verdicts.jsonl '
             '(VULN / SAFE / UNSURE) with a one-line reason. CGT source only (non-holdout).\n\n')
    n = resolved = 0
    for r in rows:
        n += 1
        if gasgauge:
            addr = r.get('address', ''); fp, src = resolve_gasgauge(addr)
        else:
            fp, src = resolve_source(r, by_addr); addr = r.get('addr', '')
        swc = r.get('swc', ''); prop = r.get('property', r.get('label_basis', ''))
        if src: resolved += 1
        # source-bearing .md: only up to --sample rows (0 = all); verdict sheet always covers all
        if src and (a.sample == 0 or n <= a.sample):
            md.write(f'\n## {n}. {r.get("uid","?")}\n- addr: `{addr}`  swc: {swc}  cl10(manifest): '
                     f'{r.get("cl10","")}  basis: {prop}\n- source file: `{fp}.sol`\n')
            funcs = [(h, b) for h, b in iter_funcs(src) if MECH.search(b)]
            if not funcs: funcs = list(iter_funcs(src))[:1]
            for h, b in funcs[:3]:
                body = re.sub(r'[ \t]+', ' ', b)[:700]
                md.write(f'\n```solidity\n// {h}\n{body}\n```\n')
        sheet.write(json.dumps({'uid': r.get('uid'), 'addr': addr, 'swc': swc,
                                'source_file': (fp + '.sol') if fp else None,
                                'source_resolved': bool(src), 'basis': prop,
                                'human_verdict': '', 'reason': ''}, ensure_ascii=False) + '\n')
    md.close(); sheet.close()
    print(f'rows={n} resolved_source={resolved} sampled_in_md={min(n, a.sample) if a.sample else n}'
          f' -> {TC}{a.out}.md + .verdicts.jsonl')

if __name__ == '__main__':
    main()
