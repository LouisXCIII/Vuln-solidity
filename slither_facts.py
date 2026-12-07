#!/usr/bin/env python3
"""
slither_facts.py  (2026-11-12)
================================================================================
Trich thong tin lien-ham bang Slither cho cac luat theo dinh nghia (dos_definition.py ...):
  state_writers[ten_bien] = [{fn, contract, protected, ctor, vis}, ...]
      cac ham GHI bien trang thai (ke ca push / length++ / gan phan tu mapping/mang),
      protected = Slither function.is_protected() (modifier only*/require(msg.sender == owner)...)
Chay trong venv co Slither (scratchpad/slither_venv), voi `python -I` vi file .sol la du lieu la:
    python -I slither_facts.py <list_file.txt|file.sol ...> --solc-dir <solc_bin> --out facts.jsonl [--jobs N]
Moi dong JSONL: {"path": ..., "ok": bool, "solc": "0.4.24", "state_writers": {...}, "error": "..."}
Chon solc: theo pragma (phien ban cao nhat co san thoa pragma), thu them cac ban 0.4.x / 0.5.x neu loi.
================================================================================
"""
import argparse
import json
import os
import re
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed


def _versions(solc_dir):
    out = []
    for f in os.listdir(solc_dir):
        m = re.fullmatch(r'solc-v(\d+)\.(\d+)\.(\d+)', f)
        if m:
            out.append(tuple(int(x) for x in m.groups()))
    return sorted(out)


def _candidates(src, avail):
    m = re.search(r'pragma\s+solidity\s*([^;]*);', src)
    spec = m.group(1) if m else ''
    cands = []
    exact = re.fullmatch(r'\s*=?\s*(\d+)\.(\d+)\.(\d+)\s*', spec)
    if exact:
        cands.append(tuple(int(x) for x in exact.groups()))
    caret = re.search(r'\^\s*(\d+)\.(\d+)\.(\d+)', spec)
    if caret:
        lo = tuple(int(x) for x in caret.groups())
        cands += sorted([v for v in avail if v[:2] == lo[:2] and v >= lo], reverse=True)
    ge = re.search(r'>=?\s*(\d+)\.(\d+)(?:\.(\d+))?', spec)
    if ge and not caret and not exact:
        lo = (int(ge.group(1)), int(ge.group(2)), int(ge.group(3) or 0))
        # cu phap cu (throw, constant, function TenContract) -> uu tien 0.4.x
        old = re.search(r'\bthrow\b|\bconstant\s+returns\b|\bsuicide\s*\(|\bvar\s+\w+\s*=', src)
        pref = [v for v in avail if v >= lo and (v[:2] == (0, 4) if old else True)]
        cands += sorted(pref, reverse=True)[:4]
    for v in [(0, 4, 26), (0, 4, 24), (0, 4, 18), (0, 5, 17), (0, 4, 11)]:
        if v in avail and v not in cands:
            cands.append(v)
    return [v for v in cands if v in avail][:6]


def facts_for(path, solc_dir):
    import logging
    logging.disable(logging.CRITICAL)
    from slither.slither import Slither
    src = open(path, errors='replace').read()
    avail = _versions(solc_dir)
    err = ''
    for v in _candidates(src, avail):
        ver = '.'.join(map(str, v))
        try:
            sl = Slither(path, solc=os.path.join(solc_dir, f'solc-v{ver}'))
        except Exception as e:                   # bien dich loi -> thu ban khac
            err = str(e)[:200]
            continue
        admin_name = re.compile(r'(?i)^(?:only_?(?:owner|admin|manager|operator|controller|minter|authori[sz]ed|role\w*|ceo|cfo|coo|clevel|'
                                r'creator|dev\w*|team|oracle|signer|governance|director|moderator|sweeper|staff|game|bank|beneficiary|'
                                r'vault|trust\w*|issuer|crowdsale|token\w*|administrator\w*|founder|multisig|wallet|platform|house)\w*|'
                                r'is(?:owner|admin)\w*|auth|restricted|owneronly|ifowner|\w*_onlyowner\w*|onlymanyowners|onlyowners)$')
        def checks_sender(text, svars):
            """require/if so msg.sender voi 1 BIEN TRANG THAI DON (owner, admin...); khong tinh tham so, bien cuc bo,
            phan tu mapping (whitelist, so du) hay tx.origin."""
            for m in re.finditer(r'msg\.sender\s*[!=]=\s*(?:address\s*\()?\s*([A-Za-z_]\w*)\s*\)?\s*(?=[),;&|]|$)|'
                                 r'(?:^|[(&|!\s])([A-Za-z_]\w*)\s*[!=]=\s*msg\.sender\b', text):
                name = m.group(1) or m.group(2)
                if name in svars:
                    return True
            return False
        svars = set()
        for c in sl.contracts:
            for v in c.state_variables:
                if 'mapping' not in str(v.type) and '[]' not in str(v.type):
                    svars.add(v.name)
        def entry_protected(f):
            for m in getattr(f, 'modifiers', []):
                if admin_name.match(m.name or ''):
                    return True
                try:
                    if checks_sender(m.source_mapping.content or '', svars):
                        return True
                except Exception:
                    pass
            try:
                body = f.source_mapping.content or ''
            except Exception:
                body = ''
            return checks_sender(body.split('{', 1)[1] if '{' in body else '', svars)
        writers = {}
        for c in sl.contracts:
            funcs = list(c.functions)
            # ham internal/private: co quyen khi MOI ham public/external goi toi (bac cau) deu co quyen
            callers = {}
            for f in funcs:
                if str(f.visibility) in ('public', 'external') or f.is_constructor:
                    try:
                        reach = f.all_internal_calls()
                    except Exception:
                        reach = []
                    for g in reach:
                        g = getattr(g, 'function', g)    # Slither moi: InternalCall IR -> .function
                        name = getattr(g, 'canonical_name', None)
                        if name:
                            callers.setdefault(name, []).append(f)
            for f in funcs + list(c.modifiers):
                vis = str(getattr(f, 'visibility', ''))
                if vis in ('internal', 'private'):
                    cs = callers.get(f.canonical_name, [])
                    prot = bool(cs) and all(g.is_constructor or entry_protected(g) for g in cs)
                    ctor = bool(cs) and all(g.is_constructor for g in cs)
                else:
                    prot = entry_protected(f)
                    ctor = bool(getattr(f, 'is_constructor', False))
                for sv in f.state_variables_written:
                    writers.setdefault(sv.name, []).append({
                        'fn': f.name, 'contract': c.name, 'protected': prot, 'ctor': ctor, 'vis': vis})
        return {'path': path, 'ok': True, 'solc': ver, 'state_writers': writers}
    return {'path': path, 'ok': False, 'error': err or 'khong co solc phu hop'}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('inputs', nargs='+')
    ap.add_argument('--solc-dir', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--jobs', type=int, default=4)
    a = ap.parse_args()
    paths = []
    for x in a.inputs:
        if x.endswith('.txt'):
            paths += [l.strip() for l in open(x) if l.strip()]
        else:
            paths.append(x)
    paths = sorted(set(paths))
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(l)['path'] for l in open(a.out) if l.strip()}
    todo = [p for p in paths if p not in done]
    with open(a.out, 'a') as fo, ProcessPoolExecutor(a.jobs) as ex:
        futs = {ex.submit(facts_for, p, a.solc_dir): p for p in todo}
        for i, fu in enumerate(as_completed(futs), 1):
            try:
                r = fu.result(timeout=300)
            except Exception as e:
                r = {'path': futs[fu], 'ok': False, 'error': str(e)[:200]}
            fo.write(json.dumps(r) + '\n')
            fo.flush()
            if i % 50 == 0:
                print(f'{i}/{len(todo)}', file=sys.stderr)


if __name__ == '__main__':
    main()
