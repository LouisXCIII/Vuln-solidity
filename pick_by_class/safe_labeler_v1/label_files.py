"""Label functions of .sol files with the frozen student. Reads code only (solc for the AST), runs nothing, needs the standard library.
  SOLC_DIR=DIR python3 label_files.py FILES.txt OUT.jsonl [--jobs N]
FILES.txt: one path per line. OUT: one row per function that holds an operation of a class: {path, contract, function, fsrc, class, label: SAFE | null, sites}.
label null means "do not know". It is NOT a sign of a bug, and a function without a row was not judged at all.
A function in a base contract is read once per contract that inherits it, and is SAFE only if every reading says so.
TOD failed its blind test (72 of 79), so its rows are left out unless ALL_CLASSES=1 is set, which is only for repeating the test.
Off by default: nothing imports it, and no label may enter training data before louis approves it."""
import argparse
import collections
import json
import multiprocessing as mp
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'exec_check_v1'), os.path.join(HERE, '..', 'signature_v2_exec')]
import feats as F
import flag_atoms as A
import tod_atoms as TA
import unused_return_exec as X

CLASS = {'ERC20': 'UnusedReturn', 'CALL': 'UncheckedCall'}
BANK = json.load(open(os.path.join(HERE, 'bank.json')))
sure = lambda task, atoms: any(set(s) <= set(atoms) for s in BANK[task]['signatures'])


def label(path):
    src = open(path, errors='replace').read()
    if src.count('SPDX-License-Identifier') > 1: src = src.replace('SPDX-License-Identifier', 'SPDX_License_Identifier')    # same length, so same offsets
    out = None
    for version in X.U.candidate_versions({'a.sol': src}):
        for optimize in (False, True):
            out, why = X._solc(version, src, optimize)
            if out or 'tack too deep' not in why: break
        if out: break
    if not out: return [dict(path=path, error='does not compile')]
    ast = out['sources']['a.sol']['ast']
    if not isinstance(ast, dict) or ast.get('nodeType') != 'SourceUnit': return [dict(path=path, error='no typed AST')]
    cons = {c['id']: c for c in ast['nodes'] if c.get('nodeType') == 'ContractDefinition'}; names = [c['name'] for c in cons.values()]
    leaf = {i: F.Leaf([cons[j] for j in c['linearizedBaseContracts'] if j in cons], names) for i, c in cons.items() if c.get('contractKind') == 'contract'}
    users = lambda con: [leaf[i] for i in leaf if con['id'] in cons[i]['linearizedBaseContracts']]
    rows, by = [], collections.defaultdict(list)
    row = lambda con, f, cls, ok, n: rows.append(dict(path=path, contract=con['name'], function=f.get('name') or f.get('kind') or '', fsrc=f['src'], **{'class': cls}, label='SAFE' if ok else None, sites=n))
    for site, con, f in X.sites(ast, src): by[f['id']].append((site, con, f))
    for group in by.values():
        con, f = group[0][1:]; known = {s['src'] for s, _, _ in group}; kinds = {s['kind'] for s, _, _ in group}
        if f.get('kind') == 'constructor' or f.get('isConstructor') or f.get('name') == con['name']: continue
        ok = 'VOID' not in kinds and not A.other_drops(f, known) and all(sure('calls', (A.atoms(u, f, s['src']) or []) + ['C:kind:' + s['kind']]) for s, _, _ in group for u in users(con))
        for k in sorted(kinds & set(CLASS)): row(con, f, CLASS[k], ok, sum(s['kind'] == k for s, _, _ in group))
    for i in leaf:
        con = cons[i]; us = users(con)
        for f in con['nodes']:
            if f.get('nodeType') != 'FunctionDefinition' or not f.get('body') or f.get('visibility') not in ('public', 'external'): continue
            if f.get('name') == 'approve' and [F.ts(p) for p in f['parameters']['parameters']] == ['address', 'uint256']:
                row(con, f, 'TOD', all(sure('approve', TA.approve_atoms(u, f)) for u in us), 1)
            calls = TA.min_calls(f)
            if calls: row(con, f, 'TOD', not TA.other_calls(f) and all(sure('swap', TA.swap_atoms(u, f, c)) for c in calls for u in us), len(calls))
    return rows


def safe(path):
    try: return label(path)
    except (KeyError, TypeError, IndexError, RecursionError, AttributeError, StopIteration, OSError) as e: return [dict(path=path, error=repr(e)[:150])]


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('files'); ap.add_argument('out'); ap.add_argument('--jobs', type=int, default=os.cpu_count()); a = ap.parse_args()
    paths, n = [x for x in open(a.files).read().split('\n') if x], collections.Counter()
    with mp.Pool(a.jobs, X.load_rules, (os.path.join(HERE, '..', 'rules_v13'),), maxtasksperchild=200) as pool, open(a.out, 'w') as o:
        for rows in pool.imap_unordered(safe, paths, 4):
            for r in rows:
                if r.get('class') == 'TOD' and not os.environ.get('ALL_CLASSES'): continue
                o.write(json.dumps(r) + '\n'); n[r.get('class', 'file'), r.get('label') or r.get('error', 'no label')[:40]] += 1
    for k, v in sorted(n.items()): print(*k, v)
