"""Add the student's atoms to the rows of exec_check_v1/unused_return_exec.py:  SOLC_DIR=DIR python3 attach_flags.py ROWS.jsonl OUT.jsonl
Every row gets features, fsrc (its function) and drops (see flag_atoms.other_drops)."""
import collections
import json
import multiprocessing as mp
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'exec_check_v1'), os.path.join(HERE, '..', 'signature_v2_exec')]
import feats as F
import flag_atoms as A
import unused_return_exec as X


def one(job):
    path, rows = job
    src = open(path, errors='replace').read()
    if src.count('SPDX-License-Identifier') > 1: src = src.replace('SPDX-License-Identifier', 'SPDX_License_Identifier')
    try:
        out, _ = X._solc(tuple(map(int, rows[0]['solc'].split('.'))), src, False)
        if not out: out, _ = X._solc(tuple(map(int, rows[0]['solc'].split('.'))), src, True)
        cons = {c['id']: c for c in out['sources']['a.sol']['ast']['nodes'] if c.get('nodeType') == 'ContractDefinition'}
        byname, names, leaves = {c['name']: c for c in cons.values()}, [c['name'] for c in cons.values()], {}
        known = {r['src'] for r in rows}
        for r in rows:
            user = r.get('ran') or r['contract']
            if user not in leaves: leaves[user] = F.Leaf([cons[i] for i in byname[user]['linearizedBaseContracts'] if i in cons], names)
            at = int(r['src'].split(':')[0])
            f = next(f for c in cons.values() for f in c['nodes'] if f.get('nodeType') == 'FunctionDefinition' and f.get('body') and A.pos(f) <= at < A.end(f))
            r['fsrc'], r['features'], r['drops'] = f['src'], (A.atoms(leaves[user], f, r['src']) or []) + ['C:kind:' + r['kind']], A.other_drops(f, known)
    except Exception as e:
        for r in rows: r.setdefault('ferr', repr(e)[:120])
    return rows


if __name__ == '__main__':
    by = collections.defaultdict(list); n = collections.Counter()
    for l in open(sys.argv[1]):
        r = json.loads(l)
        if 'code' in r: r.pop('features', None); by[r['path']].append(r)
    with mp.Pool(os.cpu_count(), X.load_rules, (os.path.join(HERE, '..', 'rules_v13'),)) as pool, open(sys.argv[2], 'w') as o:
        for rows in pool.imap_unordered(one, by.items(), 4):
            for r in rows: o.write(json.dumps(r) + '\n'); n[r.get('ferr', 'ok')] += 1
    print(n.most_common(6))
