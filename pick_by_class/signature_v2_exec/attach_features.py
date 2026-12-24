"""Attach features to the rows of stranger_exec.py:  python3 runf.py LABELS.jsonl OUT.jsonl --rules ../rules_v13"""
import collections, json, multiprocessing as mp, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import feats as F, feats_call as FC
U = None
def init(p):
    global U
    sys.path.insert(0, p); import ur_typed; U = ur_typed
def one(job):
    path, rows = job
    src = U._SPDX.sub('SPDX-License-Identifier.', open(path, errors='replace').read())
    req = {'language': 'Solidity', 'sources': {'a.sol': {'content': src}}, 'settings': {'outputSelection': {'*': {'': ['ast']}}}}
    try:
        r = subprocess.run([U.installed()[tuple(map(int, rows[0]['solc'].split('.')))], '--standard-json'], input=json.dumps(req).encode('utf-8', 'replace'), capture_output=True, timeout=60)
        ast = json.loads(r.stdout)['sources']['a.sol']['ast']
        cons = {c['id']: c for c in ast['nodes'] if c.get('nodeType') == 'ContractDefinition'}; names = [c['name'] for c in cons.values()]
        leaves, byname = {}, {c['name']: c for c in cons.values()}
        for r in rows:
            if 'where' not in r:                                            # a call site of unused_return_exec.py, in the contract that ran it
                user = r.get('ran') or r['contract']
                if user not in leaves: leaves[user] = F.Leaf([cons[i] for i in byname[user]['linearizedBaseContracts'] if i in cons], names)
                leaf = leaves[user]; o, n = map(int, r['src'].split(':')[:2])
                f = next(f for f in leaf.defs.values() if f.get('body') and int(f['src'].split(':')[0]) <= o < sum(map(int, f['src'].split(':')[:2])))
                r['features'] = (FC.atoms(leaf, f, r['src']) or []) + ['C:kind:' + r['kind']]; continue
            if r['contract'] not in leaves: leaves[r['contract']] = F.Leaf([cons[i] for i in byname[r['contract']]['linearizedBaseContracts'] if i in cons], names)
            leaf = leaves[r['contract']]
            f = next(f for f in leaf.defs.values() if f['src'] == r['src'])
            r['features'] = F.atoms(leaf, f)
    except Exception as e:
        for r in rows: r.setdefault('ferr', repr(e)[:120])
    return rows
if __name__ == '__main__':
    by, seen = collections.defaultdict(list), set()
    for l in open(sys.argv[1]):
        r = json.loads(l)
        if 'code' not in r or r['res'] == 'UNKNOWN': continue
        k = hash((r['code'], r['res'], str(r.get('effects')), r.get('src') if 'where' not in r else 0))                  # the same text with the same outcome is one row
        if k not in seen: seen.add(k); by[r['path']].append(r)
    n = collections.Counter()
    with mp.Pool(4, init, (os.path.abspath(sys.argv[4]),)) as pool, open(sys.argv[2], 'w') as o:
        for rows in pool.imap_unordered(one, by.items(), 4):
            for r in rows: o.write(json.dumps(r) + '\n'); n['ferr' in r, r.get('ferr', '')[:60]] += 1
    print(n.most_common(8))
