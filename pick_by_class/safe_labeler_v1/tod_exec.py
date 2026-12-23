"""TOD experiments: does the function bound what somebody else can change first?

approve  every contract with approve(address,uint256) runs approve(S,5) then approve(S,7) from empty storage: GUARDED = 5 stays, RACE = 7.
swap     for every router call with a minimum (V2 swaps and liquidity, V3 exactInputSingle) in a public function: the function is run up to
         that call, with a different number in each of its own uint parameters. Then one parameter at a time is changed.
           BOUND     every minimum equals one parameter, follows it, follows no other parameter, and is not the amount sold itself
           ZERO      a minimum is 0 or 1 in every run
           OTHER / INCONCLUSIVE   anything else, or the call was not reached
Branches are forced where needed (exec_check_v1/forced_evm.py), so "a role is required" does not matter. Other contracts are stubs.

Usage: SOLC_DIR=DIR python3 tod_exec.py FILES.txt OUT.jsonl
"""
import collections
import json
import multiprocessing as mp
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'exec_check_v1'), os.path.join(HERE, '..', 'signature_v2_exec')]
import approve_race_exec as AR
import feats as F
import forced_evm as E
import tod_atoms as TA
import unused_return_exec as X

# selector -> (positions of the minimum words, position of the amount sold or None)
MIN = {'38ed1739': ((1,), 0), '18cbafe5': ((1,), 0), '5c11d795': ((1,), 0), '791ac947': ((1,), 0), '7ff36ab5': ((0,), None), 'b6f9de95': ((0,), None),
       '414bf389': ((6,), 5), '04e45aaf': ((5,), 4), 'e8e33700': ((4, 5), None), 'f305d719': ((2, 3), None), 'baa2abde': ((3, 4), 2), '02751cec': ((2, 3), 1), 'af2979eb': ((2, 3), 1)}


def dynamic(p):
    t = p['type']
    return t.endswith('[]') or t in ('bytes', 'string') or t.startswith('tuple') and any(dynamic(c) for c in p.get('components') or []) or ('[' in t and dynamic(dict(p, type=t[:t.rindex('[')])))


def slots(inputs):
    """[(parameter index, offset of its word)] for plain uint parameters of 64 bits and more."""
    out, off = [], 0
    for i, p in enumerate(inputs):
        if p['type'].startswith('uint') and '[' not in p['type'] and int(p['type'][4:] or 256) >= 64: out.append((i, off))
        off += 32 if dynamic(p) else len(X.encode([p], 1, 0xA0))
    return out


def reach(code, target, data, value, outputs):
    for default in (0, 1, 10 ** 6):
        st = E.search(E.State(X.World(outputs, default)), code, data, value, target)
        if st:
            off, n = st.stack[-4], st.stack[-5]
            return bytes(st.mem[off:off + n]).ljust(n, b'\0')
    return None


def run_swap(code, target, sel, inputs, payable, outputs):
    sl = slots(inputs); body = bytearray(X.encode(inputs, 1000, 0xA0)); val = {i: 1_000_003 * (k + 2) + 17 * k for k, (i, _) in enumerate(sl)}

    def data(vals):
        b = bytearray(body)
        for i, off in sl: b[off:off + 32] = vals[i].to_bytes(32, 'big')
        return bytes.fromhex(sel) + bytes(b)

    def mins(vals):
        got = reach(code, target, data(vals), 1000 if payable else 0, outputs)
        if got is None or got[:4].hex() not in MIN: return None
        w = lambda k: int.from_bytes(got[4 + 32 * k:36 + 32 * k], 'big')
        at, amount = MIN[got[:4].hex()]
        return tuple(w(k) for k in at), None if amount is None else w(amount)
    base = mins(val)
    if base is None: return 'INCONCLUSIVE', dict(why='call not reached')
    runs = {}
    for i in val:
        runs[i] = mins({**val, i: val[i] * 3 + 1})
        if runs[i] is None: return 'INCONCLUSIVE', dict(why='not reached after a change')
    kinds = []
    for k, m in enumerate(base[0]):
        if m <= 1 and all(r[0][k] <= 1 for r in runs.values()): kinds.append('ZERO'); continue
        own = [i for i in val if m == val[i]]
        ok = own and runs[own[0]][0][k] == val[own[0]] * 3 + 1 and all(runs[j][0][k] == m for j in val if j != own[0]) and base[1] != m
        kinds.append('BOUND' if ok else 'OTHER')
    return 'ZERO' if 'ZERO' in kinds else 'BOUND' if set(kinds) == {'BOUND'} else 'OTHER', dict(mins=[str(x) for x in base[0]], kinds=kinds)


def check_file(path):
    src = open(path, errors='replace').read()
    if src.count('SPDX-License-Identifier') > 1: src = src.replace('SPDX-License-Identifier', 'SPDX_License_Identifier')
    if 'approve' not in src and 'mount' not in src: return []
    out, version = None, None
    for version in X.U.candidate_versions({'a.sol': src}):
        for optimize in (False, True):
            out, why = X._solc(version, src, optimize)
            if out or 'tack too deep' not in why: break
        if out: break
    if not out: return [dict(path=path, res='NOCOMPILE')]
    ast, built = out['sources']['a.sol']['ast'], (out.get('contracts') or {}).get('a.sol', {})
    if ast.get('nodeType') != 'SourceUnit': return [dict(path=path, res='NOCOMPILE')]
    raw = src.encode('utf-8', 'replace'); cut = lambda n: raw[int(n['src'].split(':')[0]):sum(map(int, n['src'].split(':')[:2]))].decode('utf-8', 'replace')
    outputs = {}
    for c in built.values():
        ids = c['evm'].get('methodIdentifiers') or {}
        for a in c['abi']:
            if a.get('type') == 'function' and a.get('outputs'):
                for sig, s in ids.items():
                    if sig.startswith(a['name'] + '(') and sig.endswith('()') == (not a['inputs']):
                        try: outputs.setdefault(bytes.fromhex(s), X.encode(a['outputs'], 1000, 0xB0))
                        except (ValueError, OverflowError): pass
    cons = {c['id']: c for c in ast['nodes'] if c.get('nodeType') == 'ContractDefinition'}; names = [c['name'] for c in cons.values()]
    base = {b for c in cons.values() for b in c.get('linearizedBaseContracts', []) if b != c['id']}
    rows, seen = [], set()
    for con in cons.values():
        b = built.get(con['name']); code = b and b['evm']['deployedBytecode'].get('object')
        if con.get('contractKind') != 'contract' or not code or con['id'] in base and rows and len(cons) > 60: continue
        code = X.re.sub(r'__.{38}', '00' * 20, code); ids = b['evm']['methodIdentifiers']; leaf = None
        fns = [(f, c) for i in con['linearizedBaseContracts'] if i in cons for c in [cons[i]] for f in c['nodes'] if f.get('nodeType') == 'FunctionDefinition' and f.get('body')]
        if 'approve(address,uint256)' in ids:
            f = next((f for f, _ in fns if f.get('name') == 'approve' and len(f['parameters']['parameters']) == 2), None)
            if f and f['id'] not in seen:
                res, why = AR.run_property(code)
                if res != 'INCONCLUSIVE':
                    seen.add(f['id']); leaf = leaf or F.Leaf([cons[i] for i in con['linearizedBaseContracts'] if i in cons], names)
                    rows.append(dict(path=path, solc='%d.%d.%d' % version, op='approve', contract=con['name'], function='approve', src=f['src'], fsrc=f['src'], code=cut(f), res=res, why=why, features=TA.approve_atoms(leaf, f)))
        rt = None
        for f, c in fns:
            if f.get('visibility') not in ('public', 'external') or f['id'] in seen or not f.get('name'): continue
            sites = TA.min_calls(f)
            if not sites: continue
            seen.add(f['id']); leaf = leaf or F.Leaf([cons[i] for i in con['linearizedBaseContracts'] if i in cons], names)
            abi = [a for a in b['abi'] if a.get('type') == 'function' and a['name'] == f['name'] and len(a['inputs']) == len(f['parameters']['parameters'])]
            if rt is None:
                rt = bytearray(bytes.fromhex(code))
                for refs in (b['evm']['deployedBytecode'].get('immutableReferences') or {}).values():
                    for r in refs: rt[r['start']:r['start'] + r['length']] = ((0xB1 << 144) + 7).to_bytes(32, 'big')[-r['length']:]
                rt = bytes(rt)
            for call in sites:
                row = dict(path=path, solc='%d.%d.%d' % version, op='swap', contract=con['name'], where=c['name'], function=f['name'], src=call['src'], fsrc=f['src'], code=cut(f), features=TA.swap_atoms(leaf, f, call), others=TA.other_calls(f), res='INCONCLUSIVE')
                rows.append(row)
                if len(abi) != 1: continue
                canon = lambda p: p['type'].replace('tuple', '(' + ','.join(map(canon, p.get('components') or [])) + ')', 1) if p['type'].startswith('tuple') else p['type']
                sel = ids.get(f['name'] + '(' + ','.join(map(canon, abi[0]['inputs'])) + ')'); target = X._calls_at(rt, b['evm']['deployedBytecode']['sourceMap'], call['src'])
                if not sel or not target: row['why'] = 'no selector or call'; continue
                try: row['res'], info = run_swap(rt, target, sel, abi[0]['inputs'], abi[0].get('payable') or abi[0].get('stateMutability') == 'payable', outputs); row.update(info)
                except (ValueError, OverflowError): row['why'] = 'arguments'
    return rows


def safe(path):
    try: return check_file(path)
    except (KeyError, TypeError, IndexError, RecursionError, AttributeError, StopIteration) as e: return [dict(path=path, res='ERROR', why=repr(e)[:150])]


def main():
    paths = [x for x in open(sys.argv[1]).read().split('\n') if x]; n = collections.Counter()
    with mp.Pool(os.cpu_count(), X.load_rules, (os.path.join(HERE, '..', 'rules_v13'),), maxtasksperchild=200) as pool, open(sys.argv[2], 'w') as o:
        for rows in pool.imap_unordered(safe, paths, 4):
            for r in rows: o.write(json.dumps(r) + '\n'); n[r.get('op', '-'), r['res']] += 1
    for k, v in sorted(n.items()): print(*k, v)


if __name__ == '__main__': main()
