"""Try to refute SAFE labels by running them.  SOLC_DIR=DIR python3 refute.py ROWS.jsonl OUT.jsonl RX_DIR      (RX_DIR: reen_exec.py of PR 21, int_exec.py of PR 26)
IntegerOU: 300 runs with random and extreme arguments on random storage; WRAPPED = a source operation wrapped and the call still finished with a write or a payment.
Reentrancy: every call that hands over control (not 2,300 gas, not a fixed contract) is given to reen_exec; STALE = a second entry passes the same checks.
Storage is invented, so WRAPPED and STALE have to be read. A run that finds nothing proves nothing."""
import collections
import json
import multiprocessing as mp
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__)); BASE = os.path.join(HERE, '..', '..')
sys.path[:0] = [os.path.join(HERE, '..'), os.path.join(BASE, 'exec_check_v1'), sys.argv[3]]
import forced_evm as E
import int_exec as IX
import proofs as P
import reen_exec as RX
import unused_return_exec as X

BIG = [0, 1, 2, 100, 10 ** 18, 10 ** 24, 1 << 127, 1 << 128, 1 << 255, (1 << 256) - 1, (1 << 256) - 10 ** 18]


def value(p, rnd):
    t = p['type']; m = re.match(r'(.*)\[(\d*)\]$', t)
    if m: return [value(dict(p, type=m[1]), rnd) for _ in range(int(m[2] or rnd.randrange(3)))]
    if t == 'tuple': return tuple(value(c, rnd) for c in p['components'])
    if t == 'address': return '0x%040x' % rnd.choice([0xB0B << 100, 0xA11CE << 100, E.CALLER])
    if t == 'bool': return rnd.random() < .5
    if t.startswith('uint'): return rnd.choice(BIG) % (1 << int(t[4:] or 256))
    if t.startswith('int'): return rnd.choice(BIG) % (1 << int(t[3:] or 256) - 1)
    return IX.argument(t, None, '', {}, rnd)


def pcs(built, wanted):
    """pc -> source range, for instructions of the opcodes in wanted {range: opcode}"""
    code = bytes.fromhex(re.sub(r'__.{38}', '00' * 20, built['evm']['deployedBytecode']['object'])); ins, idx = E.decode(code); ent, cur = [], ['', '', '']
    for x in built['evm']['deployedBytecode']['sourceMap'].split(';'):
        for i, v in enumerate(x.split(':')[:3]):
            if v: cur[i] = v
        ent.append(cur[0] + ':' + cur[1])
    return code, {pc: ent[idx[pc]] for pc, (op, _, _) in ins.items() if idx[pc] < len(ent) and wanted.get(ent[idx[pc]]) == op}


def one(r):
    try:
        src = open(r['path'], errors='replace').read()
        if src.count('SPDX-License-Identifier') > 1: src = src.replace('SPDX-License-Identifier', 'SPDX_License_Identifier')
        v = tuple(map(int, r['solc'].split('.'))); out, _ = X._solc(v, src, False)
        if not out: out, _ = X._solc(v, src, True)
        u = P.Unit(out['sources']['a.sol']['ast'], src, v); con = next(c for c in u.cons.values() if c['name'] == r['contract']); l = P.Leaf(u, con); f = next(g for g in l.entries if g['src'] == r['fsrc'])
        built = out['contracts']['a.sol'][r['contract']]; key = lambda n: ':'.join(n['src'].split(':')[:2])
        name = f.get('name') or None; abi = [a for a in built['abi'] if a['type'] == 'function' and a['name'] == name and [t for t in (IX.typ(p) for p in a['inputs'])] and len(a['inputs']) == len(f['parameters']['parameters'])]
        if len(abi) != 1: return dict(res='NOT_RUN', why='entry')
        a = abi[0]; sel = bytes.fromhex(built['evm']['methodIdentifiers'][a['name'] + '(' + ','.join(map(IX.typ, a['inputs'])) + ')']); pay = a.get('payable') or a.get('stateMutability') == 'payable'
        if r['class'] == 'Reentrancy':
            C = [x for x in P.Flow(l, f).ev if x[0] == 'call' and x[1] != '2300' and not (x[2] and x[2] <= {'fixed', 'const'})]
            if not C: return dict(res='NO_OPEN_CALL')
            code, at = pcs(built, {key(x[3]): 0xF1 for x in C})
            if not at: return dict(res='NOT_RUN', why='call not in bytecode')
            res, info = RX.run(code, frozenset(at), lambda n: sel + X.encode(a['inputs'], n, 0xB0), (10 ** 18, 0) if pay else (0,)); return dict(res=res, info=str(info))
        ops = {}
        for g in l.reach(f).values():
            for n in P.walk(g['body']):
                o = n.get('operator') or ''
                if n['nodeType'] in ('BinaryOperation', 'Assignment') and o.rstrip('=') in IX.OPS and o != '==' and P.width(P.ts(n)): ops[key(n)] = IX.OPS[o.rstrip('=')]
        code, at = pcs(built, ops); rnd = random.Random(7); done = 0; sites = frozenset(at)
        if not at: return dict(res='NOT_RUN', why='no operation in bytecode')
        for _ in range(300):
            data = sel + IX.encode([IX.typ(p) for p in a['inputs']], [value(p, rnd) for p in a['inputs']])
            st = E.State(IX.World(rnd.choice([0, 10 ** 18, 10 ** 21]))); st.storage = IX.Lazy(rnd); wrap = None; ins, _ = E.decode(code)
            try:
                while True:
                    got = E._exec(st, code, data, rnd.choice([0, 1, 10 ** 18]) if pay else 0, sites, 30000)
                    if got[0] == 'stop':
                        pc = st.pc; x, y = st.stack.pop(), st.stack.pop(); op = ins[pc][0]; z = x + y if op == 1 else x * y if op == 2 else x - y
                        if not 0 <= z <= E.MASK: wrap = at[pc]
                        st.stack.append(z & E.MASK); st.pc = ins[pc][2]; st.steps += 1
                    elif got[0] == 'end':
                        done += 1
                        if wrap and any(e[0] in ('sstore', 'call') for e in st.effects):
                            s, n = map(int, wrap.split(':')); return dict(res='WRAPPED', op=u.raw[s:s + n].decode('utf-8', 'replace'))
                        break
                    else: E._branch(st, code, got[1], got[2])
            except E.Fail: pass
        return dict(res='NOT_SEEN' if done else 'NEVER_FINISHED', runs=done)
    except Exception as e: return dict(res='NOT_RUN', why=repr(e)[:120])


if __name__ == '__main__':
    X.load_rules(os.path.join(BASE, 'rules_v13')); R = [json.loads(l) for l in open(sys.argv[1])]; n = collections.Counter()
    with mp.Pool(4) as pool, open(sys.argv[2], 'w') as o:
        for r, x in zip(R, pool.imap(one, R, 2)):
            o.write(json.dumps(dict({k: r[k] for k in ('path', 'contract', 'function', 'fsrc', 'class', 'why')}, **x)) + '\n'); n[r['class'], x['res'], x.get('why', '')[:60]] += 1
    for k, v in sorted(n.items()): print(*k, v)
