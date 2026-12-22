"""int_exec.py (2026-12-22) - does the overflow behind an INT_V14 alert happen when the function is run?

The runtime code of the contract runs in the small interpreter of exec_check_v1 with the arguments that the solver found. The caller is
an address that appears nowhere in storage. Storage starts unknown: every slot gets an ordinary value (0, 1, small, 10**18, 2**127, a
flag, an address that is not the caller) drawn at random, a new draw for each of TRIES runs; no branch is ever forced.
  CONFIRMED   in one run the alerted operation wrapped and the call finished without reverting, with a storage write or a payment
  NOT_SEEN    no draw did that; proves nothing
Calls to other contracts succeed and answer 1; that is an assumption, not a result.
"""
import json, os, random, re, sys
sys.path.insert(0, os.environ.get('FORCED_EVM', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'exec_check_v1')))
import forced_evm as E
from eth_abi import encode

TRIES, STEPS = 600, 30000
OPS = {'+': 0x01, '*': 0x02, '-': 0x03}


class World:
    default = 0
    def __init__(self, bal): self.bal = bal
    def copy(self): return self
    def ether(self, who): return self.bal
    def call(self, pc, to, v, data): return True, (1).to_bytes(32, 'big'), ('call', to, v, data)


class Lazy(dict):
    """Storage whose unread slots are drawn on first use."""
    def __init__(self, rnd):
        super().__init__(); self.rnd = rnd
        self.w = [rnd.random() ** 2 for _ in range(8)]
    def get(self, k, default=0):
        if k not in self:
            r = self.rnd
            self[k] = r.choices([0, 1, r.randrange(2, 60), 10 ** 18, 1 << 127, 0xAA << 100, 1 << 160 | 0xAA << 100, r.choice([1 << 8, 257, 10 ** 15, 1_600_000_000])], self.w)[0]
        return dict.__getitem__(self, k)
    def copy(self): raise NotImplementedError


def argument(t, comps, name, model, rnd):
    m = re.match(r'(.*)\[(\d*)\]$', t)
    if m:
        n = int(m[2] or model.get('P:%s.length' % name, 2))
        n = min(n, 4)
        return [argument(m[1], comps, '%s[%d]' % (name, i), model, rnd) for i in range(n)]
    v = int(model.get('P:' + name, 0))
    if t == 'address':
        return '0x%040x' % ((v if v > 1000 else rnd.choice([0xB0B << 100, 0xA11CE << 100, E.CALLER])) & E.ADDR)
    if t == 'bool':
        return model.get('P:' + name) == 'True'
    if t.startswith('uint'):
        return v % (1 << int(t[4:] or 256))
    if t.startswith('int'):
        return v % (1 << int(t[3:] or 256) - 1)
    if t == 'bytes':
        return b''
    if t == 'string':
        return 'x'
    if t.startswith('bytes'):
        return b'\1' * int(t[5:])
    if t == 'tuple':
        return tuple(argument(c['type'], c.get('components'), name + '.' + c['name'], model, rnd) for c in comps)
    raise ValueError(t)


def typ(p):
    return '(' + ','.join(map(typ, p['components'])) + ')' + p['type'][5:] if p['type'].startswith('tuple') else p['type']


def run(code, sites, data, value, rnd, op):
    st = E.State(World(rnd.choice([0, 10 ** 18, 10 ** 21])))
    st.storage = Lazy(rnd)
    ins, _ = E.decode(code)
    wrapped = False
    try:
        while True:
            got = E._exec(st, code, data, value, sites, STEPS)
            if got[0] == 'stop':
                pc = st.pc; a, b = st.stack.pop(), st.stack.pop()
                r = a + b if op == 0x01 else a * b if op == 0x02 else a - b
                wrapped |= not 0 <= r <= E.MASK
                st.stack.append(r & E.MASK); st.pc = ins[pc][2]; st.steps += 1
            elif got[0] == 'end':
                return wrapped and any(e[0] in ('sstore', 'call') for e in st.effects)
            else:
                E._branch(st, code, got[1], got[2])
    except E.Fail:
        return False


def confirm(hit, art):
    """hit: a finding with 'nsrc' (source range of the operation), 'op', 'ev.model'; art: {abi, code, map, ids}."""
    code = bytes.fromhex(re.sub(r'__.{38}', '00' * 20, art['code']))
    ins, idx = E.decode(code)
    ent, cur = [], ['', '', '', '']
    for x in art['map'].split(';'):
        for i, v in enumerate(x.split(':')[:4]):
            if v: cur[i] = v
        ent.append(cur[0] + ':' + cur[1])
    op = OPS.get(hit['op'])
    want = ':'.join(hit['nsrc'].split(':')[:2])
    sites = frozenset(pc for pc, (o, _, _) in ins.items() if o == op and idx[pc] < len(ent) and ent[idx[pc]] == want)
    if not sites:
        return 'NO_SITE'
    rnd = random.Random(7)
    for a in art['abi']:
        if a.get('type') != 'function' or a['name'] != hit['function']:
            continue
        sel = art['ids'].get(a['name'] + '(' + ','.join(map(typ, a['inputs'])) + ')')
        if not sel or len(a['inputs']) != hit['nparams']:
            continue
        pay = a.get('payable') or a.get('stateMutability') == 'payable'
        for t in range(TRIES):
            model = hit['ev']['model']
            args = [argument(p['type'], p.get('components'), p['name'] or 'arg%d' % i, model, rnd) for i, p in enumerate(a['inputs'])]
            data = bytes.fromhex(sel) + encode([typ(p) for p in a['inputs']], args)
            if run(code, sites, data, rnd.choice([0, 1, 10 ** 18, int(model.get('V:value', 0))]) if pay else 0, rnd, op):
                return 'CONFIRMED'
    return 'NOT_SEEN'
