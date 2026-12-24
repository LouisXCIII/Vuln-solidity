"""Plain ABI values for one call (same choices as rules_v14_ctu_ac/exec_confirm.py)."""
import re

MARK = bytes.fromhex('5ca1ab1e') + b'\x11' * 32


def canonical(t):
    m = re.match(r'tuple(.*)$', t['type'])
    return '(%s)%s' % (','.join(canonical(c) for c in t['components']), m[1]) if m else t['type']


def value(t, addrs, target, number):
    """One argument of ABI type t. Addresses are taken in order from addrs (or are the target)."""
    if t['type'].endswith(']'):
        size = re.search(r'\[(\d*)\]$', t['type'])[1]
        return [value(dict(t, type=re.sub(r'\[\d*\]$', '', t['type'])), addrs, target, number) for _ in range(int(size or 1))]
    k = t['type']
    if k == 'tuple': return tuple(value(c, addrs, target, number) for c in t['components'])
    if k == 'address': return target or next(addrs)
    if k.startswith(('uint', 'int')): return min(number, 1 if re.search(r'int8$', k) else number)
    if k == 'bool': return True
    if k == 'bytes': return MARK
    if k == 'string': return 'mark'
    if k.startswith('bytes'): return (MARK * 2)[:int(k[5:])]
    raise ValueError(k)
