"""detector_v2 = detector_v1 (all 15 frozen files unchanged) with three things taken away. It never adds an alert, so v2's alerts are a subset of v1's.

  own token       a dropped `transfer` / `transferFrom` on the contract's own token: the callee is this very contract
  same token      a swap whose path starts and ends with the same token: no market to move
  TOD_V15_SWAP_ROLE is silent: with the one-time run of v1 it stands at 95 right, 3 wrong (96.9 %), under the 98 % of the selection rule in shapes.py

The reasons come from the four unconfirmed alerts of v1's one-time run (detector_v1/RESULT_final_2026-12-24.md). Off by default (DETECTOR_V2).
  SOLC_DIR=DIR python3 -I detector2.py FILES.txt OUT.jsonl [--jobs 4]
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(P, 'detector_v1'))
import detector as V1  # noqa: E402

V1.shapes.ALERT.pop('TOD_V15_SWAP_ROLE', None)
_scan1 = V1.scan
_CAST = r'(?:\w+\s*\(\s*)*(?:address\s*\(\s*this\s*\)|this\b)[\s)]*;'         # IERC20(address(this)); payable(this); this;
_CALL = re.compile(r'([\w.]+|\w+(?:\s*\(\s*\w+)*\s*\(\s*this[\s)]*)\s*\.\s*(?:transfer|transferFrom)\s*\(')
_SLOT = r'\b(\w+)\s*\[\s*(\d+)\s*\]\s*=\s*([^;]+);'


def own_token(joined, alert):
    """The ERC20 call at the alerted line goes to the contract itself, directly or through a name set to address(this)."""
    code = V1._COMMENT.sub(lambda m: re.sub(r'[^\n]', ' ', m[0]), joined).split('\n')
    m = _CALL.search('\n'.join(code[alert['line'] - 1:alert['line'] + 3]))
    if not m: return False
    if re.search(r'\bthis\b', m[1]): return True
    name = re.escape(m[1].split('.')[-1]); here = V1._COMMENT.sub(' ', alert['src'])
    where = here if re.search(r'[\w\]]\s+%s\s*[=;,)]' % name, here) else '\n'.join(code)     # declared in the function, else a state variable
    return bool(re.search(r'\b%s\s*=\s*%s' % (name, _CAST), where))


def same_token(alert):
    """Every path built in the function starts and ends with the same expression."""
    paths = {}
    for name, i, value in re.findall(_SLOT, V1._COMMENT.sub(' ', alert['src'])):
        paths.setdefault(name, {})[int(i)] = re.sub(r'\s|\baddress\(|\bpayable\(|\(|\)', '', value)
    ends = [(p[0], p[max(p)]) for p in paths.values() if 0 in p and max(p) > 0]
    return bool(ends) and all(a == b for a, b in ends)


def scan(source):
    r = _scan1(source); keep = []
    joined = V1.flat(source) if r['alerts'] else ''
    for a in r['alerts']:
        why = None
        if a['group'] == 'erc20_return' and own_token(joined, a): why = 'own token'
        elif a['group'] == 'slippage' and same_token(a): why = 'same token at both ends of the path'
        if why: r['dropped'].append(dict(a, why=why))
        else: keep.append(a)
    r['alerts'] = keep
    return r


V1.scan = scan                                                             # so that V1's command line and its worker use this version


def enabled(): return os.environ.get('DETECTOR_V2', '0') == '1'


def detect(source, on=None): return scan(source)['alerts'] if (enabled() if on is None else on) else []


FILES = V1.FILES + ('detector_v2/detector2.py',)


def fingerprint(): return {f: hashlib.sha256(open(os.path.join(P, f), 'rb').read()).hexdigest() for f in FILES}


def frozen():
    want = json.load(open(os.path.join(HERE, 'FROZEN.json')))['sha256']; have = fingerprint()
    return sorted(f for f in set(want) | set(have) if want.get(f) != have.get(f))


if __name__ == '__main__': V1.main()
