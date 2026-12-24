"""SOLC_DIR=DIR python3 -I test_detector2.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detector2 as D
sys.path.insert(0, os.path.join(D.P, 'detector_v1'))
import test_detector as T1

OWN = 'mapping(address => uint) b; function transfer(address to, uint v) public returns (bool) { b[msg.sender] -= v; b[to] += v; return true; } '
SAME = T1.SWAP.replace('p[1] = b', 'p[1] = address(a)')
CASES = [
    ('own token through a local name', OWN + 'function f(uint v) external { T t = T(address(this)); t.transfer(msg.sender, v); }', set()),
    ('own token, state variable', OWN + 'T t = T(address(this)); function f(uint v) external { t.transfer(msg.sender, v); }', set()),
    ('own token, direct', OWN + 'function f(uint v) external { T(address(this)).transfer(msg.sender, v); }', set()),
    ('another token beside the own one', OWN + 'T u; function f(uint v) external { T t = T(address(this)); t.balanceOf(msg.sender); u.transfer(msg.sender, v); }', {'RET_V13_ERC20_BARE'}),
    ('a parameter with the name of an own-token variable elsewhere', 'T s = T(address(this)); function f(T t, uint v) external { t.transfer(msg.sender, v); } function g() external view returns (uint) { T t = T(address(this)); return t.balanceOf(msg.sender); }', {'RET_V13_ERC20_BARE'}),
    ('swap of a token for itself', SAME % ('', '', '0'), set()),
    ('swap with minimum 0', T1.SWAP % ('', '', '0'), {'TOD_V15_SWAP_ZERO'}),
    ('the same for the owner: silent in v2', T1.OWNED + T1.SWAP % ('', 'o', '0'), set()),
]


def main():
    bad = 0
    for name, body, pids in CASES + [c[:3] for c in T1.CASES if 'TOD_V15_SWAP_ROLE' not in c[2]]:
        r = D.scan(T1.HEAD + 'contract C { %s }' % body); got = {x['pid'] for x in r['alerts']}
        ok = r['status'] == 'ok' and not r['errors'] and got == pids; bad += not ok
        print('ok  ' if ok else 'FAIL', name, sorted(got), '' if ok else (r['status'], r['errors'], r['dropped']))
    src = T1.HEAD + 'contract C { %s }' % T1.CASES[0][1]
    for name, ok in (('off by default', 'DETECTOR_V2' in os.environ or D.detect(src) == []), ('on when asked', len(D.detect(src, on=True)) == 1), ('the 15 files of v1 are as frozen', D.V1.frozen() == []),
                     ('same files as FROZEN.json', not os.path.exists(os.path.join(D.HERE, 'FROZEN.json')) or D.frozen() == [])):
        bad += not ok; print('ok  ' if ok else 'FAIL', name)
    print('%d failed' % bad); return bad


if __name__ == '__main__': sys.exit(1 if main() else 0)
