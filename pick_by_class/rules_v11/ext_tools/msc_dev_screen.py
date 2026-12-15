"""msc_dev_screen.py - G97. DEV screen of the data-flow detectors on audit-found functions (msc, NOT deduplicated against the
protected sets yet - dev only, never a gate or holdout).

msc gives lone functions. Snippet mode: wrap the function in `contract __M { .. }` and declare as STATE every identifier the
function uses that is not a parameter, a local, a called name, a builtin, a type-like name (capitalised) or a member name.
Per detector: firings on vulnerable functions of its own class (DHL_RX hint on the finding title) vs on the 'verified'
functions (the allowed negative kind) -> fire rates, lift, and a point precision at the dev set's own class balance.
"""
import csv, json, math, re, sys, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity')
from ctx_interproc_acc import Project, _walk, get_type, _name, _expr_of_call, _function_info
from acc_interproc_anchor import vuln_type, KEEP
from label_unified_v9 import blank_comments_keep_bytes as B
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/ext_datasets_v1')
from msc_decode import decode, kind
csv.field_size_limit(10**9)
D = '/home/user/datasets_ext/msc_vuln_functions/'
H = {json.loads(l)['id']: json.loads(l) for l in open('/home/user/Vuln-solidity/pick_by_class/ext_datasets_v1/dedup_handoff.jsonl')}
CLS = {'WeakAccessMod': 'AccessControl', 'CallToUnknown': 'CallToUnknown', 'Reentrancy': 'Reentrancy', 'TransactionOrderDependence': 'TOD'}
BUILTIN = {'msg', 'block', 'tx', 'this', 'super', 'abi', 'now', 'address', 'payable', 'type', 'keccak256', 'require', 'assert', 'revert',
           'true', 'false', 'blockhash', 'gasleft', 'ecrecover', 'sha256', 'selfdestruct'}


def analyse(code):
    src = 'pragma solidity ^0.8.0;\ncontract __M {\n' + code + '\n}\n'
    P = Project([('m.sol', src)])
    if not P.contracts:
        return None
    fn = next((m for _c, m in P.members('__M', 'FunctionDefinition')), None)
    if fn is None:
        return None
    fi = _function_info(fn)
    params = {p for p, _t in fi['params'] if p}
    locals_ = {_name(x) for x in _walk(fi['body']) if get_type(x) == 'VariableDeclaration'}
    called = {_name(_expr_of_call(x)) for x in _walk(fi['body']) if get_type(x) == 'FunctionCall' and get_type(_expr_of_call(x)) == 'Identifier'}
    ids = {_name(x) for x in _walk(fi['body']) if get_type(x) == 'Identifier'}
    P.assumed_state = frozenset(i for i in ids if i and i not in params | locals_ | called | BUILTIN and not i[:1].isupper())
    return {p for (_pa, _l), d in P.analyse().items() for p in d if p in KEEP}


import acc_v11, acc_v12, ree_v11, ree_v12, ret_v12, gas_v12, int_v13, tod_v14
BODY = [(acc_v11, 'AccessControl'), (acc_v12, 'AccessControl'), (ree_v11, 'Reentrancy'), (ree_v12, 'Reentrancy'), (ret_v12, 'UnusedReturn'),
        (gas_v12, 'DoSGas'), (int_v13, 'IntegerOU'), (tod_v14, 'TOD')]


def body_classes(code):
    out = set(); b = B(code)
    for m, c in BODY:
        try:
            hits = m.anchors(b, b) if getattr(m, 'NEEDS_SOURCE', False) else m.anchors(b)
        except Exception:
            hits = []
        if hits:
            out.add(c)
    return out


def wil(k, n, z=1.96):
    if not n: return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); s = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - s) / d, 3), round((c + s) / d, 3))


def main():
    seen = set(); vul = collections.defaultdict(list); ver = []; unparsed = 0
    for side, f in (('vulnerable', 'db-vulnerable.csv'), ('verified', 'db-verified.csv')):
        for i, r in enumerate(csv.DictReader(open(D + f, encoding='utf-8', errors='replace'))):
            h = H['msc:%s:%d' % (side, i)]
            if h['exact_hash'] in seen or h['n_tokens'] < 15 or h.get('kind') not in ('function', 'modifier'):
                continue
            seen.add(h['exact_hash'])
            res = analyse(B(decode(r['function'])))
            if res is None:
                unparsed += 1; continue
            res = set(res) | {'BODY:' + c for c in body_classes(decode(r['function']))}
            (vul[h['cl10_hint']] if side == 'vulnerable' else ver).append(res)
    print('parsed: vulnerable', {k: len(v) for k, v in vul.items()}, '| verified', len(ver), '| unparsed', unparsed)
    for pid in sorted(KEEP) + ['BODY:' + c for c in ('AccessControl', 'Reentrancy', 'IntegerOU', 'TOD', 'UnusedReturn')]:
        c = pid[5:] if pid.startswith('BODY:') else CLS[vuln_type(pid)]
        own = vul.get(c, []); k = sum(pid in x for x in own); fp = sum(pid in x for x in ver)
        other = sum(pid in x for cc, v in vul.items() if cc != c for x in v); n_other = sum(len(v) for cc, v in vul.items() if cc != c)
        r1 = k / len(own) if own else 0; r0 = fp / len(ver) if ver else 0
        print('%-24s %-13s own-class %2d/%-3d (%.2f %s) | verified %2d/%d (%.3f) | other-class vulnerable %2d/%d | lift %s' % (
            pid, c, k, len(own), r1, wil(k, len(own)), fp, len(ver), r0, other, n_other, ('%.1f' % (r1 / r0)) if r0 else ('inf' if k else '-')))


if __name__ == '__main__':
    main()
