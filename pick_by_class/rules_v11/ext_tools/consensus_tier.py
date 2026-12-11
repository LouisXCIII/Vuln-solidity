r"""consensus_tier.py - the high-confidence label tier: the project's rules AND k independent analysers
agree on a class for a function. Measured per class, per benchmark, with Wilson 95% lower bounds.

WHY. G55: rule-level precision fixes plateau because the rules see structure and not context; every large
replicated gain came from an independent analyser agreeing. This turns that into a labelling tier for
training - fewer labels, cleaner ones - instead of OR over the rules.

WHICH DETECTORS COUNT is declared here, in advance, from each tool's OWN definitions and severity
ratings, never from the results: a detector counts for a class only if its documented mechanism is that
class and the tool does not itself call it benign/informational. Changing this list after looking at
the numbers would be tuning on the answer.

Only functions in files that EVERY tool in the set analysed are counted.
"""
import sys, json, gzip, math, argparse, collections

STRONG = {   # tool -> class -> detector ids (the part after '<Class>/' in a fired entry)
    'slither': {
        'Reentrancy':    {'SLITHER_reentrancy-eth', 'SLITHER_reentrancy-no-eth', 'SLITHER_reentrancy-balance'},
        # SWC-104 / the project's UnusedReturn (PLAN_DATASET: "ERC20 transfer bo qua gia tri tra ve") is an
        # unchecked SUCCESS STATUS. Slither documents unchecked-transfer/-lowlevel/-send as exactly that, and
        # unused-return as ANY ignored return value (amountsOut of a swap, a queued tx hash, ...). G57: read
        # all 101 DAppSCAN tier rows where only unused-return fired - ~54 ignore an amount, not a status; on
        # the two unread benchmarks that branch scored 0 TP (Salzano 46 FP, SmartBugs 0 rows).
        'UnusedReturn':  {'SLITHER_unchecked-transfer', 'SLITHER_unchecked-lowlevel', 'SLITHER_unchecked-send'},
        'AccessControl': {'SLITHER_suicidal', 'SLITHER_arbitrary-send-eth', 'SLITHER_arbitrary-send-erc20',
                          'SLITHER_arbitrary-send-erc20-permit', 'SLITHER_unprotected-upgrade',
                          'SLITHER_tx-origin', 'SLITHER_protected-vars', 'SLITHER_controlled-array-length'},
        'Timestamp':     {'SLITHER_timestamp', 'SLITHER_weak-prng'},
        'DoSGas':        {'SLITHER_calls-loop', 'SLITHER_costly-loop', 'SLITHER_msg-value-loop'},
        'DoS':           {'SLITHER_locked-ether', 'SLITHER_incorrect-equality'},
        'CallToUnknown': {'SLITHER_controlled-delegatecall', 'SLITHER_delegatecall-loop'},
    },
    'aderyn': {
        'Reentrancy':    {'ADERYN_reentrancy-state-change'},
        'UnusedReturn':  {'ADERYN_unchecked-low-level-call', 'ADERYN_unchecked-return', 'ADERYN_unchecked-send'},
        'AccessControl': {'ADERYN_arbitrary-transfer-from', 'ADERYN_eth-send-unchecked-address',
                          'ADERYN_selfdestruct', 'ADERYN_tx-origin-used-for-auth', 'ADERYN_unprotected-initializer'},
        'Timestamp':     {'ADERYN_weak-randomness'},
        'DoSGas':        {'ADERYN_costly-loop', 'ADERYN_msg-value-in-loop'},
        'DoS':           {'ADERYN_contract-locks-ether', 'ADERYN_strict-equality-contract-balance',
                          'ADERYN_require-revert-in-loop', 'ADERYN_return-bomb'},
        'CallToUnknown': {'ADERYN_delegate-call-unchecked-address', 'ADERYN_delegatecall-in-loop'},
        'IntegerOU':     {'ADERYN_unsafe-casting'},
        'TOD':           {'ADERYN_block-timestamp-deadline'},
    },
    'mythril': {
        'IntegerOU': {'MYTH_SWC101'}, 'Reentrancy': {'MYTH_SWC107'}, 'UnusedReturn': {'MYTH_SWC104'},
        'AccessControl': {'MYTH_SWC105', 'MYTH_SWC106', 'MYTH_SWC115', 'MYTH_SWC124'},
        'Timestamp': {'MYTH_SWC116', 'MYTH_SWC120'}, 'CallToUnknown': {'MYTH_SWC112'},
        'DoS': {'MYTH_SWC113'}, 'TOD': {'MYTH_SWC114'},
    },
    # P5 = Foundry dynamic PoC (sigmine/p5_foundry, repo solidity-vuln-pipeline). A `confirmed` verdict DEMONSTRATES the
    # class in an EVM sandbox (differential/profit witness) and is false-positive-free by construction, so a single P5 vote is
    # the strongest independent evidence here - esp. for the economic/stateful classes static tools stay weak on. The LF file is
    # produced by sigmine/p5_foundry/p5_lf.py from verify.py's results; pass it as `--tool p5=<p5_lf.jsonl.gz>`.
    'p5': {
        'Reentrancy': {'P5_Reentrancy'}, 'AccessControl': {'P5_AccessControl'}, 'CallToUnknown': {'P5_CallToUnknown'},
        'UnusedReturn': {'P5_UnusedReturn'}, 'TOD': {'P5_TOD'}, 'IntegerOU': {'P5_IntegerOU'},
        'DoS': {'P5_DoS'}, 'DoSGas': {'P5_DoSGas'}, 'Timestamp': {'P5_Timestamp'},
    },
}
POOL = {'DoS': {'DoS', 'DoSGas'}}
CL = ['IntegerOU', 'AccessControl', 'Reentrancy', 'UnusedReturn', 'Timestamp', 'DoSGas', 'TOD', 'DoS', 'CallToUnknown']


def wil(k, n):
    if not n:
        return 0.0
    z = 1.96; p = k / n
    return max(0.0, (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n))


def load(p):
    d = {}
    for l in gzip.open(p, 'rt'):
        r = json.loads(l)
        d[(r['path'], tuple(r['span']))] = (set(r.get('gold') or []), set(r['fired']), r.get('analysed', True))
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rules', required=True)
    ap.add_argument('--tool', action='append', default=[], help='name=path; name in slither|aderyn|mythril')
    ap.add_argument('--json', default=None)
    a = ap.parse_args()
    R = load(a.rules)
    T = {}
    for s in a.tool:
        n, _, p = s.partition('=')
        T[n] = load(p)
    keys = [k for k in R if all(k in t and t[k][2] for t in T.values())]
    out = {}
    print('functions every tool analysed: %d of %d   tools: %s' % (len(keys), len(R), ', '.join(T) or '-'))
    print('%-14s %4s  %-26s %-26s %-26s' % ('class', 'pos', 'rules (OR)', 'rules AND >=1 tool', 'rules AND >=2 tools'))
    for c in CL:
        pos = sum(1 for k in keys if c in R[k][0])
        if not pos:
            continue
        cells = []; row = {}
        for need in (0, 1, 2):
            tp = fp = 0
            for k in keys:
                g = c in R[k][0]
                rules = any(f.partition('/')[0] in POOL.get(c, {c}) for f in R[k][1])
                if not rules:
                    continue
                votes = sum(1 for n, t in T.items()
                            if {f.partition('/')[2] for f in t[k][1] if f.partition('/')[0] in POOL.get(c, {c})}
                            & STRONG.get(n, {}).get(c, set()))
                if votes >= need:
                    tp += g; fp += not g
            P = tp / (tp + fp) if tp + fp else 0.0
            cells.append('P%.3f lcb%.2f R%.2f n%d' % (P, wil(tp, tp + fp), tp / pos, tp + fp))
            row[need] = dict(tp=tp, fp=fp, pos=pos)
        out[c] = row
        print('%-14s %4d  %s' % (c, pos, '  '.join('%-26s' % x for x in cells)))
    if a.json:
        json.dump(out, open(a.json, 'w'), indent=1)


if __name__ == '__main__':
    main()
