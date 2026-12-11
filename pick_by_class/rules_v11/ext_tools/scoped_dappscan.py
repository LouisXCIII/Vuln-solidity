r"""scoped_dappscan.py - G58. DAppSCAN gold for a class exists only where the audit reported that class.

Measured for UnusedReturn: the status tier scored 28/47 in audits that annotated SWC-104 anywhere and
0/167 in the 73 audits that never did. So a DAppSCAN "FP" in an audit that never reports class C says
nothing about C. Rule fixed BEFORE looking at other classes: on DAppSCAN, a function counts for class C
only if its audit (directory under DAppSCAN-source/contracts/) has a gold C annotation on ANOTHER
function (leave-one-out, so a positive cannot put its own audit in scope). Prevalence in that scope is
printed, so precision can be read as lift.
"""
import sys, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from consensus_tier import load, wil, STRONG, POOL, CL


def audit(p):
    parts = p.split('/'); i = parts.index('contracts') if 'contracts' in parts else 0
    return parts[i + 1] if i + 1 < len(parts) else p


def main():
    IO = sys.argv[1]
    R = load(IO + '/v22_dappscan/ext_lf_spec.jsonl.gz'); S = load(IO + '/sl_dappscan/slither_lf.jsonl.gz')
    gold = collections.defaultdict(collections.Counter)
    for (p, sp), (g, f, _) in R.items():
        for c in g: gold[audit(p)][c] += 1
    print('%-14s %-22s %-28s %-30s' % ('class', 'scope fns / pos / prev', 'rules (OR)', 'rules AND Slither'))
    for c in CL:
        keys = [k for k in R if k in S and S[k][2] and gold[audit(k[0])][c] - (c in R[k][0]) > 0]
        pos = sum(c in R[k][0] for k in keys)
        if not pos: continue
        cells = []
        for need in (0, 1):
            tp = fp = 0
            for k in keys:
                if not any(f.partition('/')[0] in POOL.get(c, {c}) for f in R[k][1]): continue
                if need and not ({f.partition('/')[2] for f in S[k][1] if f.partition('/')[0] in POOL.get(c, {c})} & STRONG['slither'].get(c, set())):
                    continue
                g = c in R[k][0]; tp += g; fp += not g
            P = tp / max(1, tp + fp)
            cells.append('P%.3f lcb%.2f R%.2f n%d lift%.0f' % (P, wil(tp, tp + fp), tp / pos, tp + fp, P / (pos / len(keys))))
        print('%-14s %6d / %3d / %.3f   %-30s %-30s' % (c, len(keys), pos, pos / len(keys), cells[0], cells[1]))


if __name__ == '__main__':
    main()
