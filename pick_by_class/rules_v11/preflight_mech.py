"""preflight_mech.py - the check to run BEFORE writing a rule: can a new anchor add recall at all?

Earned the hard way. Three times this session a mechanically correct rule turned out worthless as an anchor:
TOD_V12_APPROVE (lift 2.2), REE_V11_RO_VIEW (lift 1.1), and int_v12's four rules (+0 cases on both held-out
splits). The cause was the same each time: the functions carrying the mechanism ALREADY had an anchor of their
class, so the new rule added a pattern id, not recall.

A new anchor can only add L1 on functions that currently have NO anchor of their class - the `no_anchor` rows of
miss_registry. So:

  CEILING for any new rule of class C  =  number of no_anchor misses of C

and the useful question is which mechanisms those functions actually contain. This script answers both, per class
and per benchmark, and prints a worked example or two per cell so the mechanism can be checked by eye.

Usage: python3 -I pick_by_class/rules_v11/preflight_mech.py <miss_registry.tsv.gz> <bench> [--show 2]
"""
import os, sys, re, gzip, collections, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
sys.path.insert(0, C.D)
from label_unified_v9 import blank_comments_keep_bytes as CLEAN

# Mechanism probes. Each is a shape a rule could key on; several are rules that already exist, kept so the
# "already covered" case is visible rather than assumed.
PROBES = {
    'div_by_name':      re.compile(r'(?<![/*\s])\s*/\s*(?!/|\*)\s*[A-Za-z_][\w.\[\]]*'),
    'div_before_mul':   re.compile(r'/\s*[\w.\[\]()\s]{1,60}?\)\s*\*(?!\*)|/\s*[\w.\[\]]{1,40}\s*\*(?!\*)'),
    'narrow_cast':      re.compile(r'(?<![\w.])u?int(?:8|16|32|64|96|128|160|192|224|248)\s*\('),
    'sign_cast':        re.compile(r'(?<![\w.])int(?:256)?\s*\(\s*(?!-)[A-Za-z_]|(?<![\w.])uint(?:256)?\s*\(\s*int'),
    'ext_call_typed':   re.compile(r'(?<![\w.])[A-Za-z_]\w*(?:\s*\.\s*\w+)*\s*\.\s*[a-z]\w*\s*\('),
    'lowlevel_call':    re.compile(r'\.\s*(?:call|delegatecall|staticcall|send)\s*[\({]'),
    'state_write':      re.compile(r'(?<![\w.])[A-Za-z_]\w*\s*(?:\.\s*\w+|\[[^\]\n]{0,80}\])[\w.\[\]]*\s*(?:=(?!=)|\+=|-=)'),
    'loop':             re.compile(r'\b(?:for|while)\s*\('),
    'block_time':       re.compile(r'\bblock\s*\.\s*(?:timestamp|number)\b|\bnow\b'),
    'approval_write':   re.compile(r'\b_?(?:allowance\w*|allowed\w*|approval\w*)\s*\[[^\]\n]+\]\s*\[[^\]\n]+\]\s*=|\b_approve\s*\('),
    'outflow':          re.compile(r'\.\s*(?:transfer|safeTransfer|sendValue)\s*\(|\bselfdestruct\s*\('),
    'guard_modifier':   re.compile(r'\b(?:only[A-Z]\w*|auth\w*|nonReentrant)\b'),
    'unchecked_block':  re.compile(r'\bunchecked\s*\{'),
    'assembly':         re.compile(r'\bassembly\s*\{'),
    'try_catch':        re.compile(r'\btry\b[^;{]{0,80}\bcatch\b'),
    'no_shape_probed':  None,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('registry'); ap.add_argument('bench'); ap.add_argument('--show', type=int, default=2)
    a = ap.parse_args()

    rows = []
    with gzip.open(a.registry, 'rt') as f:
        head = f.readline().rstrip('\n').split('\t')
        for ln in f:
            d = dict(zip(head, ln.rstrip('\n').split('\t')))
            if d.get('kind') == 'no_anchor':
                rows.append(d)

    src = {}

    def body(d):
        p = d['path']
        if p not in src:
            try:
                src[p] = CLEAN(open(os.path.join(a.bench, p), encoding='utf-8', errors='replace').read()).split('\n')
            except Exception:
                src[p] = None
        L = src[p]
        if not L:
            return None
        s, t = (int(x) for x in d['span'].split('-'))
        return '\n'.join(L[s - 1:t])

    per = collections.defaultdict(collections.Counter)
    ceil = collections.Counter()
    ex = collections.defaultdict(list)
    for d in rows:
        b = body(d)
        if b is None:
            continue
        c = d['class']
        ceil[c] += 1
        any_hit = False
        for name, rx in PROBES.items():
            if rx is None:
                continue
            if rx.search(b):
                per[c][name] += 1
                any_hit = True
                if len(ex[(c, name)]) < a.show:
                    ex[(c, name)].append('%s::%s L%s' % (d['path'].split('/')[-1], d['function'], d['span']))
        if not any_hit:
            per[c]['no_shape_probed'] += 1

    names = [k for k in PROBES if k != 'no_shape_probed']
    print('CEILING = so ham no_anchor; mot luat anchor moi KHONG the vuot qua con so nay')
    print()
    print('%-15s %8s   %s' % ('class', 'ceiling', 'co che co mat trong nhung ham do (so ham)'))
    for c in sorted(ceil, key=lambda k: -ceil[k]):
        top = ', '.join('%s=%d' % (n, per[c][n]) for n in names if per[c][n])[:150]
        print('%-15s %8d   %s' % (c, ceil[c], top or '(khong co che nao duoc do)'))
    print()
    print('vi du, de kiem bang mat:')
    for c in sorted(ceil, key=lambda k: -ceil[k])[:4]:
        for n in names:
            if per[c][n] and ex[(c, n)]:
                print('  %-14s %-16s %s' % (c, n, '; '.join(ex[(c, n)])))
                break


if __name__ == '__main__':
    main()
