r"""token_trust.py - G58. Is an unchecked success value a BUG? Same context test as G55's callee_trust.

An ERC20 `transfer`/`transferFrom` whose bool is discarded is harmful only if the token can return
false WITHOUT reverting. Whether a given token does is not in the source; what IS in the source is who
chooses the token:
  arbitrary   the receiver is a parameter, an element of a parameter array, or a cast of one
              (IERC20(_token).transfer, tokens[i].transfer, _token.transferFrom) - the caller can pass a
              token that returns false, and the function proceeds as if paid
  configured  the receiver is a state variable or a getter (rewardToken, usdt, fei()) - fixed by deployment;
              harmful only if that specific token returns false
For a low-level `.call` / `.send` whose result is discarded there is no token: the call fails silently
on ANY callee, so it is classed `lowlevel` on its own.

Prints, per benchmark, the gold rate of the UnusedReturn status tier in each group. Counts only; no
source is printed (SmartBugs and Salzano are numbers-only check sets).
"""
import sys, re, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from consensus_tier import load, wil

STATUS = {'SLITHER_unchecked-transfer', 'SLITHER_unchecked-lowlevel', 'SLITHER_unchecked-send'}
STMT_TF = re.compile(r'(?:^|[;{}]\s*)([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*(transfer|transferFrom)\s*\(', re.M)
STMT_LL = re.compile(r'(?:^|[;{}]\s*)[A-Za-z_][\w\.\[\]\(\)]*?\s*\.\s*(?:call|send)\b', re.M)


def params(src):
    m = re.search(r'\bfunction\b[^(]*\(([^)]*)\)', src)
    out = set()
    if m:
        for p in m.group(1).split(','):
            t = re.findall(r'[A-Za-z_]\w*', p)
            if t: out.add(t[-1])
    return out


def klass(src):
    src = re.sub(r'//[^\n]*', '', src)
    ps = params(src)
    body = src[src.find('{') + 1:] if '{' in src else src
    kinds = set()
    for m in STMT_TF.finditer(body):
        recv = m.group(1)
        if m.group(2) == 'transfer' and re.search(r'payable\s*\(|msg\s*\.\s*sender$|^_?owner$', recv):
            continue                                    # ETH transfer, reverts
        names = set(re.findall(r'[A-Za-z_]\w*', recv))
        kinds.add('arbitrary' if names & ps else 'configured')
    if STMT_LL.search(body):
        kinds.add('lowlevel')
    for k in ('arbitrary', 'lowlevel', 'configured'):
        if k in kinds: return k
    return 'unresolved'


def main():
    IO = sys.argv[1]
    roots = {'dappscan': '/home/user/inpluslab/dappscan/', 'salzano': '/home/user/fsalzano/salzano/',
             'smartbugs': '/home/user/smartbugs/smartbugs-curated/'}
    for b, root in roots.items():
        R = load('%s/v22_%s/ext_lf_spec.jsonl.gz' % (IO, b)); S = load('%s/sl_%s/slither_lf.jsonl.gz' % (IO, b))
        cnt = collections.Counter(); src = {}
        for k, (g, f, _) in R.items():
            if k not in S or not S[k][2] or not any(x.startswith('UnusedReturn/') for x in f): continue
            if not {x.split('/')[1] for x in S[k][1] if x.startswith('UnusedReturn/')} & STATUS: continue
            p, (s, t) = k
            try:
                L = src.setdefault(p, open(root + p, encoding='utf-8', errors='replace').read().split('\n'))
            except OSError:
                cnt[('missing', 'UnusedReturn' in g)] += 1; continue
            cnt[(klass('\n'.join(L[s - 1:t])), 'UnusedReturn' in g)] += 1
        row = []
        for kd in ('arbitrary', 'lowlevel', 'configured', 'unresolved', 'missing'):
            tp, fp = cnt[(kd, True)], cnt[(kd, False)]
            if tp + fp: row.append('%s %d/%d P%.3f lcb%.2f' % (kd, tp, tp + fp, tp / (tp + fp), wil(tp, tp + fp)))
        print('%-9s %s' % (b, ' | '.join(row)))


if __name__ == '__main__':
    main()
