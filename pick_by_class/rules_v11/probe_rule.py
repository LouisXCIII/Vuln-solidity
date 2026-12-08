"""probe_rule.py - measure a CANDIDATE anchor before writing it into a rule module.

Charter rule 7 says run the ceiling check before writing a rule; this is the step after that: given a
candidate predicate over a function's source, report its recall over the annotated functions of a class
and its false-positive rate over every function carrying no annotation of that class, split dev/hold by
audit directory so the decision is made on dev and the estimate read on hold.

The point is that a candidate costs a minute here instead of a two-hour analyser run, and the dev/hold
split is applied by the harness rather than remembered by hand -- the DoSGas iteration broke the protocol
precisely because the split was applied after the cases had been read.

Usage: python3 -I pick_by_class/rules_v11/probe_rule.py <class> <tag> <bench> <kind> [--salt disc]
Candidates live in CANDIDATES below, keyed by class.
"""
import os, sys, re, json, gzip, hashlib, argparse, collections, importlib.util as _u

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
_sp = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_sp); _sp.loader.exec_module(em)

# ---------------------------------------------------------------- candidate predicates
GUARD = re.compile(r'\bnonReentrant\b|\bnoReentrancy\b|\block\s*\(\s*\)|\bReentrancyGuard\b|'
                   r'\brequire\s*\(\s*!\s*\w*(?:locked|entered|lock)\b', re.I)
BAL_READ = re.compile(r'(\w+)\s*=\s*[^;\n]*?\.\s*balanceOf\s*\(\s*(?:address\s*\(\s*this\s*\)|\w+)\s*\)')
EXT_MUT = re.compile(r'\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer|send|sendETH|sendValue|'
                     r'deposit|withdraw|mint|burn|swap|exchange|executeOrder|call)\s*(?:\{[^}]*\})?\s*\(')
XFER = re.compile(r'\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer)\s*\(|'
                  r'\.\s*call\s*\{\s*value\s*:')
STATE_W = re.compile(r'^\s*(?!(?:u?int\w*|address|bool|bytes\w*|string|mapping)\b)'
                     r'([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\])*\s*(?:=(?!=)|\+=|-=)', re.M)


def _body(fsrc):
    i = fsrc.find('{')
    return fsrc[i + 1:] if i >= 0 else fsrc


def ree_bal_delta(fsrc, **kw):
    """A balance read of a contract's own holdings, an external state-changing call AFTER it, and the
    balance read or a state write after that. This is the balance-before / balance-after shape: the
    function's own accounting is derived from a balance that the external call can move, which is what
    the Reentrancy annotations on ImpossibleWrappedToken.deposit, CCapableErc20.gulp,
    TokensRelayer._relayTokens and YearnV2._deposit all point at."""
    b = _body(fsrc)
    m = BAL_READ.search(b)
    if not m:
        return False
    rest = b[m.end():]
    e = EXT_MUT.search(rest)
    if not e:
        return False
    after = rest[e.end():]
    return bool(re.search(r'\.\s*balanceOf\s*\(', after) or STATE_W.search(after))


def ree_two_xfer(fsrc, **kw):
    """Two or more external value-moving calls in one unguarded function. A hostile or fee-on-transfer
    token re-enters between them (FixedRateSwap._swap, Exchange.convertFundsFromInput)."""
    b = _body(fsrc)
    if GUARD.search(fsrc):
        return False
    return len(XFER.findall(b)) >= 2


def ree_recv_hook(fsrc, **kw):
    """A token-receive hook that writes state. The hook IS the re-entry point: the caller is mid-transfer
    when it runs (SkaleBalances.tokensReceived)."""
    head = fsrc[:fsrc.find('{') + 1] if '{' in fsrc else fsrc
    if not re.search(r'\bfunction\s+(?:tokensReceived|onTokenTransfer|onERC721Received|onERC1155Received|'
                     r'tokensToSend|receiveFlashLoan|uniswapV2Call|uniswapV3SwapCallback)\b', head):
        return False
    return bool(STATE_W.search(_body(fsrc)) or re.search(r'\b\w+\s*\(', _body(fsrc)))


CANDIDATES = {
    'Reentrancy': [('REE_V12_BAL_DELTA', ree_bal_delta),
                   ('REE_V12_TWO_XFER', ree_two_xfer),
                   ('REE_V12_RECV_HOOK', ree_recv_hook)],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('cls'); ap.add_argument('tag'); ap.add_argument('bench')
    ap.add_argument('kind', default='dappscan'); ap.add_argument('--salt', default='disc')
    a = ap.parse_args()

    def side(audit):
        return 'dev' if int(hashlib.md5((a.salt + '|' + audit).encode()).hexdigest(), 16) % 5 < 3 else 'hold'

    GT = em.load_gt(a.bench, a.kind)
    R = {o['path']: o for o in map(json.loads, gzip.open(os.path.join(a.tag, 'ext_findings.jsonl.gz'), 'rt'))}
    cands = CANDIDATES[a.cls]
    # pos[side][pid] = functions of the class the candidate fires on; also track which are no_anchor today
    stat = collections.defaultdict(collections.Counter)
    audits = collections.defaultdict(set)
    for e in GT:
        o = R.get(e['path'])
        if not o or o['fail'] or not o['spans']:
            continue
        sd = side(e.get('partition') or '?') if a.kind == 'dappscan' else 'all'
        try:
            lines = open(os.path.join(a.bench, e['path']), encoding='utf-8', errors='surrogateescape').read().split('\n')
        except Exception:
            continue
        ann = collections.defaultdict(set)
        for v in e['vulnerabilities']:
            c = C.norm_cls(em.CAT2CLS.get(v['category']) or '')
            if not c:
                continue
            for ln in v['lines']:
                h = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if h:
                    ann[min(h, key=lambda q: q[1] - q[0])].add(c)
        byspan = collections.defaultdict(set)
        for f in o['findings']:
            if f.get('cls'):
                for _n, s, t in o['spans']:
                    if s <= f['line'] <= t:
                        byspan[(s, t)].add(f['cls'])
        for _n, s, t in o['spans']:
            truth = ann.get((s, t), set())
            pos = a.cls in truth
            fsrc = '\n'.join(lines[s - 1:t])
            fired_now = a.cls in byspan.get((s, t), set())
            for pid, fn in cands:
                try:
                    hit = fn(fsrc)
                except Exception:
                    hit = False
                k = 'pos' if pos else 'neg'
                stat[(sd, pid)]['%s_n' % k] += 1
                if hit:
                    stat[(sd, pid)]['%s_hit' % k] += 1
                    if pos and not fired_now:
                        stat[(sd, pid)]['pos_NEW'] += 1
                        audits[(sd, pid)].add(e.get('partition') or '?')
            stat[(sd, '_')]['%s_n' % ('pos' if pos else 'neg')] += 1

    print('\n%-20s %5s %6s %6s %7s %7s %7s %6s %6s' %
          ('candidate', 'side', 'pos_n', 'hit', 'recall', 'fpr', 'lift', 'NEW', 'audits'))
    for pid, _fn in cands:
        for sd in ('dev', 'hold', 'all'):
            s = stat.get((sd, pid))
            if not s or not s['pos_n']:
                continue
            rec = s['pos_hit'] / s['pos_n']
            fpr = s['neg_hit'] / max(1, s['neg_n'])
            print('%-20s %5s %6d %6d %7.3f %7.4f %7.1f %6d %6d'
                  % (pid, sd, s['pos_n'], s['pos_hit'], rec, fpr, (rec / fpr) if fpr else float('inf'),
                     s['pos_NEW'], len(audits.get((sd, pid), ()))))
    print('\nNEW = annotated functions of the class that have NO anchor today and this candidate would add.')
    print('audits = how many distinct audit directories those NEW functions come from; 1 means the')
    print('candidate is fitted to a single project and will not generalise.')


if __name__ == '__main__':
    main()
