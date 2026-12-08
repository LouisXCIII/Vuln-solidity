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
                    hit = fn(fsrc, spans=o['spans'], lines=lines, path=e['path'], span=(s, t))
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



# ---------------------------------------------------------------- AccessControl candidates
#
# From the 10 dev-half AccessControl no_anchor misses, read after the audit-dir split:
#   3  guard present and annotated anyway (claimToken.mint onlyAdmin, Controller.withdraw with three
#      modifiers) - the centralization reading of AccessControl, a taxonomy question, not a rule gap
#   2  Gearbox adapters again (SWC-124 on _extractTokens) - one audit directory
#   1  unprotected initializer: TokenDrop.initialize sets factory = msg.sender with no guard at all
#   1  receive() that writes accounting: LidoMevTxFeeVault
#   2  unguarded external writer of accounting state: claimToken.burn, ReferralFeeReceiver.updateReward
#   1  DapiServer.conditionPspDapiUpdate, which reaches a state update through a callee
from acc_v11 import split_decl as _sd, is_guarded as _guarded

_INIT = re.compile(r'\bfunction\s+(?:initialize|initialise|init|setup|configure|__\w*init\w*)\s*\(', re.I)
_INIT_MOD = re.compile(r'\binitializer\b|\bonlyInitializing\b|\breinitializer\s*\(', re.I)
_RECV = re.compile(r'\breceive\s*\(\s*\)|\bfallback\s*\(\s*\)|\bfunction\s*\(\s*\)')
_SUPPLY_W = re.compile(r'\b_?total(?:Supply|Shares|Assets|Deposits)\b\s*(?:=(?!=)|\+=|-=)')
_EXTERNAL = re.compile(r'\b(?:external|public)\b')
_ANY_W = re.compile(r'^\s*[A-Za-z_]\w*\s*(?:\[[^\]\n]*\])*\s*(?:=(?!=)|\+=|-=)', re.M)


def acc_open_init(fsrc, **kw):
    # An initializer with no guard and no initializer modifier: whoever calls it first owns the
    # contract. TokenDrop.initialize is exactly this.
    decl, rest = _sd(fsrc)
    if not _INIT.search(decl) or _INIT_MOD.search(decl) or _guarded(fsrc):
        return False
    return bool(_ANY_W.search(rest))


def acc_recv_writes(fsrc, **kw):
    # receive()/fallback() that writes state: anyone who can send value moves the accounting.
    decl, rest = _sd(fsrc)
    if not _RECV.search(decl) or _guarded(fsrc):
        return False
    return bool(_ANY_W.search(rest))


def acc_supply_write(fsrc, **kw):
    # An unguarded externally reachable function that writes the global supply/assets total. Changing
    # the supply is the thing access control exists to protect (claimToken.burn).
    decl, rest = _sd(fsrc)
    if not _EXTERNAL.search(decl) or _guarded(fsrc):
        return False
    return bool(_SUPPLY_W.search(rest))


CANDIDATES['AccessControl'] = [('ACC_V12_OPEN_INIT', acc_open_init),
                               ('ACC_V12_RECV_WRITES', acc_recv_writes),
                               ('ACC_V12_SUPPLY_WRITE', acc_supply_write)]



# ---------------------------------------------------------------- interprocedural candidates
#
# The largest single group of Reentrancy no_anchor misses (7 of 21 on the dev half) is interprocedural:
# the external call and the state write live in a CALLEE, while the annotation sits on the caller.
#   MiniDOGE.transfer           -> _transfer
#   BsktEthLPPool.exit          -> withdraw / getReward
#   BorrowerOperations._moveTokensAndETHfromAdjustment -> _withdrawLUSD / _repayLUSD
#   _delegate                   -> _moveDelegates
# Every rule in this project is intra-function, so none of them can see any of it. Slither handles this
# with summary-based analysis: compute each function's own effects, then take the transitive closure over
# the internal call graph (all_internal_calls x all_state_variables_written). This probe is that, done
# textually over the file's own function spans, so the ceiling can be measured BEFORE a call graph is
# built into the analyser - which is a change to the per-function rule interface and should not be made
# on a hunch.
_CALL_ID = re.compile(r'(?<![\w.])([A-Za-z_]\w*)\s*\(')
_EXT_ANY = re.compile(r'\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer|send|sendValue|sendETH|'
                      r'call|delegatecall|staticcall)\s*(?:\{[^}]*\})?\s*\(')
_ST_W = re.compile(r'^\s*(?!(?:u?int\w*|address|bool|bytes\w*|string|mapping|return|require|emit|if|for|while)\b)'
                   r'([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\])*\s*(?:\.\s*\w+\s*)*(?:=(?!=)|\+=|-=)', re.M)
_GUARD_IP = re.compile(r'\bnonReentrant\b|\bnoReentrancy\b|\bReentrancyGuard\b', re.I)


def _summaries(spans, lines):
    """name -> (has_ext_call, writes_state, ext_then_write, callee_names). One pass per file."""
    out = {}
    for name, lo, hi in spans:
        src = '\n'.join(lines[lo - 1:hi])
        i = src.find('{')
        body = src[i + 1:] if i >= 0 else src
        e = _EXT_ANY.search(body)
        w = _ST_W.search(body)
        etw = bool(e and w and w.start() > e.end())
        callees = set(_CALL_ID.findall(body))
        out.setdefault(name, []).append((bool(e), bool(w), etw, callees))
    return {k: (any(v[0] for v in vs), any(v[1] for v in vs), any(v[2] for v in vs),
                set().union(*[v[3] for v in vs])) for k, vs in out.items()}


def _reaches_hazard(name, S, depth=3, seen=None):
    """Does `name`, or anything it calls within `depth` hops inside this file, do an external call and
    then write state?"""
    if seen is None:
        seen = set()
    if name in seen or depth < 0 or name not in S:
        return False
    seen.add(name)
    e, w, etw, callees = S[name]
    if etw:
        return True
    # the caller's own write after a callee that makes the external call also counts
    for c in callees:
        if c in S and c != name and _reaches_hazard(c, S, depth - 1, seen):
            return True
    return False


def ree_interproc(fsrc, spans=None, lines=None, span=None, **kw):
    if not spans or not lines:
        return False
    if _GUARD_IP.search(fsrc):
        return False
    S = _summaries(spans, lines)
    me = None
    for name, lo, hi in spans:
        if (lo, hi) == span:
            me = name
            break
    if me is None or me == '?':
        return False
    e, w, etw, callees = S.get(me, (False, False, False, set()))
    if etw:
        return False                 # intra-function: the existing rules already own this shape
    for c in callees:
        if c != me and c in S and _reaches_hazard(c, S, 2, {me}):
            return True
    return False


CANDIDATES['Reentrancy'] = CANDIDATES['Reentrancy'] + [('REE_V12_INTERPROC', ree_interproc)]



# Variant B. Version A defined "external call" as a fixed list of method names and so missed the call
# that actually matters in a reflection token: uniswapV2Router.swapExactTokensForETH(...). Structural
# definition instead: any member call `X.Y(` whose base is not a language namespace and whose member is
# not a pure helper. In Solidity that is an external call, a library call, or an array/struct builtin.
_NS = frozenset(('msg', 'block', 'tx', 'abi', 'super', 'this', 'address', 'type', 'bytes', 'string'))
_PURE_M = frozenset(('add', 'sub', 'mul', 'div', 'mod', 'length', 'push', 'pop', 'encode', 'encodePacked',
                     'encodeWithSelector', 'encodeWithSignature', 'decode', 'selector', 'sender', 'value',
                     'data', 'origin', 'timestamp', 'number', 'gas', 'min', 'max', 'sqrt', 'toUint256',
                     'toInt256', 'wrap', 'unwrap', 'slice', 'concat'))
_MEMBER_CALL = re.compile(r'(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,40}\])?\s*\.\s*([A-Za-z_]\w*)\s*'
                          r'(?:\{[^}]*\})?\s*\(')


def _ext_any_struct(body):
    for base, member in _MEMBER_CALL.findall(body):
        if base in _NS or member in _PURE_M:
            continue
        return True
    return False


def _ext_pos(body):
    for m in _MEMBER_CALL.finditer(body):
        if m.group(1) in _NS or m.group(2) in _PURE_M:
            continue
        return m.start()
    return -1


def _summaries_b(spans, lines):
    out = {}
    for name, lo, hi in spans:
        src = '\n'.join(lines[lo - 1:hi])
        i = src.find('{')
        body = src[i + 1:] if i >= 0 else src
        ep = _ext_pos(body)
        w = _ST_W.search(body)
        etw = bool(ep >= 0 and w and w.start() > ep)
        out.setdefault(name, []).append((ep >= 0, bool(w), etw, set(_CALL_ID.findall(body))))
    return {k: (any(v[0] for v in vs), any(v[1] for v in vs), any(v[2] for v in vs),
                set().union(*[v[3] for v in vs])) for k, vs in out.items()}


def _reach_b(name, S, depth, seen):
    if name in seen or depth < 0 or name not in S:
        return False
    seen.add(name)
    e, w, etw, callees = S[name]
    if etw:
        return True
    for c in callees:
        if c in S and c != name and _reach_b(c, S, depth - 1, seen):
            return True
    return False


def _mk_interproc_b(depth):
    def f(fsrc, spans=None, lines=None, span=None, **kw):
        if not spans or not lines or _GUARD_IP.search(fsrc):
            return False
        S = _summaries_b(spans, lines)
        me = next((n for n, lo, hi in spans if (lo, hi) == span), None)
        if me is None or me == '?':
            return False
        e, w, etw, callees = S.get(me, (False, False, False, set()))
        if etw:
            return False            # the intra-function rules already own this shape
        return any(c != me and c in S and _reach_b(c, S, depth, {me}) for c in callees)
    return f


CANDIDATES['Reentrancy'] = [c for c in CANDIDATES['Reentrancy'] if c[0] != 'REE_V12_INTERPROC'] + [
    ('REE_V12_IP_D1', _mk_interproc_b(0)),
    ('REE_V12_IP_D2', _mk_interproc_b(1)),
]


if __name__ == '__main__':
    main()
