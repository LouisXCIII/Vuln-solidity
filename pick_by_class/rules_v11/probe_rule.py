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
    ap.add_argument('--force-dev', default=None,
                    help='JSON file holding a list of audit directories to count as dev whatever the hash '
                         'says. Needed when cases were read under a DIFFERENT split than this one: the miss '
                         'decomposition for the IntegerOU iteration used sha1%%2, this harness uses '
                         'md5(salt|audit)%%5<3, and 4 of the 11 audits read fell on this side of hold. '
                         'Moving them to dev shrinks the held-out set rather than reporting an in-sample '
                         'number as held-out.')
    a = ap.parse_args()

    forced = set()
    if a.force_dev:
        forced = set(json.load(open(a.force_dev)))
        print('forced to dev (already read under another split): %d audit dirs' % len(forced))

    def side(audit):
        if audit in forced:
            return 'dev'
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
                # The MARGINAL pools: functions that carry no anchor of this class today. Those are
                # the only ones a new rule can change. A candidate's true positives on an already
                # anchored function are absorbed by dedupe in production while its false positives
                # are not, so isolation lift is meaningless once a class is near-saturated - that is
                # how INT_V13_RET_ARITH probed at Salzano lift 5.1 and shipped at 0.1.
                if not fired_now:
                    stat[(sd, pid)]['%s_addable' % k] += 1
                if hit:
                    stat[(sd, pid)]['%s_hit' % k] += 1
                    if not fired_now:
                        stat[(sd, pid)]['%s_NEW' % k] += 1
                        if pos:
                            audits[(sd, pid)].add(e.get('partition') or '?')
            stat[(sd, '_')]['%s_n' % ('pos' if pos else 'neg')] += 1

    print('\n%-20s %5s %6s %7s %7s %6s %6s %7s %8s %7s' %
          ('candidate', 'side', 'pos_n', 'recall', 'lift', 'NEW', 'audits', 'NEWFP', 'FP/NEW', 'mlift'))
    for pid, _fn in cands:
        for sd in ('dev', 'hold', 'all'):
            s = stat.get((sd, pid))
            if not s or not s['pos_n']:
                continue
            rec = s['pos_hit'] / s['pos_n']
            fpr = s['neg_hit'] / max(1, s['neg_n'])
            lift = (rec / fpr) if fpr else float('inf')
            # marginal: restricted to the functions that have no anchor of this class today
            mrec = s['pos_NEW'] / max(1, s['pos_addable'])
            mfpr = s['neg_NEW'] / max(1, s['neg_addable'])
            mlift = (mrec / mfpr) if mfpr else float('inf')
            fppn = (s['neg_NEW'] / s['pos_NEW']) if s['pos_NEW'] else float('inf')
            print('%-20s %5s %6d %7.3f %7.1f %6d %6d %7d %8.0f %7.1f'
                  % (pid, sd, s['pos_n'], rec, lift, s['pos_NEW'],
                     len(audits.get((sd, pid), ())), s['neg_NEW'], fppn, mlift))
    print('\nNEW    = annotated functions with NO anchor of this class today that the candidate adds.')
    print('audits = distinct audit directories those NEW functions come from; 1 = fitted to one project.')
    print('NEWFP  = unannotated functions with no anchor of this class today that it would also add.')
    print('FP/NEW = false anchors paid per function gained. Shipped rules sit at 48-115; the two')
    print('         candidates that cost ~575-590 both turned out to be below random in production.')
    print('mlift  = lift computed ONLY over functions with no anchor of this class yet. This is the')
    print('         number to decide on: plain lift ignores that a true positive on an already')
    print('         anchored function is absorbed by dedupe while a false positive is not, which is')
    print('         why INT_V13_RET_ARITH probed at Salzano lift 5.1 and measured 0.1 once shipped.')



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


# --------------------------------------------------------------------------------------
# IntegerOU candidates (2026-12-08). The dev half of the v15 no_anchor pool is 18 cases over
# 11 audit dirs, and 8 of them share one shape: raw arithmetic in a position INT_011
# deliberately skips. INT_011 drops any line starting with require/assert/for, treats any line
# carrying a comparison as "arithmetic only to check, result not stored", and skips an operand
# whose left neighbour is `return`. That is right for the classic overflow idiom
# `if (a + b < a) throw;` and wrong for `require(getMinterLength() - 1 >= _index)`, where the
# subtraction underflows BEFORE the comparison runs.
_INT_PRE08 = re.compile(r'pragma\s+solidity\s*[^;]*?0\s*\.\s*([0-7])\s*\.', re.I)
_INT_NUM = re.compile(r'^\d')
_INT_BENIGN = re.compile(r'^(?:now|block\s*\.\s*\w+|msg\s*\.\s*(?:sender|data)|\d)|length$')
# must admit a numeric literal, or `x - 1` matches nothing at all and the Meta.getMinter case
# can never be reached
_INT_OPND = (r'(?:\d+|[A-Za-z_]\w*(?:\s*\.\s*\w+)*(?:\s*\[[^\]\n]*\])?'
             r'(?:\s*\(\s*[^()\n]*\))?)')
_INT_RAW = re.compile(r'(' + _INT_OPND + r')\s*([+\-*])\s*(' + _INT_OPND + r')')
_INT_SAFE_CALL = re.compile(r'\.\s*(?:add|sub|mul|div|mod|safeAdd|safeSub|safeMul|safeDiv)\s*\(')


def _int_pre08(fsrc, lines=None, **kw):
    """Era gate. G6 settled that arithmetic the >=0.8 compiler checks is not IntegerOU, and paid
    3 L1 for 495 fewer false findings; the same gate has to apply here or the two are inconsistent.
    The pragma lives in the file, not the function, so it comes from `lines`."""
    hay = '\n'.join(lines[:40]) if lines else fsrc
    return bool(_INT_PRE08.search(hay)) or 'unchecked' in fsrc or 'assembly' in fsrc


def _int_ops(text):
    """Raw +,-,* on two operands that are neither literals nor benign (now/block.*/.length)."""
    out = []
    for m in _INT_RAW.finditer(text):
        l, op, r = (re.sub(r'\s+', '', m.group(i)) for i in (1, 2, 3))
        if _INT_NUM.match(l) and _INT_NUM.match(r):
            continue
        # INT_011 calls a literal operand benign ("phep toan voi hang so (x - 1)"). That holds
        # for + and *, where a small constant does not overflow a 256-bit word, and is wrong for
        # SUBTRACTION: `x - 1` underflows at x == 0, which is precisely the bug the auditor filed
        # in Meta.getMinter (`require(_index <= getMinterLength() - 1)`) when the set is empty.
        benign = (_INT_BENIGN.search(l) or _INT_BENIGN.search(r)) if op != '-' else \
                 (_INT_BENIGN.search(l) and not _INT_NUM.match(l))
        if benign:
            continue
        out.append((l, op, r))
    return out


def _int_overflow_idiom(text, l, op, r):
    """The `a + b < a` self-check INT_011 is right to skip: the arithmetic is compared against
    ONE OF ITS OWN OPERANDS. My first version asked only whether an operand sat next to the
    comparison, which is true whenever the arithmetic *is* a comparison side - so it swallowed
    `require(_index <= getMinterLength() - 1)` and `assert(bal >= a + b)`, the two cases this
    candidate exists for."""
    flat = re.sub(r'\s+', '', text)
    expr = l + op + r
    for cmp in ('>=', '<=', '==', '!=', '>', '<'):
        parts = flat.split(cmp)
        for i in range(len(parts) - 1):
            # the two sides of this comparison: drop the enclosing require(/assert(/if( from the
            # left, and the trailing revert-message argument from the right. Truncating the right
            # side at its first ')' would cut `getMinterLength()-1` in half, so only strip.
            A = parts[i][parts[i].rfind('(') + 1:]
            B = parts[i + 1].split(',')[0].rstrip(');')
            if (expr in A and B in (l, r)) or (expr in B and A in (l, r)):
                return True
    return False


def int_check_arith(fsrc, lines=None, **kw):
    """Raw arithmetic inside a require/assert condition, excluding the overflow idiom."""
    if not _int_pre08(fsrc, lines):
        return False
    for ln in fsrc.split('\n'):
        t = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'', '""', ln)
        if not re.search(r'\b(?:require|assert)\s*\(', t):
            continue
        for l, op, r in _int_ops(t):
            if not _int_overflow_idiom(t, l, op, r):
                return True
    return False


def int_ret_arith(fsrc, lines=None, **kw):
    """Raw arithmetic in a return expression - INT_011 skips these as a unary sign."""
    if not _int_pre08(fsrc, lines):
        return False
    for ln in fsrc.split('\n'):
        t = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'', '""', ln)
        if not re.match(r'\s*return\b', t):
            continue
        if _int_ops(t):
            return True
    return False


def int_mixed_safemath(fsrc, lines=None, **kw):
    """A line that calls SafeMath AND does a raw / or * on the same expression, e.g.
    `amountA.mul(reserveB) / reserveA`. SEM_INT's veto reads the SafeMath call and goes quiet;
    the auditor is pointing at the raw operator next to it."""
    if not _int_pre08(fsrc, lines):
        return False
    for ln in fsrc.split('\n'):
        t = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'', '""', ln)
        if not _INT_SAFE_CALL.search(t):
            continue
        if re.search(r'\)\s*[/*]\s*[A-Za-z_(]|[A-Za-z_)\]]\s*[/*]\s*\w+\s*\.\s*(?:add|sub|mul|div)\s*\(', t):
            return True
    return False


CANDIDATES['IntegerOU'] = [('INT_V13_CHECK_ARITH', int_check_arith),
                           ('INT_V13_RET_ARITH', int_ret_arith),
                           ('INT_V13_MIXED_SAFEMATH', int_mixed_safemath)]


# --------------------------------------------------------------------------------------
# TOD candidates (2026-12-09). Ceiling check first, per charter rule 7, and it killed the
# obvious idea: Securify2's three TOD patterns (tod-amount, tod-receiver, tod-transfer) all
# require `externalCall(call), callValue(call, amount), !valueOf(amount, "0")` - an external call
# sending non-zero ether - and of DAppSCAN's 33 TOD no_anchor functions, **0** contain one.
# 23 of 33 contain no call at all. Securify's definition cannot reach any of them.
#
# Reading the 9 dev cases instead: 3 of 9 are literally `approve()` - the ERC-20 approve race,
# the textbook SWC-114 instance. The remaining 6 are one-offs (exchange front-run, balance-delta
# deposit, spot-price read, setter/initializer/commit-reveal ordering).
_TOD_APPROVE_DECL = re.compile(r'\bfunction\s+(?:approve|increaseAllowance|setAllowance)\s*\(')
# an allowance written to an ABSOLUTE value (not += / -=)
_TOD_ALLOW_W = re.compile(r'\b(?:_?allowances?|_?allowed|allowance)\b[^;\n=]*=(?!=)')
_TOD_APPROVE_CALL = re.compile(r'\b_approve\s*\(')
# the two guards that make an approve race-free: require the current allowance to be zero, or
# compare-and-set against the caller's expectation
_TOD_CAS = re.compile(r'require\s*\([^;\n]*\ballowance\w*\b[^;\n]*==\s*0|'
                      r'require\s*\([^;\n]*==\s*_?current\w*|'
                      r'\bcompareAndApprove\b|\bapproveAndCall\b|'
                      r'require\s*\(\s*(?:_?allowances?|_?allowed)\s*\[[^\]]*\]\s*\[[^\]]*\]\s*==')


def tod_approve_race(fsrc, **kw):
    """SWC-114's own example: approve() setting an allowance to an absolute value with no
    zero-check and no compare-and-set. The race is real in every such contract - the question
    the probe answers is whether the benchmarks annotate it often enough to be worth firing on."""
    if not _TOD_APPROVE_DECL.search(fsrc):
        return False
    if _TOD_CAS.search(fsrc):
        return False
    return bool(_TOD_ALLOW_W.search(fsrc) or _TOD_APPROVE_CALL.search(fsrc))


def tod_approve_strict(fsrc, **kw):
    """Narrower: the allowance write must be visible IN this function, so a one-line
    `approve(){ _approve(...) }` wrapper does not count."""
    if not _TOD_APPROVE_DECL.search(fsrc) or _TOD_CAS.search(fsrc):
        return False
    return bool(_TOD_ALLOW_W.search(fsrc))


_TOD_SPOT = re.compile(r'\.\s*(?:getAmountsIn|getAmountsOut|getAmountIn|getAmountOut|'
                       r'getReserves|latestAnswer|getPrice|price0CumulativeLast|slot0)\s*\(')
_TOD_BOUND = re.compile(r'\b(?:minOut|amountOutMin|minAmountOut|maxIn|amountInMax|slippage|'
                        r'deadline|minReturn|_minOut)\b', re.I)


def tod_spot_unbounded(fsrc, **kw):
    """A spot quote read with no slippage bound or deadline anywhere in the function - case 6
    (StrategyUtils.getAmountOut) and the shape TOD_DEFI_SPOT aims at but keyed differently."""
    return bool(_TOD_SPOT.search(fsrc)) and not _TOD_BOUND.search(fsrc)


CANDIDATES['TOD'] = [('TOD_V14_APPROVE_RACE', tod_approve_race),
                     ('TOD_V14_APPROVE_STRICT', tod_approve_strict),
                     ('TOD_V14_SPOT_UNBOUNDED', tod_spot_unbounded)]


# ---------------------------------------------------------------- Slither HIGH/HIGH imports (G18)
import slither_v15 as _S15
import acc_v12 as _A12


def _sli_arb_from(fsrc, **kw):
    return _S15._arb_from(fsrc)


def _sli_shift(fsrc, **kw):
    return _S15._shift_mixup(fsrc)


def _sli_taut(fsrc, **kw):
    return _S15._tautology_uint(fsrc)


def _acc_open_init(fsrc, **kw):
    d, rest = _A12.split_decl(fsrc)
    return _A12._open_init(d, rest, fsrc)


def _acc_spend_no_allow(fsrc, **kw):
    d, rest = _A12.split_decl(fsrc)
    return _A12._spend_no_allow(d, rest, fsrc)


def _acc_allow_unchecked_sub(fsrc, **kw):
    d, rest = _A12.split_decl(fsrc)
    return _A12._allow_unchecked_sub(d, rest, fsrc)


def _acc_free_credit(fsrc, **kw):
    d, rest = _A12.split_decl(fsrc)
    return _A12._free_credit(d, rest, fsrc)


def _acc_verify_reversed(fsrc, **kw):
    d, rest = _A12.split_decl(fsrc)
    return _A12._verify_reversed(d, rest, fsrc)


def _acc_named_constructor(fsrc, **kw):
    d, rest = _A12.split_decl(fsrc)
    return _A12._named_constructor(d, rest, fsrc)


CANDIDATES['AccessControl'] = [('ACC_V12_OPEN_INIT', _acc_open_init),
                               ('ACC_V12_NAMED_CONSTRUCTOR', _acc_named_constructor),
                               ('ACC_V12_VERIFY_REVERSED', _acc_verify_reversed),
                               ('SLI_V15_ARB_FROM', _sli_arb_from),
                               ('ACC_V12_FREE_CREDIT', _acc_free_credit),
                               ('ACC_V12_SPEND_NO_ALLOW', _acc_spend_no_allow),
                               ('ACC_V12_ALLOW_UNCHECKED_SUB', _acc_allow_unchecked_sub)]
CANDIDATES['IntegerOU'] = [('SLI_V15_SHIFT_MIXUP', _sli_shift),
                           ('SLI_V15_TAUTOLOGY_UINT', _sli_taut)]


if __name__ == '__main__':
    main()
