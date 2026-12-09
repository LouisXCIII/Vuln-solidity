r"""int_v13.py - arithmetic in positions INT_011 deliberately skips.

The dev half of the v15 IntegerOU no_anchor pool is 18 cases over 11 audit directories (split by
audit directory in the harness BEFORE anything was read). Eight share one shape: raw arithmetic
somewhere other than an assignment. INT_011 excludes exactly that, on purpose:

    if re.match(r'(?:function|modifier|event|emit|pragma|import|using|require|assert|for)\b', text):
        continue
    is_check = ... or bool(re.search(r'[<>]=?|[=!]=', re.sub(r'[\+\-\*]=', '', text)))
    if not hit and not is_check:              # the binary scan never runs on a comparison line
    ...
    if left in ('return', 'throw', 'else', 'emit', 'delete', 'new'):
        continue                              # treated as a unary sign

Its stated reason - "phep toan chi de KIEM TRA, khong luu ket qua" - is correct for the classic
overflow self-check `if (a + b < a) throw;` and wrong for `require(getMinterLength() - 1 >= _index)`,
where the subtraction underflows BEFORE the comparison runs.

Three candidates were measured on both benchmarks with probe_rule.py before anything shipped.
Because the miss decomposition used a sha1%2 split and probe_rule uses md5(salt|audit)%5<3, the
4 audit directories already read that fell on probe_rule's hold side were forced to dev
(--force-dev): the held-out set shrank rather than an in-sample number being reported as held-out.

  candidate                dappscan dev      dappscan hold     salzano            verdict
                           rec/lift NEW/aud  rec/lift NEW/aud  rec/lift   NEW
  INT_V13_RET_ARITH        .090/10.4  0 / 0  .063/ 9.8  1 / 1  .124/ 5.1   1     KEEP
  INT_V13_CHECK_ARITH      .054/ 9.8  5 / 5  .016/ 3.5  0 / 0  .013/ 0.6   1     reject
  INT_V13_MIXED_SAFEMATH   .009/ 7.0  1 / 1  .000/ 0.0  0 / 0  .003/ 0.9   0     reject

INT_V13_CHECK_ARITH is the one worth recording, because it is the best-attested candidate this
project has produced and it still fails. Its dev evidence is 5 NEW annotated functions from 5
DISTINCT audit directories - five independent projects agreeing, which is the shape every earlier
rejection lacked - and on Salzano it scores **lift 0.6, worse than random**, at fpr 0.0225
(~980 false anchors for 15 true). So audit-directory diversity INSIDE DAppSCAN does not predict
generalisation ACROSS benchmarks. That is the same lesson as RESULTS_discrimination_v3 (macro-recall
0.430 within DAppSCAN against a 0.125 floor, 0.180 on Salzano against a 0.143 floor): DAppSCAN-internal
validation is not external validation, however well stratified it is.

INT_V13_MIXED_SAFEMATH was aimed at the Keep3rV1Oracle family (`amountA.mul(reserveB) / reserveA`,
where SEM_INT's veto reads the SafeMath call and goes quiet while the auditor points at the raw
`/` beside it). Salzano lift 0.9 - random. The G6 veto trade stands unchallenged.

INT_V13_RET_ARITH is kept on the criterion applied to every candidate so far: NEW > 0 on a
benchmark it was not fitted to, and lift well above 1 on all three measurements (10.4 / 9.8 / 5.1).
Stated plainly, its L1 contribution is about 2 functions. Its fpr is 0.0065-0.0244, higher than
REE_V12_TWO_XFER's 0.0031-0.0078, so it buys Salzano recall 0.124 at precision ~0.116; most of its
value for a weak-label model is redundant evidence on functions that already have an anchor, which
L1 by construction does not score.

ERA: this family is only meaningful below 0.8, where `+ - *` are unchecked. From 0.8 the compiler
reverts instead, which G6 settled is not IntegerOU (it cost 3 L1 to remove 495 false findings, and
applying a different standard here would make the two inconsistent). `anchors()` takes a function
body and cannot see the file's pragma, so the gate lives at the call site in
vulnerability_analyzer._detect_v11, which has self._is_pre_08(). ERA_PRE08_ONLY says so.
"""
import re

ERA_PRE08_ONLY = True

_NUM = re.compile(r'^\d')
# now / block.* / msg.sender / a literal / anything .length: does not overflow in practice
_BENIGN = re.compile(r'^(?:now|block\s*\.\s*\w+|msg\s*\.\s*(?:sender|data)|\d)|length$')
_OPND = (r'(?:\d+|[A-Za-z_]\w*(?:\s*\.\s*\w+)*(?:\s*\[[^\]\n]*\])?'
         r'(?:\s*\(\s*[^()\n]*\))?)')
_RAW = re.compile(r'(' + _OPND + r')\s*([+\-*])\s*(' + _OPND + r')')
_STR = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')
_RET = re.compile(r'\s*return\b')


def _ops(text):
    """Raw +,-,* on two operands that are neither both literals nor benign.

    A literal operand is benign for + and * - a small constant does not overflow a 256-bit word -
    and NOT for subtraction, where `x - 1` underflows at x == 0."""
    out = []
    for m in _RAW.finditer(text):
        l, op, r = (re.sub(r'\s+', '', m.group(i)) for i in (1, 2, 3))
        if _NUM.match(l) and _NUM.match(r):
            continue
        benign = ((_BENIGN.search(l) or _BENIGN.search(r)) if op != '-'
                  else (_BENIGN.search(l) and not _NUM.match(l)))
        if benign:
            continue
        out.append((l, op, r))
    return out


def _ret_arith(body):
    for ln in body.split('\n'):
        t = _STR.sub('""', ln)
        if _RET.match(t) and _ops(t):
            return True
    return False


RULES = (('INT_V13_RET_ARITH', _ret_arith),)

# WITHDRAWN 2026-12-09, on its own production numbers (ROOTCAUSE_LEDGER G12).
#
# Shipped in v16 and measured: DAppSCAN 3 TP / 95 FP (lift 4.1), SmartBugs 0 TP / 5 FP, and
# Salzano 2 TP / 852 FP - **lift 0.1, far below random**, the same test that pruned GAS_GFB.
# Net gain over three corpora: +1 annotated function on DAppSCAN and +1 on Salzano, for 952
# false anchors.
#
# It probed at Salzano lift 5.1. The gap was my measurement, not the rule: probe_rule's lift was
# computed on the candidate in ISOLATION, while production dedupes. On a class already at 0.968
# (Salzano IntegerOU) almost every annotated function the candidate fires on is already anchored,
# so its true positives are absorbed and its false positives are not. probe_rule now reports a
# MARGINAL lift over functions with no anchor of the class yet; on that measure this rule reads
# mlift 1.3 with 835 false anchors per function gained, which is what should have been read.
#
# Kept as code, not deleted, because the mechanism is sound - INT_011 really does skip arithmetic
# in a return expression - and a corpus where IntegerOU is not already saturated could test it.
KEEP = frozenset()


def fires(body):
    out = set()
    for pid, fn in RULES:
        try:
            if fn(body):
                out.add(pid)
        except Exception:
            pass
    return out


def fires_kept(body):
    return fires(body) & KEEP


def anchors(body):
    kept = fires_kept(body)
    if not kept:
        return []
    for i, ln in enumerate(body.split('\n')):
        t = _STR.sub('""', ln)
        if _RET.match(t) and _ops(t):
            return [(pid, i) for pid in sorted(kept)]
    return []
