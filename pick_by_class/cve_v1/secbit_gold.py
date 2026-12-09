"""Function-level gold for the sec-bit ERC20 corpus, taken from sec-bit's own text.

G20 recorded why the first version of these labels was wrong: build_labels.py harvested
every backtick-quoted `name()` out of an issue's prose, and a write-up names whatever
functions it discusses. For custom-call-abuse that produced approveProxy/transferProxy as
the gold sites while the actual A16 bug sat in approveAndCallcode, so CallToUnknown scored
0 of 20 on a rule set that had in fact found the bug.

This module takes the function name from the fenced code block under sec-bit's
"Problematic Implementation" heading instead, and stops short of three kinds of guess:

  1. The "Recommended Implementation" block is cut away first. It carries the SafeMath fix,
     which is where `add`, `sub` and `mul` were leaking in from.

  2. A name is only used for a contract that actually declares a function of that name.
     sec-bit illustrates each bug with one real token, so some names are specific to that
     token - `distributeBTR` is BTR's own function, `buyTokensICO` is one ICO's. Those do
     not transfer to the other addresses of the same bug type, and requiring the name to
     exist in the source is what keeps them from being asserted where they do not apply.

  3. Where the problematic block declares no function at all, the row abstains at function
     level. For A16 that is not a gap to fill in: sec-bit's problematic implementation is

         <receiver>.call.value(msg.value)(_data)

     so resolving the gold site from the code would mean "the function holding a low-level
     call with caller-supplied data" - which is CTU_007's own predicate. Scoring a detector
     against a label derived from the detector's definition returns 1.0 by construction and
     measures nothing. These rows are scored at contract level only.

A row that abstains at function level is NOT dropped: the contract-level label (sec-bit says
this address carries this bug type) is the part of this corpus that is reliable.
"""

import os
import re

ISSUE_LIST = 'ERC20_token_issue_list.md'

_HEAD = re.compile(r'^[ \t]*#{2,3}\s*([A-E]\d+)\.\s*(\S+)', re.M)
_RECOMMENDED = re.compile(r'Recommended\s+Implementation', re.I)
_FUNC = re.compile(r'function\s+(\w+)\s*\(')

# Pre-0.4.22 the constructor is named after the contract, so sec-bit's block shows the
# example contract's name ("owned", "TokenERC20") or the literal word "constructor".
# These resolve against the source instead: the function whose name equals its enclosing
# contract's name. That is a syntactic fact about the file, not a rule predicate.
CONSTRUCTOR_SLUGS = frozenset({
    'constructor-case-insensitive',      # A14
    'constructor-mistyping',             # A22
    'constructor-naming-error',          # A25
})


def parse_issue_list(repo):
    """slug -> dict(code, fns, constructor, why_abstain)."""
    with open(os.path.join(repo, ISSUE_LIST), encoding='utf-8') as fh:
        s = fh.read()
    heads = list(_HEAD.finditer(s))
    out = {}
    for i, m in enumerate(heads):
        if i + 1 < len(heads):
            end = heads[i + 1].start()
        else:
            # G22: the last section must stop at the next heading, not at EOF, or it
            # absorbs the file's trailing reference list.
            nxt = re.compile(r'^[ \t]*#{1,3}\s', re.M).search(s, m.end())
            end = nxt.start() if nxt else len(s)
        body = s[m.end():end]
        cut = _RECOMMENDED.search(body)
        problem = body[:cut.start()] if cut else body
        fns = sorted(set(_FUNC.findall(problem)))
        slug = m.group(2)
        ctor = slug in CONSTRUCTOR_SLUGS
        why = None
        if ctor:
            fns = []
        elif not fns:
            why = 'sec-bit shows no function declaration in the problematic block'
        out[slug] = dict(code=m.group(1), fns=fns, constructor=ctor, why_abstain=why)
    return out


def resolve(gold, declared, ctor_names, failed_ctor_names=()):
    """Gold function names for one contract.

    gold        - one entry from parse_issue_list
    declared    - set of function names declared anywhere in the contract's sources
    ctor_names  - names of functions whose name equals their enclosing contract's name

    Returns (names, abstain_reason). names is empty when the row abstains at function level.
    """
    if gold is None:
        return [], 'bug type not present in sec-bit issue list'
    if gold['constructor']:
        # G26. This used to return ctor_names, the functions whose name matches their contract's
        # EXACTLY - which is what a working constructor is, and therefore never the bug. A14
        # constructor-case-insensitive, A22 constructor-mistyping and A25 constructor-naming-error are
        # all about a function that was MEANT to be the constructor and is not one: `function owned()`
        # in `contract Owned`, or `function constructor()` in pre-0.4.22 source. Those are ordinary
        # public functions, and in these contracts each assigns `owner = msg.sender`, so whoever calls
        # first owns the contract. Pointing the gold at the real constructor mislabelled all 8 rows of
        # this family and they counted as AccessControl rule misses when no rule could have been right.
        got = sorted(failed_ctor_names)
        if got:
            return got, None
        return [], ('no failed constructor in source: no function matches a contract name except '
                    'exactly, so the naming defect sec-bit reports is not visible in this source')
    present = [f for f in gold['fns'] if f in declared]
    if present:
        return present, None
    if gold['fns']:
        return [], ('sec-bit names %s, which this contract does not declare '
                    '(example-specific name)' % '/'.join(gold['fns']))
    return [], gold['why_abstain']
