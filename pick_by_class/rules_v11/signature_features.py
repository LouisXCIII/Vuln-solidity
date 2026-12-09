r"""signature_features.py - feature basis for the signature model. NO TOKENS, BY DESIGN.

See ARCHITECTURE_signature_model.md. The one measurement that constrains this file:

    discriminate_v3: a text classifier reached macro-recall 0.430 inside DAppSCAN (floor 0.125) and
    0.180 on Salzano (floor 0.143) - below its own floor. Character and word n-grams encode the era
    and the author's style, so they do not transfer. The project's own name-class abstraction did not
    fix it either (0.146).

What DID transfer across corpora here is the rules, because they encode structure. So the feature basis
is structural: the semantic predicates that made G14's ceiling measurement hold, plus rule votes
counted by MECHANISM FAMILY rather than by pattern id, plus cheap shape features.

No identifier, function name, string literal or n-gram may enter this file. That is the whole point.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from label_policy import family, WITHDRAWN

# ---------------------------------------------------------------- semantic predicates (layer 3a)
# a call that can hand control to code this contract does not control
HAZARD = re.compile(r'\.\s*(?:call|delegatecall|staticcall|send|transfer|sendValue|functionCall\w*)\s*'
                    r'(?:\{[^}]*\})?\s*\(|\.\s*call\s*\.\s*value\s*\(|'
                    r'\.\s*(?:safeTransferFrom|safeTransfer|transferFrom|transfer)\s*\(')
VALUE_CALL = re.compile(r'\.\s*call\s*\{\s*value\s*:|\.\s*call\s*\.\s*value\s*\(|'
                        r'\.\s*(?:transfer|send|sendValue)\s*\(')
REEN_GUARD = re.compile(r'\bnonReentrant\b|\bnoReentrancy\b|\bReentrancyGuard\b|'
                        r'\brequire\s*\(\s*!\s*\w*(?:locked|entered|lock)\b', re.I)
AC_GUARD = re.compile(r'\bonly[A-Z]\w*|\brequire\s*\([^;\n]*msg\s*\.\s*sender|'
                      r'\brequire\s*\([^;\n]*_?owner|\b_?checkRole\b|\bhasRole\b|\bisAuthorized\b')
STATE_W = re.compile(r'^\s*(?!(?:u?int\w*|address|bool|bytes\w*|string|mapping|return|require|emit|'
                     r'if|for|while)\b)([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\])*\s*(?:\.\s*\w+\s*)*'
                     r'(?:=(?!=)|\+=|-=)', re.M)
ARITH = re.compile(r'[A-Za-z_0-9\)\]]\s*[+\-*/%]\s*[A-Za-z_0-9\(]|[+\-*/%]=|\*\*')
SAFEM = re.compile(r'\.\s*(?:add|sub|mul|div|mod|safeAdd|safeSub|safeMul|safeDiv)\s*\(')
ESCAPE = re.compile(r'\bunchecked\s*\{|\bassembly\s*\{')
LOOP = re.compile(r'\b(?:for|while)\s*\(|\bdo\s*\{')
PUSH = re.compile(r'\.\s*push\s*\(')
LEN_IN_LOOP = re.compile(r'\b(?:for|while)\s*\([^)\n]*\.\s*length')
BLOCK_CMP = re.compile(r'(?:\bnow\b|\bblock\s*\.\s*(?:timestamp|number|difficulty|coinbase|gaslimit|'
                       r'prevrandao)\b)[^;\n]*(?:[<>]=?|[=!]==?)|(?:[<>]=?|[=!]==?)[^;\n]*'
                       r'(?:\bnow\b|\bblock\s*\.\s*(?:timestamp|number)\b)')
BLOCK_ANY = re.compile(r'\bnow\b|\bblock\s*\.\s*\w+|\btx\s*\.\s*(?:origin|gasprice)\b')
RET_DROP = re.compile(r'^\s*(?!(?:require|assert|return|if|while|for|emit|revert)\b)'
                      r'[A-Za-z_][\w\.\[\]]*\s*(?:\.\s*\w+\s*)*\([^;\n]*\)\s*;', re.M)
ALLOW_W = re.compile(r'\b(?:_?allowances?|_?allowed|allowance)\b[^;\n=]*=(?!=)|\b_approve\s*\(')
DELEGATE = re.compile(r'\.\s*delegatecall\s*\(')
SELFDESTRUCT = re.compile(r'\b(?:selfdestruct|suicide)\s*\(')
TXORIGIN = re.compile(r'\btx\s*\.\s*origin\b')
PAYABLE = re.compile(r'\bpayable\b')
MODIFIERS = re.compile(r'\)\s*((?:[A-Za-z_]\w*(?:\([^)\n]*\))?\s+)*)(?:returns|\{)')
PARAMS = re.compile(r'^\s*function\s+\w*\s*\(([^)]*)\)', re.S)
PRE08 = re.compile(r'pragma\s+solidity\s*[^;]*?0\s*\.\s*([0-7])\s*\.', re.I)
PRE05 = re.compile(r'pragma\s+solidity\s*[^;]*?0\s*\.\s*([0-4])\s*\.', re.I)
VIS = ('public', 'external', 'internal', 'private')


def era_flags(file_head):
    return dict(era_pre08=int(bool(PRE08.search(file_head))),
                era_pre05=int(bool(PRE05.search(file_head))))


def predicates(body):
    """Layer 3a. Every value is 0/1 or a small count; nothing lexical."""
    m = HAZARD.search(body)
    after = body[m.end():] if m else ''
    nlines = body.count('\n') + 1
    pm = PARAMS.search(body)
    nparams = len([p for p in (pm.group(1).split(',') if pm else []) if p.strip()])
    mm = MODIFIERS.search(body)
    nmods = len([w for w in (mm.group(1).split() if mm else []) if w not in VIS
                 and w not in ('payable', 'view', 'pure', 'virtual', 'override', 'constant')])
    esc = int(bool(ESCAPE.search(body)))
    return {
        'has_hazard_call': int(bool(m)),
        'has_value_call': int(bool(VALUE_CALL.search(body))),
        'has_delegatecall': int(bool(DELEGATE.search(body))),
        'state_write_after_call': int(bool(m and STATE_W.search(after))),
        'n_state_writes': min(len(STATE_W.findall(body)), 8),
        'reen_guard': int(bool(REEN_GUARD.search(body))),
        'ac_guard': int(bool(AC_GUARD.search(body))),
        'has_arith': int(bool(ARITH.search(body))),
        'safemath_present': int(bool(SAFEM.search(body))),
        'escape_unchecked_or_asm': esc,
        'has_loop': int(bool(LOOP.search(body))),
        'loop_over_length': int(bool(LEN_IN_LOOP.search(body))),
        'loop_with_call_or_write': int(bool(LOOP.search(body) and
                                            (HAZARD.search(body) or STATE_W.search(body)))),
        'has_push': int(bool(PUSH.search(body))),
        'block_meta_any': int(bool(BLOCK_ANY.search(body))),
        'block_meta_in_compare': int(bool(BLOCK_CMP.search(body))),
        'tx_origin': int(bool(TXORIGIN.search(body))),
        'dropped_call_result': int(bool(RET_DROP.search(body))),
        'allowance_absolute_write': int(bool(ALLOW_W.search(body))),
        'selfdestruct': int(bool(SELFDESTRUCT.search(body))),
        'payable': int(bool(PAYABLE.search(body.split('{', 1)[0] if '{' in body else body))),
        'n_lines': min(nlines, 120),
        'n_params': min(nparams, 8),
        'n_modifiers': min(nmods, 5),
    }


def arith_unprotected(body, pre08):
    """The one predicate that needs the era: from 0.8 the compiler reverts on + - * / %, which G6
    settled is not IntegerOU (it cost 3 L1 to remove 495 false findings)."""
    if not ARITH.search(body):
        return 0
    esc = bool(ESCAPE.search(body))
    if not pre08 and not esc:
        return 0
    return 0 if (SAFEM.search(body) and not esc) else 1


# ---------------------------------------------------------------- family votes (layer 3b)
def family_votes(fired, fam_prec=None):
    """fired: ['Class/PID', ...]. Returns per class: how many DISTINCT mechanism families fired,
    and the fit-split precision of the strongest one.

    Families, not pattern ids: 22 rules are REEN_V10_* variants of one mechanism, and counting pids
    lets one mechanism agree with itself - the correlation that made Dawid-Skene misestimate rule
    sensitivity by 3-17x, and whose repair gave AccessControl 11x precision (G15)."""
    byc = {}
    for s in fired:
        cls, _, pid = s.partition('/')
        if not cls or pid in WITHDRAWN:
            continue
        byc.setdefault(cls, set()).add(family(pid))
    out = {}
    for cls, fams in byc.items():
        best = max((fam_prec or {}).get((cls, f), 0.0) for f in fams) if fam_prec else 0.0
        out[cls] = dict(n_families=len(fams), best_family_prec=best)
    return out


def row_features(cls, body, file_head, fired, fam_prec=None):
    """The full feature vector for one (function, class) pair."""
    f = predicates(body)
    f.update(era_flags(file_head))
    f['arith_unprotected'] = arith_unprotected(body, f['era_pre08'])
    votes = family_votes(fired, fam_prec)
    mine = votes.get(cls, dict(n_families=0, best_family_prec=0.0))
    f['own_n_families'] = min(mine['n_families'], 4)
    f['own_best_family_prec'] = mine['best_family_prec']
    f['other_classes_fired'] = min(len([c for c in votes if c != cls]), 6)
    f['other_families_total'] = min(sum(v['n_families'] for c, v in votes.items() if c != cls), 10)
    return f


FEATURE_ORDER = None    # filled on first use so the vector order is stable across corpora


def vectorise(feat):
    global FEATURE_ORDER
    if FEATURE_ORDER is None:
        FEATURE_ORDER = sorted(feat)
    return [float(feat.get(k, 0)) for k in FEATURE_ORDER]
