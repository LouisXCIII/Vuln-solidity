"""narrow.py (2026-12-23) - the shapes of v14, v15 and v16 with the best record, under a switch of their own.

Kept: every shape with at least 10 alerts and at least 98 % confirmed over the graded samples 3, 4, 8 and 9 (table in PREREG_round5.md, round 10).
Round 7 is left out of that count because its grading was not valid. The choice was made after seeing those samples, so they say nothing about the
precision of this set; only a later measurement does.

Nothing is removed: all other shapes stay in ctu_ac.py, ac_more.py and ac_v16.py behind their own flags. This file changes none of them.
Flag RULES_CTU_AC_NARROW (default 0). Usage as in ctu_ac.py.
"""
import os

import facts as F
import ctu_ac
import ac_more
import ac_v16

PIDS = ('ACC_V15_OPEN_SETTER', 'ACC_V15_LONE_SETTER', 'ACC_V14_BURN_OTHERS', 'ACC_V14_SPEND_APPROVAL', 'ACC_V16_ETH_OUT', 'CTU_V14_ARB_CALL')
CLASS = {p: 'CallToUnknown' if p.startswith('CTU') else 'AccessControl' for p in PIDS}


def enabled():
    return os.environ.get('RULES_CTU_AC_NARROW', '0') == '1'


def findings(unit):
    return [f for rules in (ctu_ac, ac_more, ac_v16) for f in rules.findings(unit) if f['pid'] in PIDS]


def analyze(sources, compiler=None, remappings=(), timeout=60):
    unit, why = F.load(sources, compiler, remappings, timeout)
    if unit is None:
        return None, why
    out = {n: [] for n in sources}
    for f in findings(unit):
        out[f['fn_file']].append(f)
    return out, why


def detect(facts, ls, le, on=None):
    if not (enabled() if on is None else on):
        return []
    return sorted({f['pid'] for f in facts or [] if ls <= f['fn_line'] <= le})
