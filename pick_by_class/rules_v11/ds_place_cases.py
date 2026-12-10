"""Cases for the DAppSCAN annotation placement of G38.

What is asserted. `_dappscan_lines` splits a `lineNumber` field into PIECES and returns one line group
per piece; the matcher places each group on its own and, when one group straddles several function spans
while naming one of them, keeps the named span alone.

The two shapes that must not be confused:
  'L39-L57'            one region the auditor pointed at -> ONE finding, even over three functions
  'L61, 68, 76'        three places the auditor listed   -> THREE findings, in three functions
Both appear in DAppSCAN; before G38 both became "one annotated function per function touched", so the
first shape manufactured misses no rule could ever fix (recoverable-wallet.sol alone produced 8
annotated TOD functions from 2 audit comments, 7 of them recorded as misses).

Run: python3 -I pick_by_class/rules_v11/ds_place_cases.py
"""
import os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ext_measure as E

# ---------------------------------------------------------------- _dappscan_lines: the piece structure
LINE_CASES = [
    # (lineNumber field, expected sorted lines, expected groups)
    ('L39-L57',            list(range(39, 58)),            [list(range(39, 58))]),
    ('L120 - L135',        list(range(120, 136)),          [list(range(120, 136))]),
    ('L115 - L159',        list(range(115, 160)),          [list(range(115, 160))]),
    ('L692',               [692],                          [[692]]),
    ('L120,134',           [120, 134],                     [[120], [134]]),
    ('L99, L111, L153',    [99, 111, 153],                 [[99], [111], [153]]),
    ('L61、68、76',         [61, 68, 76],                   [[61], [68], [76]]),
    ('L56-77, 95-113',     list(range(56, 78)) + list(range(95, 114)),
                           [list(range(56, 78)), list(range(95, 114))]),
    ('L572-575,586-590',   list(range(572, 576)) + list(range(586, 591)),
                           [list(range(572, 576)), list(range(586, 591))]),
    # 'L120-35' is L120 to L135: a short second number is a suffix of the first
    ('L120-35',            list(range(120, 136)),          [list(range(120, 136))]),
    # a whole-file / whole-contract pointer yields nothing to place
    # G39: the marker comment itself as the location. The SWC number is not a line number.
    ('// SWC-114-Transaction Order Dependence', [], []),
    ('// SWC-116-Block values as a proxy for time', [], []),
    ('SWC-104', [], []),
    ('swc 107', [], []),
    # a taxonomy token AND a real location: the location survives
    ('SWC-114: L39-L57', list(range(39, 58)), [list(range(39, 58))]),
    ('// SWC-104-Unchecked Call Return Value: L120,134', [120, 134], [[120], [134]]),
    ('the whole contract',  [],                            []),
    # a range longer than max_range is dropped, not expanded, and leaves no group behind
    ('L10-L400',           [],                             []),
]

def check_lines():
    bad = 0
    for raw, want_lines, want_groups in LINE_CASES:
        lines, _fl, _wide, groups = E._dappscan_lines(raw, 50)
        ok = (lines == want_lines and groups == want_groups)
        bad += not ok
        print('%-5s %-42s -> %d lines, %d group(s)%s' %
              ('ok' if ok else 'FAIL', repr(raw), len(lines), len(groups),
               '' if ok else '  want %d lines %d groups' % (len(want_lines), len(want_groups))))
    return bad

# ---------------------------------------------------------------- placement: region vs list of places
def place(groups, spans, fn):
    """The matcher's placement, isolated: -> set of function spans this annotation lands on."""
    bynames = collections.defaultdict(set)
    for n, s, t in spans:
        bynames[str(n)].add((s, t))
    out = set()
    for g in groups:
        got = set()
        for ln in g['lines']:
            hit = [(s, t) for _n, s, t in spans if s <= ln <= t]
            if hit:
                got.add(min(hit, key=lambda st: st[1] - st[0]))
        if len(got) > 1 and g.get('fn'):
            inter = got & bynames.get(g['fn'], set())
            if len(inter) == 1:
                got = inter
        out |= got
    return out

# recoverable-wallet.sol, the file that made this visible
RW = [('start_ownership_transfer', 39, 43), ('cancel_ownership_transfer', 45, 49),
      ('accept_ownership', 51, 56),
      ('add_recovery_address', 90, 94), ('remove_recovery_address', 96, 99),
      ('start_recovery', 101, 115), ('cancel_recovery', 117, 120), ('finish_recovery', 122, 130)]
# Crowdfund.sol-like: one name, six listed lines, five functions
CF = [('duringCrowdfund', 60, 63), ('f2', 66, 70), ('f3', 75, 78), ('f4', 152, 164), ('f5', 171, 182)]
# two functions of the same name in one file (an overload, or two contracts) - the name cannot decide
OV = [('deposit', 54, 61), ('deposit', 66, 73), ('other', 80, 90)]

PLACE_CASES = [
    # (label, lineNumber, function name, spans, expected number of annotated functions, expected names)
    ('region over 3 functions, names one', 'L39-L57', 'start_ownership_transfer', RW, 1,
     {(39, 43)}),
    ('region over 5 functions, names one', 'L88-L128', 'add_recovery_address', RW, 1, {(90, 94)}),
    ('region, name NOT in the region', 'L39-L57', 'finish_recovery', RW, 3,
     {(39, 43), (45, 49), (51, 56)}),
    ('region, no name at all', 'L39-L57', None, RW, 3, {(39, 43), (45, 49), (51, 56)}),
    ('region inside ONE function', 'L101-L115', 'start_recovery', RW, 1, {(101, 115)}),
    ('list of 6 places, 5 functions', 'L61、68、76、162、173、180', 'duringCrowdfund', CF, 5,
     {(60, 63), (66, 70), (75, 78), (152, 164), (171, 182)}),
    ('list of 2 ranges, 2 functions', 'L39-43,51-56', 'start_ownership_transfer', RW, 2,
     {(39, 43), (51, 56)}),
    ('ambiguous name: both spans kept', 'L54-73', 'deposit', OV, 2, {(54, 61), (66, 73)}),
    ('ambiguous name, region wider', 'L54-90', 'deposit', OV, 3, {(54, 61), (66, 73), (80, 90)}),
    ('single line, name ignored', 'L692', 'liquidate', RW, 0, set()),
    ('lines outside every function', 'L200-L210', 'start_recovery', RW, 0, set()),
]

def check_place():
    bad = 0
    for label, raw, fn, spans, want_n, want in PLACE_CASES:
        _l, _f, _w, groups = E._dappscan_lines(raw, 50)
        got = place([dict(lines=g, fn=fn) for g in groups], spans, fn)
        ok = (got == want)
        bad += not ok
        print('%-5s %-38s %-26s -> %d function(s)%s' %
              ('ok' if ok else 'FAIL', label, repr(raw), len(got),
               '' if ok else '  want %s got %s' % (sorted(want), sorted(got))))
    return bad

if __name__ == '__main__':
    print('--- _dappscan_lines')
    b1 = check_lines()
    print('--- placement')
    b2 = check_place()
    n = len(LINE_CASES) + len(PLACE_CASES)
    print('\n%d/%d pass' % (n - b1 - b2, n))
    sys.exit(1 if (b1 or b2) else 0)
