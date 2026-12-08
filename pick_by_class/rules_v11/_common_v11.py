"""_common_v11.py - row loading, dev/hold split and binomial CIs shared by the rules_v11 measurement scripts.

Identical row set, exclusions and split function as pick_by_class/rules_v10/measure_rules.py and rescore.py, so numbers are
comparable with RULES_*.md. Pure Python: no numpy, no scipy (the original machine has neither).

Dataset root: $DATASET_ROOT, default = the original machine's path.
"""
import os, sys, json, gzip, math, hashlib, collections

D = os.environ.get('DATASET_ROOT', '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset')

CLS = ['IntegerOU', 'Timestamp', 'TOD', 'UnusedReturn', 'DoS', 'AccessControl', 'Reentrancy', 'DoSGas', 'CallToUnknown']

EXCLUSIONS = ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv',
              'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv',
              'pick_by_class/expand_v1/exclusions_tokid_v1.tsv')

TRAINSET = 'pick_by_class/expand_v1/trainset_v1.jsonl.gz'
UNITS = 'pick_by_class/expand_v1/slices/units.jsonl.gz'


def chdir_root():
    os.chdir(D)
    if D not in sys.path:
        sys.path.insert(0, D)


def excluded_ids():
    X = set()
    for p in EXCLUSIONS:
        if not os.path.exists(p):
            print('warn: missing exclusion list %s' % p, file=sys.stderr)
            continue
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    return X


def load_rows():
    """Trainset rows minus every exclusion list. Same as measure_rules.py."""
    X = excluded_ids()
    return [r for r in map(json.loads, gzip.open(TRAINSET, 'rt')) if r['id'] not in X]


def row_to_file():
    """row id -> source file sha, via the slice builder's own row->file resolution."""
    U2R = collections.defaultdict(set)
    for l in gzip.open(UNITS, 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []):
            U2R[u['file_sha']].add(lb['row_id'])
    return {rid: f for f, rs in U2R.items() for rid in rs}


def load_findings(tag):
    p = 'pick_by_class/rules_v10/%s/findings.jsonl.gz' % tag
    return {o['sha']: o for o in map(json.loads, gzip.open(p, 'rt'))}


def group_key(row):
    """Canonical grouping key. `group` in the trainset is family union near-duplicate cluster and may be a list
    (expand_v1/build_trainset_slices.py:399 handles both shapes), so it is canonicalised here."""
    g = row.get('group')
    if isinstance(g, (list, tuple)):
        return '|'.join(sorted(map(str, g)))
    return str(g)


def split_of(row, by='family'):
    """dev = folds 0-2 (rules may be tuned on it), hold = folds 3-4 (report only).

    by='family' reproduces rules_v10/measure_rules.py:83 exactly, so numbers stay comparable with RULES_*.md.
    by='group' is the leak-free variant. The project's own splitting rule is `group` = project family UNION
    near-duplicate cluster (HANDOFF.md section 2), not `family`: splitting on `family` lets a MinHash near-duplicate
    of a dev contract sit in hold, which biases every hold column in RULES_*.md upward. Both are reported so the
    size of that bias is visible instead of assumed.
    """
    k = str(row.get('family')) if by == 'family' else group_key(row)
    return 'dev' if int(hashlib.md5(k.encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def norm_cls(c):
    return 'UnusedReturn' if c == 'UncheckedCall' else c


def era(row):
    """Compiler era of the row, for the pragma shortcut check (PLAN risk 7.1)."""
    g = row.get('ge08')
    if g is None:
        return 'unknown'
    return 'ge08' if g in (1, True, '1', 'true', 'True') else 'lt08'


# ---------------------------------------------------------------- binomial CIs

def wilson(x, n, z=1.95996398454):
    """Two-sided Wilson score interval for x successes in n trials."""
    if n == 0:
        return (0.0, 1.0)
    p = x / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


def _log_binom_tail_ge(x, n, p):
    """log P(X >= x) for X ~ Bin(n, p), computed in log space."""
    if p <= 0.0:
        return 0.0 if x <= 0 else -float('inf')
    if p >= 1.0:
        return 0.0
    lp, lq = math.log(p), math.log1p(-p)
    lc = math.lgamma(n + 1)
    terms = []
    for k in range(x, n + 1):
        terms.append(lc - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * lp + (n - k) * lq)
    m = max(terms)
    return m + math.log(sum(math.exp(t - m) for t in terms))


def cp_lower(x, n, alpha=0.05):
    """Clopper-Pearson one-sided lower confidence bound for a proportion (exact, bisection).

    This is the bound a '99% precision' claim has to clear: with zero observed errors it needs n >= 299.
    """
    if n == 0 or x == 0:
        return 0.0
    if x == n:
        return alpha ** (1.0 / n)
    lo, hi, target = 0.0, x / n, math.log(alpha)
    for _ in range(80):
        mid = (lo + hi) / 2
        if _log_binom_tail_ge(x, n, mid) < target:
            lo = mid
        else:
            hi = mid
    return lo


def fmt(v, nd=3):
    return '-' if v is None else ('%.*f' % (nd, v))
