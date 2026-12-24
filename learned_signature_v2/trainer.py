"""Signature trainer v2: same rows, same protected registry and same family votes as learned_signature_v1, fewer families needed.

What v1 does: every conjunction of two atoms that occurs in discovery is a hypothesis, and the 5 % error is shared by all of them (2,080
for 64 atoms). A signature without a single error then still needs 67 families in the calibration fold (53 for 26 atoms).
What v2 does:
  1. discovery folds only: beam search for conjunctions with absent atoms allowed ("no check of the caller"), then covering: at most
     `shortlist` signatures per class, each explaining families the earlier ones miss;
     Then every condition has to earn its place (`simplify`): it is dropped unless the rows it keeps out are mostly wrong. Rows from
     version pairs (--pairs: a function before and after a fix, label 1 / 0) take part here, and only those of the discovery folds;
     Rows whose run gave no label (--undecided, label null) count as wrong here. Without them the search is blind to everything the
     runner cannot decide, and those are not a random part: a guard it cannot get past leaves no label, so `no check seen` looks clean;
  2. calibration folds 2-4 together, read once: only the shortlist is tested, so the 5 % is shared by at most `shortlist` hypotheses,
     with the exact binomial bound. Five hypotheses need 21 clean families in total, one needs 14. weight = the bound;
     The undecided families it fires on are counted beside that. More than `max_undecided` of all the fired ones: not accepted, because
     the bound then speaks for the smaller part only;
  3. a signature must beat its class: where most families are positive anyway, precision alone shows nothing;
  4. optional --audit folds, taken away from calibration: the bound must hold there again. That asks for the same families twice.
Nothing learned on folds 2+ flows back into 1. A signature that does not fire says nothing (never a negative label).

  python3 -m learned_signature_v2.trainer --input rows.jsonl.gz --protected-registry registry.json --output bank.json
"""
import argparse, collections, functools, json, math, sys
from pathlib import Path

import numpy as np

from learned_signature_v1.schema import ALLOWED_CLASSES, ProtectedRegistry, has_match_identity, sha256_file, sha256_json
from learned_signature_v1.trainer import _row, check_folds, read_jsonl


@functools.lru_cache(maxsize=None)
def lower_bound(right, n, alpha):
    """One-sided Clopper-Pearson lower bound: P(X >= right | n, bound) = alpha."""
    if right == 0: return 0.0
    if right == n: return alpha ** (1.0 / n)
    lg = math.lgamma
    tail = lambda p: sum(math.exp(lg(n + 1) - lg(i + 1) - lg(n - i + 1) + i * math.log(p) + (n - i) * math.log1p(-p)) for i in range(right, n + 1))
    lo, hi = 1e-12, 1 - 1e-12
    for _ in range(50):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if tail(mid) < alpha else (lo, mid)
    return lo


def families_needed(target, alpha, errors=0):
    """Smallest number of families, `errors` of them wrong, whose lower bound reaches target."""
    n = errors + 1
    while lower_bound(n - errors, n, alpha) < target: n += 1
    return n


class Table:
    """Rows of one class and some folds as a boolean matrix; votes are per family."""
    def __init__(self, rows, atoms):
        at = {a: i for i, a in enumerate(atoms)}
        self.X = np.zeros((len(rows), len(atoms)), dtype=bool)
        for i, r in enumerate(rows):
            for a in r['features']:
                if a in at: self.X[i, at[a]] = True
        self.y = np.array([r['label'] for r in rows], dtype=bool)
        ids = {}
        self.fam = np.array([ids.setdefault(r['family'], len(ids)) for r in rows], dtype=int)
        self.n = len(ids)

    def fires(self, conj):
        m = np.ones(len(self.y), dtype=bool)
        for i, want in conj: m &= self.X[:, i] == want
        return m

    def votes(self, mask):
        """(right, fired): a family is right only if all its fired rows are positive."""
        fired = np.bincount(self.fam[mask], minlength=self.n) > 0
        wrong = np.bincount(self.fam[mask & ~self.y], minlength=self.n) > 0
        return int((fired & ~wrong).sum()), int(fired.sum()), fired & ~wrong

    def base(self):
        """Votes of the empty signature: what always answering `positive` would score."""
        return self.votes(np.ones(len(self.y), dtype=bool))[:2]


def shortlist(D, names, size, max_all, max_none, beam, min_families, floor):
    """At most `size` conjunctions, from the discovery rows alone."""
    covered, out = np.zeros(D.n, dtype=bool), []
    literals = [(i, want) for i in range(len(names)) for want in (True, False)]
    seen_all = {}

    def score(conj):
        key = frozenset(conj)
        if key not in seen_all:
            right, n, good = D.votes(D.fires(conj)); seen_all[key] = (lower_bound(right, n, 0.05) if n else 0.0, right, good)
        return seen_all[key]

    while len(out) < size:
        frontier, best = [()], None
        for _ in range(max_all + max_none):
            grown = {}
            for c in frontier:
                used = {i for i, _ in c}
                for lit in literals:
                    if lit[0] in used or sum(w == lit[1] for _, w in c) >= (max_all if lit[1] else max_none): continue
                    k = c + (lit,); key = frozenset(k)
                    if key in grown: continue
                    bound, right, good = score(k)
                    new = int((good & ~covered).sum())
                    if new >= min_families: grown[key] = (bound, new, -len(k), tuple(sorted(k)))
            ranked = sorted(grown.values(), key=lambda x: (-round(x[0], 6), -x[1], x[3]))
            if not ranked: break
            for cand in ranked[:1]:
                if any(w for _, w in cand[3]) and (best is None or (round(cand[0], 3), cand[1]) > (round(best[0], 3), best[1])): best = cand
            frontier = [x[3] for x in ranked[:beam]]
        if best is None or best[0] < floor: break
        out.append(best[3]); covered |= score(best[3])[2]
    return out


def simplify(tables, conj, target):
    """Drop conditions that discovery gives no reason for. Votes on the rows a condition keeps out, summed over `tables`: none wrong, or
    right often enough to reach `target`, and the condition goes. The search prefers 23/23 with a chance condition to 24/25 without."""
    conj = tuple(conj)
    while len(conj) > 1:
        loose = []
        for lit in conj:
            rest = tuple(x for x in conj if x != lit)
            if not any(w for _, w in rest): continue
            right, n = map(sum, zip(*(t.votes(t.fires(rest) & ~t.fires(conj))[:2] for t in tables)))
            if right == n or right / n >= target: loose.append((right, -n, rest))
        if not loose: break
        conj = max(loose)[2]
    return conj


def train(rows, registry, target=0.80, shortlist_size=5, alpha=0.05, discovery=(0, 1), calibration=(2, 3, 4), audit=(), max_all=3, max_none=2,
          beam=12, min_discovery_families=8, slack=0.15, min_atom_families=4,
          pairs=(), simpler=True, undecided=(), max_undecided=0.5):
    rows = [_row(r) for r in rows]; check_folds(rows)
    if len(set(discovery) | set(calibration) | set(audit)) != len(discovery) + len(calibration) + len(audit): raise ValueError('folds overlap')
    clean = lambda rs: [r for r in rs if has_match_identity(r) and not registry.hits(r)]
    usable, pairs = clean(rows), [r for r in clean(map(_row, pairs)) if r['fold'] in discovery]
    unknown = clean(_row(dict(r, label=0)) for r in undecided); check_folds(usable + pairs + unknown)
    report, bank = dict(input_rows=len(rows), usable_rows=len(usable), classes={}), []
    for cls in ALLOWED_CLASSES:
        part = lambda folds: [r for r in usable if r['class_id'] == cls and r['fold'] in folds]
        d, c, u = part(discovery), part(calibration), part(audit)
        info = report['classes'][cls] = dict(rows=[len(d), len(c), len(u)], positive_families=[len({r['family'] for r in x if r['label'] == 1}) for x in (d, c, u)],
                                             families_needed_first=families_needed(target, alpha), families_needed=families_needed(target, alpha / shortlist_size), tested=[])
        if not d or not c: continue
        count = collections.Counter(a for f, a in {(r['family'], a) for r in d for a in r['features']})
        n_fam = len({r['family'] for r in d}); names = sorted(a for a, k in count.items() if min_atom_families <= k)
        open_rows = lambda folds: [r for r in unknown if r['class_id'] == cls and r['fold'] in folds]
        D, C, U = Table(d + open_rows(discovery), names), Table(c, names), Table(u, names)
        C_open = Table(c + open_rows(calibration), names)
        found = shortlist(D, names, shortlist_size, max_all, max_none, beam, min_discovery_families, target - slack)
        if simpler:
            tables = [D, Table([r for r in pairs if r['class_id'] == cls], names)]
            found = list(dict.fromkeys(tuple(sorted(simplify(tables, c, target))) for c in found))
        for conj in found:
            show = dict(all=[names[i] for i, w in conj if w], none=[names[i] for i, w in conj if not w])
            res = dict(show, discovery=D.votes(D.fires(conj))[:2])
            for key, table, share in [('calibration', C, len(found))] + ([('audit', U, len(found))] if audit else []):
                right, n, _ = table.votes(table.fires(conj)); b_right, b_n = table.base()
                res[key] = dict(right=right, families=n, bound=round(lower_bound(right, n, alpha / share), 4) if n else 0.0, base=round(b_right / b_n, 4) if b_n else 0.0)
            ok = lambda k: res[k]['bound'] >= target and res[k]['bound'] > res[k]['base']
            sure = {r['family'] for r, hit in zip(c, C.fires(conj)) if hit}
            left = {r['family'] for r, hit in zip(c + open_rows(calibration), C_open.fires(conj)) if hit} - sure
            res['undecided_families'] = len(left); clear = len(left) <= max_undecided * len(sure | left)
            res['calibrated'], res['accepted'] = ok('calibration'), ok('calibration') and clear and (not audit or ok('audit'))
            res['weight'] = round(min(res['calibration']['bound'], res['audit']['bound'] if audit else 1.0, 0.94), 3) if res['accepted'] else 0.0
            info['tested'].append(res)
            if res['accepted']:
                bank.append(dict(signature_id='LS2_' + sha256_json(dict({'class': cls}, **show))[:20], class_id=cls, weight=res['weight'], **show))
    report['parameters'] = dict(target=target, shortlist=shortlist_size, alpha=alpha, discovery=list(discovery), calibration=list(calibration), audit=list(audit),
                                max_all=max_all, max_none=max_none, beam=beam, simpler=simpler, undecided_rows=len(unknown), max_undecided=max_undecided, pair_rows=len(pairs), min_discovery_families=min_discovery_families, slack=slack)
    return bank, report


def fires(signature, features):
    f = set(features)
    return set(signature['all']) <= f and not f & set(signature['none'])


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--input', type=Path, required=True); ap.add_argument('--protected-registry', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True); ap.add_argument('--target', type=float, default=0.80); ap.add_argument('--shortlist', type=int, default=5)
    ap.add_argument('--audit', type=int, nargs='*', default=[])
    ap.add_argument('--pairs', type=Path, help='rows of functions before (label 1) and after (label 0) a fix')
    ap.add_argument('--undecided', type=Path, help='rows whose label could not be found out')
    a = ap.parse_args(); registry = ProtectedRegistry.load(a.protected_registry)
    bank, report = train(read_jsonl(a.input), registry, a.target, a.shortlist, calibration=tuple(f for f in (2, 3, 4) if f not in a.audit), audit=tuple(a.audit),
                         pairs=read_jsonl(a.pairs) if a.pairs else (), undecided=read_jsonl(a.undecided) if a.undecided else ())
    out = dict(version='signature-bank-v2.2', use='weak positive training labels only', input_sha256=sha256_file(a.input), registry_id=registry.registry_id, signatures=bank, report=report)
    a.output.write_text(json.dumps(out, indent=1, sort_keys=True) + '\n'); print(len(bank), 'signatures accepted')


if __name__ == '__main__': main()
