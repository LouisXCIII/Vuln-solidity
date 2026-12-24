"""Decide which learned signatures may add WEAK training labels, and with what weight. Nothing here counts towards the 98 % goal.

1. prepare   Keep only rows whose label came from somewhere other than our own rules, and remove rule atoms (R:, RK:) from the features.
             A signature trained on labels made by rule X, with "rule X fired" as a feature, scores near 100 % by repeating rule X.
2. (train with learned_signature_v1.trainer as on main since 322a706; the version in the zip needs signature_v1_trainer_fix.patch; it uses folds 0-2 only)
3. gate      Judge each signature on folds the trainer never read. One family = one vote, right only if all its fired rows are positive.
             ACCEPT if the one-sided lower bound (5 % shared by all signatures of the class) reaches --min-lcb, no single label source
             carries the result, and it finds enough families that the current weak labels miss. The bound must also hold on those new
             families alone: rows sent to a judge because a rule fired only show how good that rule is. weight = the smaller bound.
             Anything else gets weight 0. A signature that does not fire says nothing: never write a negative label from it.

  python3 -m accept_signatures prepare --rows signature_rows.jsonl.gz --tiers TIER [TIER ...] --out rows_clean.jsonl.gz
  python3 -m accept_signatures gate --rows rows_clean.jsonl.gz --bank signature_bank.json --out signature_gate.json
Run with PYTHONPATH holding both this folder and the folder that contains learned_signature_v1/.
Row fields used beyond the trainer's own: label_tier, label_source, and weak_label (1 if any current rule fires on the row, or the row was
sent to its judge because a rule fired).
"""
import argparse, collections, gzip, json, math

OWN_RULES = ('R:', 'RK:')


def read(path):
    with (gzip.open if path.endswith('.gz') else open)(path, 'rt', encoding='utf-8') as f: return [json.loads(x) for x in f if x.strip()]


def write(path, rows):
    with (gzip.open if path.endswith('.gz') else open)(path, 'wt', encoding='utf-8') as f:
        for r in rows: f.write(json.dumps(r, ensure_ascii=False, sort_keys=True) + '\n')


def lower_bound(right, n, alpha=0.05):
    """One-sided Clopper-Pearson lower bound."""
    if right == 0: return 0.0
    lg = math.lgamma
    tail = lambda p: sum(math.exp(lg(n + 1) - lg(i + 1) - lg(n - i + 1) + i * math.log(p) + (n - i) * math.log1p(-p)) for i in range(right, n + 1))
    lo, hi = 0.0, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        if mid in (0.0, 1.0): break
        lo, hi = (mid, hi) if tail(mid) < alpha else (lo, mid)
    return lo


def prepare(rows, tiers):
    kept = []
    for r in rows:
        if r.get('label_tier') not in tiers: continue
        key = 'features' if 'features' in r else 'feats'
        kept.append(dict(r, **{key: [a for a in r[key] if not a.startswith(OWN_RULES)]}))
    return kept


def votes(rows):
    right = {}
    for r in rows: right[r['family']] = right.get(r['family'], True) and int(r['label']) == 1
    return right


def gate(rows, signatures, folds=(3, 4), min_lcb=0.80, min_new=0.10):
    """signatures: [(id, class, fires(row))] -> [verdict dict]"""
    per_class, out = collections.Counter(c for _, c, _ in signatures), []
    held = [r for r in rows if r['fold'] in folds]
    for sid, cls, fires in signatures:
        mine = [r for r in held if r.get('class_id', r.get('cls')) == cls]
        fired = [r for r in mine if fires(r)]
        v = votes(fired); n, right = len(v), sum(v.values()); alpha = 0.05 / per_class[cls]
        lcb = lower_bound(right, n, alpha) if n else 0.0
        sources = collections.defaultdict(list)
        for r in fired: sources[r.get('label_source')].append(r)
        negatives = {r.get('label_source') for r in mine if int(r['label']) == 0}
        two_sided = [r for r in fired if r.get('label_source') in negatives]            # a source with positives only cannot show a false alert
        new = len({r['family'] for r in fired if not r.get('weak_label')}) / n if n else 0.0
        why = []
        if lcb < min_lcb: why.append('lower bound %.3f < %.2f (%d/%d families)' % (lcb, min_lcb, right, n))
        if len(two_sided) < len(fired): why.append('%d fired rows come from sources without negatives' % (len(fired) - len(two_sided)))
        if len(sources) < 2: why.append('only one label source')
        else:
            for s in sources:
                w = votes([r for r in fired if r.get('label_source') != s])
                if w and sum(w.values()) / len(w) < min_lcb: why.append('precision %.2f without source %s' % (sum(w.values()) / len(w), s))
        if any('weak_label' not in r for r in fired): why.append('weak_label missing, so repetition of current labels is unknown')
        elif new < min_new: why.append('repeats current labels: only %.0f%% of families are new' % (100 * new))
        else:                                                                           # rows picked because a rule fired can hide a bad signature
            w = votes([r for r in fired if not r['weak_label']]); lcb_new = lower_bound(sum(w.values()), len(w), alpha)
            lcb = min(lcb, lcb_new)
            if lcb_new < min_lcb: why.append('lower bound %.3f < %.2f where no current rule fires (%d/%d families)' % (lcb_new, min_lcb, sum(w.values()), len(w)))
        out.append(dict(signature_id=sid, class_id=cls, families=n, right=right, lower_bound=round(lcb, 4), new_share=round(new, 3),
                        accept=not why, weight=0.0 if why else round(lcb, 3), why=why))
    return out


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('prepare'); p.add_argument('--rows', required=True); p.add_argument('--tiers', nargs='+', required=True); p.add_argument('--out', required=True)
    g = sub.add_parser('gate'); g.add_argument('--rows', required=True); g.add_argument('--bank', required=True); g.add_argument('--out', required=True)
    g.add_argument('--folds', type=int, nargs='+', default=[3, 4]); g.add_argument('--min-lcb', type=float, default=0.80)
    a = ap.parse_args(); rows = read(a.rows)
    if a.cmd == 'prepare':
        kept = prepare(rows, set(a.tiers)); write(a.out, kept)
        print('kept', len(kept), 'of', len(rows)); print('tiers in the input:', dict(collections.Counter(r.get('label_tier') for r in rows)))
        for k, n in sorted(collections.Counter((r.get('class_id', r.get('cls')), r['fold'], int(r['label'])) for r in kept).items()): print(*k, n)
        return
    from pathlib import Path
    from learned_signature_v1.schema import load_signature_bank
    from learned_signature_v1.trainer import sanitized_features
    bank = load_signature_bank(Path(a.bank))
    used = set(bank.discovery_folds) | {bank.calibration_fold}
    if used & set(a.folds): raise SystemExit('folds %s were used to train the bank' % sorted(used & set(a.folds)))
    sigs = [(s.signature_id, s.class_id, lambda r, s=s: s.fires(sanitized_features(r, s.class_id))) for s in bank.signatures]
    if any(x.startswith(OWN_RULES) for s in bank.signatures for x in s.all_atoms): raise SystemExit('the bank uses rule atoms: train it on the output of `prepare`')
    out = gate(rows, sigs, tuple(a.folds), a.min_lcb)
    with open(a.out, 'w') as f: json.dump(dict(bank_hash=bank.bank_hash, folds=a.folds, min_lcb=a.min_lcb, use='weak training labels only', signatures=out), f, indent=1)
    for r in out: print('ACCEPT' if r['accept'] else 'reject', r['class_id'], r['signature_id'], 'weight', r['weight'], '; '.join(r['why']))
    print(sum(r['accept'] for r in out), 'of', len(out), 'accepted')


if __name__ == '__main__': main()
