"""Draw the label-precision audit sample: for every class, up to N random SAFE positives (stratified by tier), written as
a review sheet. A reviewer marks each row OK / WRONG / UNSURE; review_score.py then reports precision with a Wilson 95% CI.
This audits the dataset; it never creates training labels.
Usage: python3 -I pick_by_class/review_sample.py [--n 60] [--seed 20261206]
Output: <dir of picks>/review_v1.* (or review_v2.* when --picks is the gated2 file): .md readable, .tsv with a verdict column"""
import os, gzip, json, random, argparse, collections
HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser(); ap.add_argument('--n', type=int, default=60); ap.add_argument('--seed', type=int, default=20261206)
ap.add_argument('--picks', default=os.path.join(HERE, 'out', 'picks_v1.jsonl.gz')); a = ap.parse_args()
rows = [json.loads(l) for l in gzip.open(a.picks, 'rt')]
rng = random.Random(a.seed); by = collections.defaultdict(list)
for r in rows:
    if r['label'] == 1 and r['status'] == 'safe' and r['cls'] != 'OtherLogic': by[r['cls']].append(r)
tag = 'v3' if 'gated3' in a.picks else ('v2' if 'gated2' in a.picks else 'v1')
out_md = open(os.path.join(os.path.dirname(a.picks), 'review_%s.md' % tag), 'w'); out_tsv = open(os.path.join(os.path.dirname(a.picks), 'review_%s.tsv' % tag), 'w')
out_tsv.write('id\tclass\ttier\tsource\tref\tverdict\tnote\n')
for c in sorted(by):
    xs = by[c]; rng.shuffle(xs); tiers = collections.defaultdict(list)
    for r in xs: tiers[r['tier']].append(r)
    pick = []
    while len(pick) < min(a.n, len(xs)):                       # round-robin over tiers so every tier is audited
        for t in sorted(tiers):
            if tiers[t] and len(pick) < a.n: pick.append(tiers[t].pop())
    out_md.write('\n# %s (%d of %d safe positives)\n' % (c, len(pick), len(xs)))
    for r in pick:
        out_md.write('\n## %s | %s | %s | %s | %s L%d-%d | %s\n```solidity\n%s\n```\n' % (r['id'], c, r['tier'], r['source'], r['func'], r['ls'], r['le'],
                     r['ref'], r['code'][:4000]))
        out_tsv.write('%s\t%s\t%s\t%s\t%s\t\t\n' % (r['id'], c, r['tier'], r['source'], r['ref']))
print('wrote', sum(min(a.n, len(v)) for v in by.values()), 'rows for', len(by), 'classes')
