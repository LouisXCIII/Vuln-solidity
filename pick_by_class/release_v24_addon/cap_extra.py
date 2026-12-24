#!/usr/bin/env python3
"""Extra SAFE rows of one class without a new era shortcut (made for the IntegerOU oracle rows of the local session).

  python3 -I cap_extra.py --train TRAIN.jsonl.gz --extra-ids IDS.txt --cls IntegerOU --weight 0.88 --out FACTORS.jsonl

TRAIN rows need: id, cls, label, weight, era (or ge08). IDS.txt names the rows judged SAFE; only those functions, never a whole file.
Solidity 0.8 checks arithmetic by itself, so nearly every 0.8 function is SAFE for IntegerOU. Added at full weight such rows teach
"0.8 means safe". So inside each era the extra rows may bring the SAFE weight of the class up to the same SAFE : VULN ratio at most as the
era that has the lowest ratio after all extra rows are counted; an era without VULN weight gets nothing.
Prints weights per era and the AUC of era alone before, uncapped and capped. FACTORS.jsonl: {id, weight}. Writes no training file."""
import argparse, collections, gzip, json, sys


def auc(m):
    """AUC of 'era' as the only feature, weighted: eras ordered by their share of VULN."""
    e = sorted((k for k in m if sum(m[k])), key=lambda k: m[k][1] / sum(m[k])); n, p = (sum(m[k][y] for k in e) for y in (0, 1)); below = s = 0.0
    for k in e: s += m[k][1] * (below + m[k][0] / 2); below += m[k][0]
    return s / (n * p) if n and p else None


def plan(rows, extra, cls, weight):
    m = collections.defaultdict(lambda: [0.0, 0.0]); x = collections.Counter(); ids = collections.defaultdict(list)
    for r in rows:
        if r['cls'] != cls: continue
        e = r.get('era') or {'True': 'new', 'False': 'old'}.get(str(r.get('ge08')), 'unknown')
        if r['id'] in extra: x[e] += weight; ids[e].append(r['id'])
        elif float(r['weight']): m[e][int(r['label'])] += float(r['weight'])
    ratio = min(((m[e][0] + x[e]) / m[e][1] for e in m if m[e][1]), default=0)
    out, capped = [], {e: list(v) for e, v in m.items()}
    for e in ids:
        room = max(0.0, ratio * m[e][1] - m[e][0]) if e in m else 0.0; w = min(weight, room / len(ids[e])) if ids[e] else 0
        capped.setdefault(e, [0.0, 0.0])[0] += w * len(ids[e]); out += [dict(id=i, weight=round(w, 4)) for i in ids[e]]
    full = {e: [m[e][0] + x[e], m[e][1]] for e in set(m) | set(x)}
    return out, dict(m), full, capped


def main():
    ap = argparse.ArgumentParser(); [ap.add_argument(k, required=True) for k in ('--train', '--extra-ids', '--cls', '--out')]; ap.add_argument('--weight', type=float, required=True); a = ap.parse_args()
    rows = [json.loads(l) for l in (gzip.open(a.train, 'rt') if a.train.endswith('.gz') else open(a.train))]; extra = set(open(a.extra_ids).read().split())
    lost = extra - {r['id'] for r in rows if r['cls'] == a.cls}; wrong = [r['id'] for r in rows if r['id'] in extra and r['cls'] == a.cls and int(r['label'])]
    if lost or wrong: sys.exit('refused: %d ids are not rows of %s, %d are labelled VULN there' % (len(lost), a.cls, len(wrong)))
    out, *ms = plan(rows, extra, a.cls, a.weight)
    for name, m in zip(('before', 'extra rows at full weight', 'extra rows capped'), ms):
        s = auc(m); print('%-26s era AUC %s   [SAFE, VULN] %s' % (name, 'n/a' if s is None else round(s, 3), {k: [round(v, 1) for v in m[k]] for k in sorted(m)}))
    open(a.out, 'w').writelines(json.dumps(x) + '\n' for x in out)


if __name__ == '__main__': main()
