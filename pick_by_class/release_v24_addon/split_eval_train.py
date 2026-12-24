"""Split graded clone families between evaluation and training, before anybody sees a model score.
IN: jsonl, one line per family: {"family", "label" ("1"/"0"), "source" (rule or tier), "era"}. The same share of every (label, source, era) cell goes to evaluation;
inside a cell the order is sha256(SALT + family), so nobody picks and a rerun gives the same answer. A family is never cut: all its rows go where the family goes.
Usage: split_eval_train.py IN OUT --eval 51 [--salt v24-dos-split]"""
import argparse, collections, hashlib, json, sys


def split(rows, n_eval, salt='v24-dos-split'):
    if len({r['family'] for r in rows}) != len(rows): sys.exit('refused: a family appears twice')
    if not 0 < n_eval < len(rows): sys.exit('refused: --eval must be between 1 and the number of families')
    key = lambda r: hashlib.sha256((salt + r['family']).encode()).hexdigest()
    cells = collections.defaultdict(list)
    for r in rows: cells[str(r['label']), str(r['source']), str(r['era'])].append(r)
    want = {c: len(v) * n_eval / len(rows) for c, v in cells.items()}; take = {c: int(w) for c, w in want.items()}
    for c in sorted(want, key=lambda c: (take[c] - want[c], c))[:n_eval - sum(take.values())]: take[c] += 1   # largest remainder
    ev = {r['family'] for c, v in cells.items() for r in sorted(v, key=key)[:take[c]]}
    return [dict(r, part='eval' if r['family'] in ev else 'train') for r in rows]


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('inp'); ap.add_argument('out'); ap.add_argument('--eval', type=int, required=True); ap.add_argument('--salt', default='v24-dos-split'); a = ap.parse_args()
    R = split([json.loads(l) for l in open(a.inp, encoding='utf-8') if l.strip()], a.eval, a.salt)
    with open(a.out, 'w', encoding='utf-8') as f: f.writelines(json.dumps(r, ensure_ascii=False) + '\n' for r in R)
    for k, v in sorted(collections.Counter((r['part'], str(r['label']), str(r['source']), str(r['era'])) for r in R).items()): print(*k, v)
