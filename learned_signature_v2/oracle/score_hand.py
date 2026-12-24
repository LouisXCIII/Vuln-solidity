"""Score hand_signatures.json on a new set of files. Functions that also occur (or nearly occur, 5-gram Jaccard >= 0.7) in the
development output are left out. Alerts whose run stayed undecided are listed: they are not in the precision.
usage: score_hand.py PACKAGES --dev DEV.jsonl ... --new NEW.jsonl ...
"""
import argparse, collections, hashlib, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.dirname(os.path.dirname(HERE))]
import experiment as X, label_by_running as L
from learned_signature_v2.trainer import fires, lower_bound


def functions(pool, files):
    raw = sorted((json.loads(l) for f in files for l in open(f)), key=lambda d: hashlib.sha256(d['file'].encode()).hexdigest())
    for d in raw:
        name, path = re.match(r'(@?[^@]+@[^/]+)/(.*)', d['file']).groups(); n, v = name.rsplit('@', 1)
        src = L.strip(pool.load(pool.index[n][v])['sol'][path]) if d['rows'] else ''
        for r in d['rows']: yield dict(r, file=d['file'], family=d['scope'], grams=X.grams(src, r['line']))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('packages'); ap.add_argument('--dev', nargs='+'); ap.add_argument('--new', nargs='+'); a = ap.parse_args()
    pool, sigs = L.Pool(a.packages), json.load(open(os.path.join(os.path.dirname(HERE), 'hand_signatures.json')))['signatures']
    index, sizes, left_out, out = collections.defaultdict(list), [], collections.Counter(), collections.defaultdict(list)
    def known(r):
        near = collections.Counter(j for g in r['grams'] for j in index[r['class_id'], g])
        return any(c / (len(r['grams']) + sizes[j] - c) >= 0.7 for j, c in near.items())
    def remember(r):
        for g in r['grams']: index[r['class_id'], g].append(len(sizes))
        sizes.append(len(r['grams']))
    for r in functions(pool, a.dev): remember(r)
    for r in functions(pool, a.new):
        if known(r): left_out[r['class_id']] += 1; continue
        remember(r); out[r['class_id']].append(r)
    print('left out as copies', dict(left_out))
    for s in sigs:
        rows = out[s['class_id']]; hit = [r for r in rows if fires(s, r['atoms_typed'])]; decided = [r for r in hit if r['label'] is not None]; fam = {}
        for r in decided: fam[r['family']] = fam.get(r['family'], True) and r['label'] == 1
        right = sum(fam.values())
        print(json.dumps(dict(signature=s['signature_id'], functions=len(rows), decided=sum(r['label'] is not None for r in rows), positives=sum(r['label'] == 1 for r in rows), alerts=len(hit),
                              alerts_decided=len(decided), right=sum(r['label'] for r in decided), families='%d/%d' % (right, len(fam)), bound=round(lower_bound(right, len(fam), 0.05), 3) if fam else None)))
        for r in rows:
            f = fires(s, r['atoms_typed'])
            if f or r['label'] == 1: print('  ', {(True, 1): 'right', (True, 0): 'WRONG', (True, None): 'undecided', (False, 1): 'missed'}[f, r['label']], r['res'], r['file'], r['contract'], r['function'], r['line'])


if __name__ == '__main__': main()
