"""Turn the output of label_by_running.py into signature rows and compare trainer v1 / v2 on token atoms / typed atoms.

Families are npm scopes, folds are sha256(scope) mod 5. A function whose tokens are a near copy (5-gram Jaccard >= 0.7, names replaced)
of one already kept in another family is dropped, so a fork cannot sit on both sides of the split.
usage: experiment.py PACKAGES OUTDIR label_output.jsonl ...
"""
import collections, gzip, hashlib, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [HERE, os.path.dirname(os.path.dirname(HERE))]
import label_by_running as L
from learned_signature_v1.schema import ProtectedRegistry
from learned_signature_v1.trainer import train_bank
from learned_signature_v2 import trainer as V2


def grams(src, line):
    """Hashed 5-grams of the function that starts at (or contains) `line` of the comment-free source."""
    lines = src.split('\n'); start = line - 1
    while start > 0 and not re.search(r'\b(function|constructor|fallback|receive)\b', lines[start]): start -= 1
    text, depth, end = '\n'.join(lines[start:start + 400]), 0, None
    for i, ch in enumerate(text):
        depth += (ch == '{') - (ch == '}')
        if ch == '}' and depth <= 0: end = i + 1; break
    toks = [t if t in L.KW or not re.match(r'[A-Za-z_$"\']', t) else 'N' for t in L.TOK.findall(text[:end])]
    return {hash(tuple(toks[i:i + 5])) for i in range(max(1, len(toks) - 4))}


def load(pool, files):
    raw = [json.loads(l) for f in files for l in open(f)]
    raw.sort(key=lambda d: hashlib.sha256(d['file'].encode()).hexdigest())
    stats, kept, index, sigs, rows = collections.Counter(d['status'].split(' ')[0][:14] if d['status'] in ('ok', 'import', 'timeout') else 'does not compile' for d in raw), {}, collections.defaultdict(list), [], []
    counts, undecided = collections.Counter(), {}
    for d in raw:
        for k, r in enumerate(d['rows']):
            counts[r['class_id'], str(r['label'])] += 1
            key, fold = (r['class_id'], r['fn_hash'], tuple(r['atoms_typed'])), int(hashlib.sha256(d['scope'].encode()).hexdigest(), 16) % 5
            if r['label'] is None: undecided.setdefault(key, dict(r, file=d['file'], family=d['scope'], fold=fold)); continue
            if key in kept: counts[r['class_id'], 'copy'] += 1; continue
            name, path = re.match(r'(@?[^@]+@[^/]+)/(.*)', d['file']).groups(); n, v = name.rsplit('@', 1)
            g = grams(L.strip(pool.load(pool.index[n][v])['sol'][path]), r['line'])
            near = collections.Counter(j for x in g for j in index[r['class_id'], x])
            if any(sigs[j][1] != d['scope'] and c / (len(g) + sigs[j][0] - c) >= 0.7 for j, c in near.items()): counts[r['class_id'], 'near copy'] += 1; continue
            kept[key] = 1
            for x in g: index[r['class_id'], x].append(len(sigs))
            sigs.append((len(g), d['scope']))
            rows.append(dict(r, id='%s#%d' % (d['file'], k), file=d['file'], split='train', family=d['scope'], group_id=d['scope'],
                             fold=fold, content_sha256=hashlib.sha256(d['file'].encode()).hexdigest()))
    return rows, stats, counts, [r for k, r in undecided.items() if k not in kept]


def score(rows, undecided, fires):
    """`undecided` counts alerts whose run gave no label: they are in no other figure, so a precision next to many of them says little."""
    hit = [r for r in rows if fires(r)]; fam = {}
    for r in hit: fam[r['family']] = fam.get(r['family'], True) and r['label'] == 1
    pos, tp = sum(r['label'] for r in rows), sum(r['label'] for r in hit)
    return dict(undecided=sum(map(fires, undecided)), alerts=len(hit), right=tp, precision=round(tp / len(hit), 3) if hit else None, recall=round(tp / pos, 3) if pos else None, families='%d/%d' % (sum(fam.values()), len(fam)),
                family_bound=round(V2.lower_bound(sum(fam.values()), len(fam), .05), 3) if fam else None)


def main():
    folder, out, files = sys.argv[1], sys.argv[2], sys.argv[3:]
    rows, stats, counts, undecided = load(L.Pool(folder), files); os.makedirs(out, exist_ok=True)
    reg = os.path.join(out, 'registry.json')
    json.dump(dict(version='protected-registry-v1', registry_id='EXPERIMENT-ONLY', identities=dict(family=['no-protected-data-here'])), open(reg, 'w')); registry = ProtectedRegistry.load(reg)
    result = dict(files=dict(stats), rows_per_class={'%s %s' % k: v for k, v in sorted(counts.items())}, kept={}, runs={}, learned={})
    for c in sorted({r['class_id'] for r in rows}):
        mine = [r for r in rows if r['class_id'] == c]
        result['kept'][c] = dict(positive=sum(r['label'] for r in mine), negative=sum(1 - r['label'] for r in mine), positive_families=len({r['family'] for r in mine if r['label']}), families=len({r['family'] for r in mine}))
    for atoms in ('token', 'typed'):
        data, open_rows = ([dict(r, features=r['atoms_' + atoms]) for r in rs] for rs in (rows, undecided))
        b1, _ = train_bank(data, 'a' * 64, registry)
        b2, rep = V2.train(data, registry)
        result['learned'][atoms] = {c: i for c, i in rep['classes'].items() if i['tested']}
        for c in result['kept']:
            held = [r for r in data if r['class_id'] == c and r['fold'] in (2, 3, 4)]
            und = [r for r in open_rows if r['class_id'] == c and r['fold'] in (2, 3, 4)]
            s1, s2 = [s for s in b1.signatures if s.class_id == c], [s for s in b2 if s['class_id'] == c]
            result['runs']['%s | %s | v1' % (c, atoms)] = dict(signatures=len(s1), **score(held, und, lambda r: any(set(s.all_atoms) <= set(r['features']) for s in s1)))
            result['runs']['%s | %s | v2' % (c, atoms)] = dict(signatures=len(s2), **score(held, und, lambda r: any(V2.fires(s, r['features']) for s in s2)))
            if atoms == 'typed' and c in ('UnusedReturn', 'TOD'): result['runs']['%s | hand-written rule' % c] = score(held, und, lambda r: r['rule'])
            result['runs']['%s | everything' % c] = score(held, und, lambda r: True)
    json.dump(result, open(os.path.join(out, 'RESULT.json'), 'w'), indent=1)
    with gzip.open(os.path.join(out, 'rows.jsonl.gz'), 'wt') as f:
        for r in rows: f.write(json.dumps(r, sort_keys=True) + '\n')
    print(json.dumps({k: result[k] for k in ('files', 'rows_per_class', 'kept')}, indent=0)); [print(k, v) for k, v in result['runs'].items()]
    for a, cs in result['learned'].items():
        for c, i in cs.items():
            print(a, c, i['positive_families'], 'need', i['families_needed'])
            for t in i['tested']: print('   ', 'ACCEPT' if t['accepted'] else 'reject', t['all'], 'NOT', t['none'], 'disc', t['discovery'], 'cal', t['calibration'], t.get('audit', ''))


if __name__ == '__main__': main()
