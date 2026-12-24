"""Finds rows of rare_class_v1.jsonl.gz that already exist in files kept on louis's computer. Reads only, standard library only.

  python3 -I check_local.py --train A.jsonl.gz [...] --protected SEALED.jsonl VAL.jsonl D3_DIR [...] --exclude addresses.txt --out REPORT.json

A path may be .jsonl / .jsonl.gz (every string field of 60 characters or more is compared), .sol or .json, or a folder of those.
Match = same 4-token sets with Jaccard >= 0.8, or at least 90 % of the row's 4-token sets found inside a longer text, or the same address.
The report holds only row ids and counts, never text from the compared files. Rows without any match go to clean_ids.
"""
import argparse, collections, gzip, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def grams(code):
    code = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', ' ', code)
    t = re.findall(r'\w+|[^\s\w]', code)
    return set(zip(t, t[1:], t[2:], t[3:]))


def texts(path):
    if os.path.isdir(path):
        for d, _, fs in os.walk(path):
            for f in sorted(fs):
                if f.endswith(('.sol', '.json', '.jsonl', '.jsonl.gz')):
                    yield from texts(os.path.join(d, f))
        return
    if path.endswith('.sol'):
        yield open(path, encoding='utf-8', errors='replace').read()
        return

    def strings(o):
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for v in o.values():
                yield from strings(v)
        elif isinstance(o, list):
            if len(o) > 20 and all(isinstance(x, str) for x in o):
                yield ' '.join(o)                      # a stored token list
            else:
                for v in o:
                    yield from strings(v)
    with (gzip.open if path.endswith('.gz') else open)(path, 'rt', encoding='utf-8', errors='replace') as f:
        rows = [json.load(f)] if path.endswith('.json') else (json.loads(l) for l in f if l.strip())
        for r in rows:
            yield from strings(r)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--package', default=os.path.join(HERE, 'rare_class_v1.jsonl.gz'))
    p.add_argument('--train', nargs='*', default=[]); p.add_argument('--protected', nargs='+', required=True)
    p.add_argument('--exclude'); p.add_argument('--out', required=True)
    a = p.parse_args()
    missing = [x for x in a.train + a.protected + ([a.exclude] if a.exclude else []) if not os.path.exists(x)]
    if missing:
        sys.exit('refused: missing input %s' % missing)
    rows = [json.loads(l) for l in gzip.open(a.package, 'rt', encoding='utf-8')]
    G = [grams(r['code']) for r in rows]
    index = collections.defaultdict(list); by_address = collections.defaultdict(list)
    for i, g in enumerate(G):
        by_address[rows[i]['address']].append(i)
        for x in g:
            index[x].append(i)
    hits = {'train': collections.defaultdict(set), 'protected': collections.defaultdict(set)}
    seen = {}
    for kind, paths in (('train', a.train), ('protected', a.protected)):
        for path in paths:
            n = 0
            for t in texts(path):
                for m in re.findall(r'(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{40})(?![0-9a-fA-F])', t):
                    for i in by_address.get(m.lower(), ()):
                        hits[kind][i].add('address')
                if len(t) < 60:
                    continue
                n += 1
                g = grams(t); c = collections.Counter(i for x in g if x in index for i in index[x])
                for i, k in c.items():
                    if k / (len(g) + len(G[i]) - k) >= .8 or k >= .9 * len(G[i]):
                        hits[kind][i].add('code')
            seen[path] = n
    if any(n == 0 for n in seen.values()):
        sys.exit('refused: no source text found in %s; a file with tokens or ids only cannot show overlap' % [k for k, n in seen.items() if not n])
    ex = {m.lower() for m in re.findall(r'[0-9a-fA-F]{40}', open(a.exclude).read())} if a.exclude else set()
    bad = set(hits['protected']) | set(hits['train']) | {i for i, r in enumerate(rows) if r['address'] in ex}
    clean = [r for i, r in enumerate(rows) if i not in bad]
    rep = dict(texts_compared=seen, excluded_by_list=sum(r['address'] in ex for r in rows),
               protected={rows[i]['id']: sorted(v) for i, v in sorted(hits['protected'].items())},
               train={rows[i]['id']: sorted(v) for i, v in sorted(hits['train'].items())},
               clean={'%s label %d %s' % k: n for k, n in sorted(collections.Counter((r['cls'], r['label'], r['status']) for r in clean).items())},
               clean_ids=[r['id'] for r in clean])
    json.dump(rep, open(a.out, 'w'), indent=1)
    print(json.dumps({k: (len(v) if k in ('protected', 'train', 'clean_ids') else v) for k, v in rep.items()}, indent=1))


if __name__ == '__main__':
    main()
