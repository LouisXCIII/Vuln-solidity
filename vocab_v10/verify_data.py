"""Independent check 1 (fresh code): TRAIN rows only, counts, duplicate handling, cross-family content duplicates,
and whether the cached token tuples equal a fresh tokenisation with the current tokenizer_v10 / role_infer."""
import sys, os, gzip, json, hashlib, collections, pickle, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
SRC = sys.argv[1]; CACHE = sys.argv[2]
rows = []; other = 0
for line in gzip.open(SRC, 'rt'):
    if '"split": "train"' not in line: other += 1; continue        # val/test/sealed never parsed
    r = json.loads(line)
    assert r['split'] == 'train'
    rows.append(r)
h = lambda s: hashlib.md5(s.encode()).hexdigest()
fid_c = collections.Counter(r['file_pair_id'] for r in rows)
by_fid = collections.defaultdict(list)
for r in rows: by_fid[r['file_pair_id']].append(r)
dup_same = sum(1 for f, rs in by_fid.items() if len(rs) > 1 and len({h(x['before_file'] + '\x00' + x['after_file']) for x in rs}) == 1)
dup_diff = sum(1 for f, rs in by_fid.items() if len(rs) > 1) - dup_same
dup_fam_diff = sum(1 for f, rs in by_fid.items() if len({x['family'] for x in rs}) > 1)
uniq = [rs[0] for rs in by_fid.values()]
fams = collections.Counter(r['family'] for r in uniq)
# same content under two different families -> family-grouped CV would leak
content = collections.defaultdict(set); before_only = collections.defaultdict(set)
for r in uniq:
    content[h(r['before_file'] + '\x00' + r['after_file'])].add(r['family']); before_only[h(r['before_file'])].add(r['family'])
cross_pair = sum(1 for s in content.values() if len(s) > 1); cross_before = sum(1 for s in before_only.values() if len(s) > 1)
out = dict(train_rows=len(rows), non_train_lines_skipped_unparsed=other, unique_fids=len(by_fid), families=len(fams),
           duplicate_fids=sum(v > 1 for v in fid_c.values()), duplicate_fids_identical_content=dup_same,
           duplicate_fids_different_content=dup_diff, duplicate_fids_spanning_families=dup_fam_diff,
           unusable=sum(1 for r in uniq if not r.get('usable', True)),
           identical_pair_content_in_2plus_families=cross_pair, identical_before_file_in_2plus_families=cross_before)
# cache vs fresh tokenisation on a random sample of 40 pairs
import tokenizer_v10_1 as V
cache = {x['fid']: x for x in pickle.load(open(CACHE, 'rb'))}
rnd = random.Random(7); sample = rnd.sample([r for r in uniq if r['file_pair_id'] in cache], 40)
mism = 0; checked = 0
for r in sample:
    c = cache[r['file_pair_id']]; LB = r['before_file'].split('\n'); eb = V.V10Encoder(r['before_file'])
    hi = min(400, len(LB)); ids, roles, names, _ = eb.encode_text_span(1, hi)
    v9 = eb._canon.encode_tokens(list(eb._canon.tokenize('\n'.join(LB[:hi]))), add_special_tokens=False)
    fresh = list(zip(v9, ids, roles, names)); cached = [t[:4] for t in c['head']]
    checked += 1; mism += fresh != cached
out['cache_vs_fresh_tokenisation'] = dict(pairs_checked=checked, mismatching=mism)
print(json.dumps(out, indent=1)); json.dump(out, open('verify_data.json', 'w'), indent=1)
