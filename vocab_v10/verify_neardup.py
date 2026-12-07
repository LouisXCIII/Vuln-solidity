"""Independent check 1b: (a) what differs in same-fid rows with different content; (b) cross-family near-duplicates
of the changed regions (what the pair probe sees) and of whole BEFORE files (line-set Jaccard >= 0.9)."""
import sys, gzip, json, hashlib, collections, pickle, difflib
SRC, CACHE = sys.argv[1], sys.argv[2]
rows = [json.loads(l) for l in gzip.open(SRC, 'rt') if '"split": "train"' in l]
by = collections.defaultdict(list)
for r in rows: by[r['file_pair_id']].append(r)
diffs = []
for f, rs in by.items():
    if len(rs) > 1:
        a, b = rs[0], rs[1]
        if a['before_file'] != b['before_file'] or a['after_file'] != b['after_file']:
            diffs.append(dict(fid=f, before_same=a['before_file'] == b['before_file'], after_same=a['after_file'] == b['after_file'],
                              keys_differing=sorted(k for k in a if a.get(k) != b.get(k) and k not in ('before_file', 'after_file'))[:8]))
print('same-fid different-content examples:', json.dumps(diffs[:4]))
print('  before identical:', sum(d['before_same'] for d in diffs), '/', len(diffs), ' after identical:', sum(d['after_same'] for d in diffs))
c = pickle.load(open(CACHE, 'rb')); seen = {}; items = []
for x in c:
    if x['fid'] not in seen: seen[x['fid']] = 1; items.append(x)
key = lambda x: hashlib.md5(repr([( [t[4] for t in b], [t[4] for t in a]) for b, a in x['regions']]).encode()).hexdigest()
fam_of = collections.defaultdict(set)
for x in items: fam_of[key(x)].add(x['family'])
cross_region = [x['fid'] for x in items if x['regions'] and len(fam_of[key(x)]) > 1]
print('pairs whose changed regions (raw tokens) are identical to a pair in another family:', len(cross_region))
lines = {r['file_pair_id']: (r['family'], frozenset(hashlib.md5(l.strip().encode()).digest() for l in r['before_file'].split('\n') if l.strip()))
         for r in rows}
keys = list(lines); near = set()
for i in range(len(keys)):
    fa, sa = lines[keys[i]]
    for j in range(i + 1, len(keys)):
        fb, sb = lines[keys[j]]
        if fa == fb or not sa or not sb: continue
        if min(len(sa), len(sb)) / max(len(sa), len(sb)) < 0.9: continue
        if len(sa & sb) / len(sa | sb) >= 0.9: near.add(keys[i]); near.add(keys[j])
print('BEFORE files with a >=0.9 line-Jaccard near-duplicate in another family:', len(near))
json.dump(dict(same_fid_different_content=len(diffs), examples=diffs[:10], cross_family_identical_regions=len(cross_region),
               cross_family_identical_region_fids=cross_region, cross_family_neardup_before_files=len(near), neardup_fids=sorted(near)),
          open('verify_neardup.json', 'w'), indent=1)
