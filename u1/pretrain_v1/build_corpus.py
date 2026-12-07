"""build_corpus.py - unlabeled pretraining corpus from BCCC v3 units (labels never read).
Drops units marked exclude_eval_overlap / overlaps_excluded_fn / includes_formal_excluded_fn / bccc_inject_fn_suspect; exact-text dedup."""
import gzip, json, glob, hashlib, collections
SRC = sorted(glob.glob('external_benchmarks/bccc_full_v3/units_part*.jsonl.gz')); OUT = 'u1/pretrain_v1/corpus.jsonl.gz'
st = collections.Counter(); seen = set()
with gzip.open(OUT, 'wt') as fo:
    for f in SRC:
        for l in gzip.open(f, 'rt'):
            u = json.loads(l); st['units'] += 1
            if u.get('exclude_eval_overlap'): st['drop_eval_overlap'] += 1; continue
            if u.get('overlaps_excluded_fn') or u.get('includes_formal_excluded_fn'): st['drop_formal_excluded'] += 1; continue
            if u.get('bccc_inject_fn_suspect'): st['drop_inject'] += 1; continue
            t = u.get('slice_text')
            if not t: st['drop_no_text'] += 1; continue
            h = hashlib.md5(t.encode()).hexdigest()
            if h in seen: st['drop_dup_text'] += 1; continue
            seen.add(h); st['kept'] += 1
            fo.write(json.dumps(dict(unit_id=u['unit_id'], group=u.get('group'), anchor_line=u.get('anchor_line'), slice_lines=u.get('slice_lines'), slice_text=t)) + '\n')
json.dump(dict(st), open('u1/pretrain_v1/corpus_stats.json', 'w'), indent=1); print(dict(st))
