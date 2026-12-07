#!/usr/bin/env python3
"""build_dataset_v12.py — assemble dataset_v12 (and a matched control v11dv) from v11 + verified enrichment.
  train v12 = v11 train − 1,088 old enrich rows (mis-tokenized) + human_gold_rebuilt (943) + contest_lost_recovered (491)
              + contest_label_fixes applied (TOD etc. positives on existing rows)
  train v11dv = v11 train unchanged (control)
  val   = v11 val with every row whose token sequence occurs in the respective train removed (R7 F1 fix)
  test  = v11 test, frozen, byte-identical copy
Writes external_benchmarks/{dataset_v12,dataset_v11dv}/{train,val,test}.jsonl.gz + BUILD_MANIFEST.json
"""
import os, sys, json, gzip, hashlib, shutil
from collections import Counter
HERE = os.path.dirname(os.path.abspath(__file__)); E = os.path.join(HERE, 'external_benchmarks')
CL = ['IntegerOU','DoS','Reentrancy','CallToUnknown','DoSGas','UncheckedCall','TOD','Timestamp','UnusedReturn','AccessControl']
def th(ids): return hashlib.blake2b(json.dumps(ids).encode(), digest_size=10).hexdigest()
def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()
def main():
    V11 = os.path.join(E, 'dataset_v11'); EN = os.path.join(E, 'dataset_v12_enrich')
    fixes = {}
    for f in json.load(open(os.path.join(EN, 'contest_label_fixes.json'))): fixes.setdefault(f['row_id'], []).append(f)
    new_rows = [json.loads(l) for fn in ('human_gold_rebuilt.jsonl.gz', 'contest_lost_recovered.jsonl.gz')
                for l in gzip.open(os.path.join(EN, fn), 'rt')]
    for r in new_rows: r['split'] = 'train'
    st = Counter(); man = {}
    for name in ('dataset_v12', 'dataset_v11dv'):
        out = os.path.join(E, name); os.makedirs(out, exist_ok=True)
        seqs = set(); n = 0
        with gzip.open(os.path.join(out, 'train.jsonl.gz'), 'wt') as fo:
            for l in gzip.open(os.path.join(V11, 'train.jsonl.gz'), 'rt'):
                r = json.loads(l)
                if name == 'dataset_v12':
                    if str(r.get('src_kind', '')).startswith('enrich'): st['v12_drop_old_enrich'] += 1; continue
                    for f in fixes.get(r['row_id'], []):
                        c = CL.index(f['cls']); w = float(f['w'] or 0.5)
                        if not r['y'][c]: st['v12_fix_' + f['cls']] += 1
                        r['y'][c] = 1; r['w'][c] = max(r['w'][c], w); r['y_weak'][c] = 1; r['w_weak'][c] = max(r['w_weak'][c], w)
                        r['tier'][c] = r['tier'][c] or f['tier']
                        r.setdefault('prov', {}).setdefault(f['cls'], []).append('%s:contest_findings:%s' % (f['tier'], f['id']))
                fo.write(json.dumps(r) + '\n'); seqs.add(th(r['indices'])); n += 1
            if name == 'dataset_v12':
                for r in new_rows: fo.write(json.dumps(r) + '\n'); seqs.add(th(r['indices'])); n += 1
        kept = dropped = 0
        with gzip.open(os.path.join(out, 'val.jsonl.gz'), 'wt') as fo:
            for l in gzip.open(os.path.join(V11, 'val.jsonl.gz'), 'rt'):
                if th(json.loads(l)['indices']) in seqs: dropped += 1; continue
                fo.write(l); kept += 1
        shutil.copyfile(os.path.join(V11, 'test.jsonl.gz'), os.path.join(out, 'test.jsonl.gz'))
        assert sha_file(os.path.join(out, 'test.jsonl.gz')) == sha_file(os.path.join(V11, 'test.jsonl.gz'))
        man[name] = {'train_rows': n, 'val_kept': kept, 'val_dropped_train_duplicate': dropped,
                     'test_sha256': sha_file(os.path.join(out, 'test.jsonl.gz')),
                     'train_sha256': sha_file(os.path.join(out, 'train.jsonl.gz')), 'val_sha256': sha_file(os.path.join(out, 'val.jsonl.gz'))}
        print(name, man[name], flush=True)
    man['v12_changes'] = dict(st); man['v12_new_rows'] = len(new_rows)
    json.dump(man, open(os.path.join(E, 'dataset_v12', 'BUILD_MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(dict(st), indent=0))
if __name__ == '__main__': main()
