"""Byte-identity check: new loader items == items built straight from the jsonl rows (first 300 rows)."""
import sys, os, gzip, json, numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import train_cloud_v9 as T, slice_graph_v9 as SG
d = T.V9Data('external_benchmarks/dataset_v12B/train.jsonl.gz', 512, 300); bad = 0
for i, l in enumerate(gzip.open('external_benchmarks/dataset_v12B/train.jsonl.gz', 'rt')):
    if i >= 300: break
    r = json.loads(l); ref = SG.build_item(r['indices'] or [T.VULN_START], SG.parse_slice_graph(r, r.get('slice_lines')), 512, T.VULN_START, r.get('token_lines'))
    got = d[i][0]
    if json.dumps(ref, default=lambda o: o.tolist() if hasattr(o, 'tolist') else str(o)) != json.dumps(got, default=lambda o: o.tolist() if hasattr(o, 'tolist') else str(o)): bad += 1
print('rows 300 mismatches', bad, 'len', len(d))
