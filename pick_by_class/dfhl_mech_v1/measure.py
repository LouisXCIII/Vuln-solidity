"""measure.py - score the project's labels on dfhl_mech_v1 (mechanism-labelled pre-2025 exploits).
For every exploited entry function (all same-named bodies in the victim's verified sources), the rules fired in its
span are fed to label_emit with the function text. Per incident (a hit if any of its entry functions carries it):
  recall[class]   - incidents of that mechanism class whose exploited function gets the class (full / tier A)
  other classes   - which classes the labels put on the exploited functions of each mechanism (wrong-class view)
"""
import os, sys, json, gzip, collections
ROOT = '/home/user/Vuln-solidity'
sys.path.insert(0, ROOT); sys.path.insert(0, ROOT + '/pick_by_class/rules_v11')
import label_emit as LE
from ctx_provenance import FileCtx
from label_unified_v9 import blank_comments_keep_bytes as B
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'; SRC = '/home/user/dfhl_sources_px/'
import ext_measure as X
bench = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dfhl_mech_v1.json')))
spans = collections.defaultdict(list)
for l in gzip.open(IO + '/dfhl_tag/ext_lf_spec.jsonl.gz', 'rt'):
    r = json.loads(l); spans[r['partition']].append(r)
finds = {}
for l in open(os.environ.get('DFHL_FINDINGS', IO + '/dfhl_mech_findings.jsonl')):
    o = json.loads(l); finds[o['path']] = o['findings']
files = {}
def labels_for(row):
    p, (s, t) = row['path'], row['span']
    fired = sorted({'%s/%s' % (f['cls'], f['pid']) for f in finds.get(p, []) if f.get('cls') and f.get('pid') and s <= f['line'] <= t})
    if p not in files:
        txt = B(open(SRC + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
    L, fc = files[p]
    return LE.label_one(fired, '\n'.join(L[s - 1:t]), fc), fired
hit = collections.Counter(); tot = collections.Counter(); other = collections.defaultdict(collections.Counter); anyfire = collections.Counter()
for inc in bench:
    c = inc['cl10']
    if c is None: continue
    labs = {}; fired_any = False
    for row in spans.get(inc['victim'], []):
        if row['path'] not in finds: continue
        lab, fired = labels_for(row)
        fired_any = fired_any or bool(fired)
        for k, v in lab.items():
            labs[k] = 'A' if labs.get(k) == 'A' or v.get('tier', 'A') == 'A' else 'B'
    tot[c] += 1; anyfire[c] += fired_any
    if c in labs:
        hit[(c, 'full')] += 1
        if labs[c] == 'A': hit[(c, 'A')] += 1
    for k in labs:
        if k != c: other[c][k] += 1
print('%-13s %4s  %-14s %-14s %s' % ('mechanism', 'n', 'full recall', 'tier-A recall', 'other classes put on the exploited functions'))
for c in sorted(tot, key=lambda x: -tot[x]):
    print('%-13s %4d  %-14s %-14s %s' % (c, tot[c], '%d (%.2f)' % (hit[(c, 'full')], hit[(c, 'full')] / tot[c]),
          '%d (%.2f)' % (hit[(c, 'A')], hit[(c, 'A')] / tot[c]), dict(other[c].most_common(5))))
