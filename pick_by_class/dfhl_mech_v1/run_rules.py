"""run_rules.py - run the project's production pipeline (ext_measure.job: analyzer + rules) on the victim files that
hold the exploited entry functions of dfhl_mech_v1, and write per-function fired rules as an LF matrix."""
import os, sys, json, gzip
ROOT = '/home/user/Vuln-solidity'
sys.path.insert(0, ROOT); sys.path.insert(0, ROOT + '/pick_by_class/rules_v11')
import ext_measure as X
X._init(ROOT, clean=False)
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'; SRC = '/home/user/dfhl_sources_px/'
rows = [json.loads(l) for l in gzip.open(IO + '/dfhl_tag/ext_lf_spec.jsonl.gz', 'rt')]
files = sorted({r['path'] for r in rows})
OUTF = os.environ.get('DFHL_FINDINGS', IO + '/dfhl_mech_findings.jsonl')   # G85: a second run with another flag set
open(OUTF, 'a').close()
out = open(OUTF, 'a')
done = {json.loads(l)['path'] for l in open(OUTF)} if os.path.getsize(OUTF) else set()
for i, p in enumerate(files):
    if p in done: continue
    o = X.job((p, open(SRC + p, encoding='utf-8', errors='surrogateescape').read()))
    out.write(json.dumps(dict(path=p, fail=o.get('fail'), findings=o.get('findings', []))) + '\n'); out.flush()
    print(i + 1, len(files), p[-50:], o.get('fail'), len(o.get('findings', [])), flush=True)
