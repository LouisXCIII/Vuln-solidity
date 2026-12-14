"""dataflow_acc_run.py - G83. Run ctx_dataflow_acc on every file of the benchmarks (parse-only solc AST) and cache
{path: {function start line: [defects]}} per benchmark."""
import os, sys, json, gzip, time
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ctx_ast import get_ast
from ctx_dataflow_acc import analyse_file
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
SETS = {'dfhl': ('dfhl_tag', '/home/user/dfhl_sources_px/'), 'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/'),
        'cve': ('cve_tag', '/home/user/'), 'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/'),
        'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/')}
for name in sys.argv[1:] or SETS:
    tag, root = SETS[name]
    out = '%s/dfacc_%s.jsonl' % (IO, name)
    done = {json.loads(l)['path'] for l in open(out)} if os.path.exists(out) else set()
    fs = sorted({json.loads(l)['path'] for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt')} - done)
    t = time.time()
    with open(out, 'a') as fo:
        for i, p in enumerate(fs):
            try:
                txt = open(root + p, encoding='utf-8', errors='surrogateescape').read()
                ast, ver = get_ast(txt, p)
                res = analyse_file(ast, txt.encode('utf-8', 'surrogateescape')) if ast else None
            except Exception as e:
                ast, res = None, None
            fo.write(json.dumps(dict(path=p, ast=bool(ast), res={str(k): sorted(v) for k, v in (res or {}).items()})) + '\n')
            if (i + 1) % 200 == 0: print(name, i + 1, len(fs), '%.0fs' % (time.time() - t), flush=True)
    print(name, 'done', len(fs), '%.0fs' % (time.time() - t), flush=True)
