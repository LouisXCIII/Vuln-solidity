"""interproc_acc_run.py - G84. Run ctx_interproc_acc per PROJECT and cache {path: {line: [defects]}} per benchmark."""
import os, sys, json, gzip, glob, time, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ctx_interproc_acc import Project
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
SETS = {'dfhl': ('dfhl_tag', '/home/user/dfhl_sources_px/'), 'smartbugs': ('v22_smartbugs', '/home/user/smartbugs/smartbugs-curated/'),
        'cve': ('cve_tag', '/home/user/'), 'dappscan': ('v22_dappscan', '/home/user/inpluslab/dappscan/'),
        'salzano': ('v22_salzano', '/home/user/fsalzano/salzano/')}
SKIP = ('node_modules', '/test', '/mock', '/Mock', '/lib/forge-std', '/.git')


def groups(name, paths, root):
    g = collections.defaultdict(set)
    for p in paths:
        if name == 'dfhl':
            g[p.split('/')[0]].add(p)
        elif name == 'dappscan':
            g['/'.join(p.split('/')[:4])].add(p)
        else:
            g[p].add(p)
    return g


def project_files(name, key, members, root):
    if name == 'dfhl':
        fs = glob.glob(os.path.join(root, key, '**', '*.sol'), recursive=True)
    elif name == 'dappscan':
        fs = [f for f in glob.glob(os.path.join(root, key, '**', '*.sol'), recursive=True) if not any(s in f for s in SKIP)][:400]
        fs = sorted(set(fs) | {root + m for m in members})
    else:
        fs = [root + m for m in members]
    return [(os.path.relpath(f, root), open(f, encoding='utf-8', errors='surrogateescape').read()) for f in fs if os.path.isfile(f)]


for name in sys.argv[1:] or SETS:
    tag, root = SETS[name]
    paths = sorted({json.loads(l)['path'] for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt')})
    G = groups(name, paths, root)
    out = {}; t = time.time()
    for i, (key, members) in enumerate(sorted(G.items())):
        try:
            P = Project(project_files(name, key, members, root))
            for (p, ln), d in P.analyse().items():
                out.setdefault(p, {})[str(ln)] = sorted(d)
        except Exception as e:
            print('ERR', key[:60], repr(e)[:80], flush=True)
        if (i + 1) % 200 == 0: print(name, i + 1, len(G), '%.0fs' % (time.time() - t), flush=True)
    json.dump(out, open('%s/ipacc_%s.json' % (IO, name), 'w'))
    print(name, 'done', len(G), 'projects', '%.0fs' % (time.time() - t), flush=True)
