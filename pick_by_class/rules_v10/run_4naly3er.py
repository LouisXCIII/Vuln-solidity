"""run_4naly3er.py - 4naly3er (Picodes, Code4rena bot-race analyzer) on the measure_rules.py files (solc 0.6.6-0.8.23 only), offline.
Batches of 50 files per run (a file whose AST cannot be built crashes the whole run, so a failed batch is redone file by file).
Every H/M/L issue instance is kept with its line; TITLE_MAP maps the security-relevant titles to project classes (others cls None).
Writes pick_by_class/rules_v10/n4_v1/findings.jsonl.gz in the measure_rules.py format (pid 'N4:<slug>') for build_ledger.py."""
import os, re, sys, json, gzip, shutil, subprocess, collections
from concurrent.futures import ThreadPoolExecutor
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
N4 = D + '/external_benchmarks/rule_sources/4naly3er'
BASE = '/tmp/scratchpad/n4_batches'
TITLE_MAP = [(r'Return values of .transfer\(\)./.transferFrom\(\). not checked', 'UnusedReturn'),
             (r'Unsafe use of .transfer\(\)./.transferFrom\(\)', 'UnusedReturn'), (r'Unsafe ERC20 operation', 'UnusedReturn'),
             (r'tx\.origin', 'AccessControl'), (r'approve\(\)./.safeApprove\(\). may revert if the current approval is not zero', 'DoS'),
             (r'delegatecall.*loop|loop.*delegatecall', 'CallToUnknown'), (r'msg\.value.*loop', 'DoS')]


def cls_of(title):
    return next((c for p, c in TITLE_MAP if re.search(p, title, re.I)), None)


def parse(report, names):
    out = collections.defaultdict(list); cur = None; f = None
    for l in report.split('\n'):
        m = re.match(r'### <a name="([A-Z]+-\d+)"></a>\[[A-Z]+-\d+\] (.*)', l)
        if m:
            sev = m.group(1).split('-')[0]; cur = (sev, m.group(2).strip()) if sev in ('H', 'M', 'L') else None; continue
        m = re.match(r'File: (\S+)', l)
        if m: f = os.path.basename(m.group(1))[:-4]; continue
        m = re.match(r'(\d+):\s', l)
        if m and cur and f in names:
            slug = re.sub(r'[^A-Za-z0-9]+', '_', cur[1]).strip('_')[:60]
            out[f].append(dict(fn=None, line=int(m.group(1)), type=cur[1], cls=cls_of(cur[1]), pid='N4:%s:%s' % (cur[0], slug), tier=cur[0]))
    return out


def run_dir(P, names):
    for x in ('report.md',):
        if os.path.exists(P + '/n4/' + x): os.remove(P + '/n4/' + x)
    try:
        r = subprocess.run(['prlimit', '--as=12000000000', '--', 'npx', 'ts-node', 'src/index.ts', P + '/contracts/'],
                           cwd=P + '/n4', capture_output=True, text=True, timeout=1800)
    except subprocess.TimeoutExpired:
        return None
    rp = P + '/n4/report.md'
    return parse(open(rp).read(), names) if r.returncode == 0 and os.path.exists(rp) else None


def batch(job):
    bi, files = job
    P = '%s/b%04d' % (BASE, bi); shutil.rmtree(P, ignore_errors=True); os.makedirs(P + '/contracts'); os.makedirs(P + '/n4')
    for x in ('src', 'node_modules', 'package.json', 'tsconfig.json'):
        if os.path.exists(N4 + '/' + x): os.symlink(N4 + '/' + x, P + '/n4/' + x)
    for f, t in files: open('%s/contracts/%s.sol' % (P, f), 'w', errors='surrogateescape').write(t)
    res = run_dir(P, {f for f, _ in files}); out = []
    if res is not None:
        out = [dict(sha=f, findings=res.get(f, []), fail=None, offset=0) for f, _ in files]; mode = 'batch'
    else:                                               # redo one by one
        mode = 'single'
        for f, t in files:
            shutil.rmtree(P + '/contracts'); os.makedirs(P + '/contracts')
            open('%s/contracts/%s.sol' % (P, f), 'w', errors='surrogateescape').write(t)
            r1 = run_dir(P, {f})
            out.append(dict(sha=f, findings=[] if r1 is None else r1.get(f, []), fail='compile' if r1 is None else None, offset=0))
    shutil.rmtree(P, ignore_errors=True)
    return out, mode


if __name__ == '__main__':
    shas = {json.loads(l)['sha'] for l in gzip.open('pick_by_class/rules_v10/v10_pc10/findings.jsonl.gz', 'rt')}
    TXT = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
        o = json.loads(l)
        if o['sha'] in shas: TXT[o['sha']] = o['text']
    # files must compile alone: no imports, or imports fully inlined by project_context_v10 (same flattening as measure_rules.py)
    import project_context_v10 as PC
    X = set()
    for p_ in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
               'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        X |= {l.split('\t')[0] for l in open(p_) if l.strip()}
    rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
    U2R = collections.defaultdict(set)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
    rowby = {r['id']: r for r in rows}; OFF = {}; T = []
    for f, t in TXT.items():
        if re.search(r'^\s*import\s', t, re.M):
            ar = next((rowby[i] for i in U2R[f] if i in rowby and rowby[i]['source'].startswith('audit') and rowby[i].get('file')), None)
            if ar is None: continue
            root = PC.contest_root(ar['source'], ar['ref'].split(':')[0]); tgt = PC.find_target(root, ar['file']) if root else None
            if not tgt or ' '.join(open(tgt, errors='replace').read().split()) != ' '.join(t.split()): continue
            try: fl = PC.flatten(tgt, root)
            except Exception: continue
            if fl['missing'] or re.search(r'^\s*import\s', fl['text'], re.M): continue
            t, OFF[f] = fl['text'], fl['offset']
        m = re.search(r'pragma\s+solidity\s*[\^>=<~ ]*\s*0\s*\.\s*(\d+)\s*\.\s*(\d+)', t)
        if m and (int(m.group(1)), int(m.group(2))) >= (6, 6): T.append((f, t))
    T.sort(); jobs = [(i // 50, T[i:i + 50]) for i in range(0, len(T), 50)]
    print('files', len(T), 'batches', len(jobs), flush=True)
    os.makedirs('pick_by_class/rules_v10/n4_v1', exist_ok=True); st = collections.Counter()
    with ThreadPoolExecutor(4) as ex, gzip.open('pick_by_class/rules_v10/n4_v1/findings.jsonl.gz', 'wt') as fo:
        for k, (outs, mode) in enumerate(ex.map(batch, jobs)):
            st[mode] += 1
            for o in outs:
                off = OFF.get(o['sha'], 0); o['offset'] = off
                o['findings'] = [dict(x, line=x['line'] - off) for x in o['findings'] if x['line'] > off]
                fo.write(json.dumps(o) + '\n'); st['fail' if o['fail'] else 'ok'] += 1
            print('batch', k, dict(st), flush=True)
    print('done', dict(st))
