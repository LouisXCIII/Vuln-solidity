"""run_wake.py - Wake 5.0 (Ackee, all detectors) over the measure_rules.py files (audit files flattened with project_context_v10; Wake
supports Solidity >= 0.6.2 only, older files are recorded as fail 'unsupported'). One project directory, one run with --ignore-errors.
Writes pick_by_class/rules_v10/wake_v1/findings.jsonl.gz (pattern_id 'WK:<detector>') for measure_rules.py --tag wake_v1."""
import os, re, sys, json, gzip, shutil, subprocess, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
import project_context_v10 as PC
MAP = {'reentrancy': 'Reentrancy', 'unchecked-return-value': 'UnusedReturn', 'unsafe-erc20-call': 'UnusedReturn', 'tx-origin': 'AccessControl',
       'unprotected-selfdestruct': 'AccessControl', 'unsafe-delegatecall': 'CallToUnknown', 'balance-relied-on': 'DoS'}
X = set()
for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv', 'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
    X |= {l.split('\t')[0] for l in open(p) if l.strip()}
rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
T = {}
for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
    r = json.loads(l)
    if r['sha'] in U2R: T[r['sha']] = r['text']
ITEMS = {f: (t, 0) for f, t in T.items()}
rowby = {r['id']: r for r in rows}
for f in T:
    ar = next((rowby[i] for i in U2R[f] if i in rowby and rowby[i]['source'].startswith('audit') and rowby[i].get('file')), None)
    if ar is None: continue
    root = PC.contest_root(ar['source'], ar['ref'].split(':')[0]); tgt = PC.find_target(root, ar['file']) if root else None
    if not tgt or ' '.join(open(tgt, errors='replace').read().split()) != ' '.join(T[f].split()): continue
    try: fl = PC.flatten(tgt, root)
    except Exception: continue
    if fl['n_files'] > 1: ITEMS[f] = (fl['text'], fl['offset'])
def supported(t):
    m = re.search(r'pragma\s+solidity\s+([^;]+);', t)
    vs = [tuple(int(x) for x in v) for v in re.findall(r'0\.(\d+)\.(\d+)', m.group(1))] if m else []
    if not vs: return False
    return max(vs) >= (6, 2) or bool(re.search(r'[\^>]\s*=?\s*0\.(?:[6-9]|1\d)\.', m.group(1)))
BASE = '/tmp/scratchpad/wake_batches'
shutil.rmtree(BASE, ignore_errors=True)
OFF, st = {}, collections.Counter(); keep = []
for f, (t, off) in ITEMS.items():
    if supported(t): keep.append((f, t, off)); OFF[f] = off; st['written'] += 1
    else: st['unsupported'] += 1
print('files', dict(st), flush=True)
dets, err = [], 0
for bi in range(0, len(keep), 150):                      # batches: one Wake project per 150 files (a single 3k-file project was OOM-killed)
    P = '%s/b%03d' % (BASE, bi // 150); os.makedirs(P + '/contracts')
    for f, t, off in keep[bi:bi + 150]:
        open('%s/contracts/%s.sol' % (P, f), 'w', encoding='utf-8', errors='surrogateescape').write(t)
    try:
        r = subprocess.run(['prlimit', '--as=8000000000', '--', '/home/deployer/.venvs/wake/bin/wake', 'detect', '--export', 'json', '--ignore-errors', '--no-artifacts', 'all', 'contracts'],
                           capture_output=True, text=True, cwd=P, timeout=3600)
        err += len(re.findall(r'Error:', r.stdout + r.stderr))
    except subprocess.TimeoutExpired:
        err += 1
    if os.path.exists(P + '/.wake/detections.json'):
        dets += json.load(open(P + '/.wake/detections.json'))
    shutil.rmtree(P, ignore_errors=True)
    print('batch', bi // 150, 'detections so far', len(dets), flush=True)
res = collections.defaultdict(list); c = collections.Counter()
for d in dets:
    loc = d['detection']['location']; f = os.path.basename(loc['relative_path'])[:-4]; ln = loc['start_line'] - OFF.get(f, 0)
    if f not in OFF or ln <= 0: continue
    res[f].append(dict(fn=None, line=ln, type=d['detector_name'], cls=MAP.get(d['detector_name']), pid='WK:' + d['detector_name'], tier=d['impact'] + '/' + d['confidence'])); c[d['detector_name']] += 1
err = len(re.findall(r'Error:', r.stdout + r.stderr))
OUT = 'pick_by_class/rules_v10/wake_v1'; os.makedirs(OUT, exist_ok=True)
with gzip.open(OUT + '/findings.jsonl.gz', 'wt') as fo:
    for f in T: fo.write(json.dumps(dict(sha=f, findings=res.get(f, []), fail=None if f in OFF else 'unsupported', offset=OFF.get(f, 0))) + '\n')
print('detections', sum(c.values()), 'compile errors', err, c.most_common(12))
