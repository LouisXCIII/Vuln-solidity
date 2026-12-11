"""run_external_tool.py --tool slither [--workers N] - systematic use of open-source analyzers as rule sources (user 2026-12-08:
"sao không làm khai thác có hệ thống các công cụ mã nguồn mở").
Runs the tool on exactly the files of measure_rules.py (audit files with their imports inlined by project_context_v10.py, others as is),
keeps EVERY detector finding with its lines, maps detectors to the project classes (TOOL_MAP below; unmapped detectors are kept with
cls None) and writes pick_by_class/rules_v10/<tool>_v1/findings.jsonl.gz in the measure_rules.py format, so
`measure_rules.py --tag <tool>_v1` scores each detector (pattern_id = 'SL:<detector>') against the human rows unchanged.
Offline static analysis only (no chain, no RPC)."""
import os, sys, re, json, gzip, glob, time, argparse, tempfile, subprocess, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
SOLC = '/home/deployer/Desktop/projectAI/tools/solc_env/solc_bin'
SLITHER = '/home/deployer/.venvs/slither/bin/slither'
TOOL_MAP = {'slither': {
    'reentrancy-eth': 'Reentrancy', 'reentrancy-no-eth': 'Reentrancy', 'reentrancy-unlimited-gas': 'Reentrancy', 'reentrancy-benign': 'Reentrancy',
    'reentrancy-events': 'Reentrancy', 'reentrancy-balance': 'Reentrancy', 'token-reentrancy': 'Reentrancy',
    'unchecked-lowlevel': 'UnusedReturn', 'unchecked-send': 'UnusedReturn', 'unused-return': 'UnusedReturn', 'unchecked-transfer': 'UnusedReturn',
    'tx-origin': 'AccessControl', 'suicidal': 'AccessControl', 'arbitrary-send-eth': 'AccessControl', 'arbitrary-send-erc20': 'AccessControl',
    'arbitrary-send-erc20-permit': 'AccessControl', 'unprotected-upgrade': 'AccessControl', 'protected-vars': 'AccessControl',
    'controlled-delegatecall': 'CallToUnknown', 'delegatecall-loop': 'CallToUnknown',
    'timestamp': 'Timestamp', 'weak-prng': 'Timestamp',
    'calls-loop': 'DoS', 'msg-value-loop': 'DoS', 'incorrect-equality': 'DoS', 'locked-ether': 'DoS', 'return-bomb': 'DoS',
    'costly-loop': 'DoSGas', 'out-of-order-retryable': 'TOD'}}


def pick_solc(text):
    vers = sorted({re.sub(r'^solc-v', '', os.path.basename(p)) for p in glob.glob(SOLC + '/solc-v*')},
                  key=lambda v: tuple(int(x) for x in v.split('.')))
    m = re.search(r'pragma\s+solidity\s+([^;]+);', text)
    spec = m.group(1) if m else ''
    ex = re.search(r'(\d+)\.(\d+)\.(\d+)', spec)
    if not ex:
        return vers[-1]
    t = tuple(int(x) for x in ex.groups())
    same = [v for v in vers if tuple(int(x) for x in v.split('.'))[:2] == t[:2] and tuple(int(x) for x in v.split('.')) >= t]
    if '^' in spec or '>=' in spec:
        return same[-1] if same else vers[-1]
    exact = '.'.join(map(str, t))
    return exact if exact in vers else (same[0] if same else vers[-1])


def run_slither(item):
    sha, text, off = item[0], item[1], (item[2] if len(item) > 2 else 0)
    out = dict(sha=sha, findings=[], fail=None, offset=off)
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, sha[:16] + '.sol'); open(p, 'w', encoding='utf-8', errors='surrogateescape').write(text)
        v = pick_solc(text)
        try:
            r = subprocess.run(['prlimit', '--as=8000000000', '--', SLITHER, p, '--solc', os.path.join(SOLC, 'solc-v' + v), '--json', '-', '--disable-color'],
                               capture_output=True, text=True, timeout=180, cwd=td)
        except subprocess.TimeoutExpired:
            out['fail'] = 'timeout'; return out
        try:
            js = json.loads(r.stdout)
        except Exception:
            out['fail'] = 'no_json'; out['err'] = (r.stderr or '')[-200:]; return out
        if not js.get('success'):
            out['fail'] = 'compile'; out['err'] = str(js.get('error'))[:200]; return out
        for d in (js.get('results') or {}).get('detectors') or []:
            chk = d.get('check'); cls = TOOL_MAP['slither'].get(chk)
            fn, lines = None, []
            for el in d.get('elements') or []:
                sm = el.get('source_mapping') or {}
                if el.get('type') == 'function' and fn is None:
                    fn = el.get('name')
                if el.get('type') in ('node', 'function') and sm.get('lines') and not lines:
                    lines = sm['lines']
            if not lines:
                continue
            ln = lines[0]
            if off:
                if ln <= off:
                    continue
                ln -= off
            out['findings'].append(dict(fn=fn, line=ln, type=chk, cls=cls, pid='SL:' + chk, tier='%s/%s' % (d.get('impact'), d.get('confidence'))))
    return out


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--tool', default='slither'); ap.add_argument('--workers', type=int, default=5)
    ap.add_argument('--no-project-context', action='store_true'); a = ap.parse_args()
    OUT = 'pick_by_class/rules_v10/%s_v1' % a.tool; os.makedirs(OUT, exist_ok=True)
    X = set()
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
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
    ITEMS = {f: (f, t) for f, t in T.items()}
    if not a.no_project_context:
        import project_context_v10 as PC
        rowby = {r['id']: r for r in rows}
        for f in T:
            ar = next((rowby[i] for i in U2R[f] if i in rowby and rowby[i]['source'].startswith('audit') and rowby[i].get('file')), None)
            if ar is None:
                continue
            root = PC.contest_root(ar['source'], ar['ref'].split(':')[0]); tgt = PC.find_target(root, ar['file']) if root else None
            if not tgt or ' '.join(open(tgt, errors='replace').read().split()) != ' '.join(T[f].split()):
                continue
            try:
                fl = PC.flatten(tgt, root)
            except Exception:
                continue
            if fl['n_files'] > 1:
                ITEMS[f] = (f, fl['text'], fl['offset'])
    print('files', len(ITEMS), flush=True); t0 = time.time(); n = 0; st = collections.Counter()
    with mp.Pool(a.workers) as pool, gzip.open(OUT + '/findings.jsonl.gz', 'wt') as fo:
        for o in pool.imap_unordered(run_slither, [ITEMS[f] for f in sorted(ITEMS)], chunksize=1):
            fo.write(json.dumps(o) + '\n'); n += 1; st[o['fail'] or 'ok'] += 1
            if n % 200 == 0: print(n, dict(st), '%.1f min' % ((time.time() - t0) / 60), flush=True)
    print('done', dict(st))
