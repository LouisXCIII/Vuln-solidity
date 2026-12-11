"""run_aderyn.py - Aderyn 0.6.8 (Cyfrin; built from source with RUSTC_BOOTSTRAP=1 into tools/aderyn/bin) on the same self-contained /
fully flattened files as run_4naly3er.py. Batches of 100 files per project dir, `aderyn <dir> -o report.json`, 8 GB address-space cap.
Every high/low instance is kept; MAP sends the security-relevant detectors to project classes (others cls None).
Writes pick_by_class/rules_v10/aderyn_v1/findings.jsonl.gz (pid 'AD:<detector>') for build_ledger.py."""
import os, re, sys, json, gzip, shutil, subprocess, collections
from concurrent.futures import ThreadPoolExecutor
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
AD = '/home/deployer/Desktop/projectAI/tools/aderyn/bin/aderyn'
BASE = '/tmp/scratchpad/ad_batches'
MAP = [(r'reentrancy', 'Reentrancy'), (r'unchecked-(?:return|send|low-level)|unsafe-erc20|unchecked-transfer', 'UnusedReturn'),
       (r'tx-origin|unprotected-init|arbitrary-transfer-from|send-ether-no-checks|selfdestruct|unprotected|missing-access|centralized', 'AccessControl'),
       (r'delegate-?call', 'CallToUnknown'), (r'weak-randomness|block-timestamp-(?!deadline)', 'Timestamp'), (r'deadline|front-?run', 'TOD'),
       (r'strict-equality|dangerous-strict|msg-value-in-loop|push-to-unbounded|costly-loop|dos', 'DoS'), (r'unsafe-casting|overflow|underflow', 'IntegerOU')]


def cls_of(d):
    return next((c for p, c in MAP if re.search(p, d)), None)


def run_set(P, files, log):
    """aderyn on `files`; if no report (one bad file breaks the run), split in halves recursively. Returns {sha: findings or None}."""
    shutil.rmtree(P, ignore_errors=True); os.makedirs(P + '/src')
    for f, t in files: open('%s/src/%s.sol' % (P, f), 'w', errors='surrogateescape').write(t)
    try:
        r = subprocess.run(['prlimit', '--as=8000000000', '--', AD, P, '-o', P + '/report.json'], capture_output=True, text=True, timeout=3600)
        err = (r.stdout + r.stderr)[-300:]
    except subprocess.TimeoutExpired:
        err = 'timeout'
    if os.path.exists(P + '/report.json'):
        j = json.load(open(P + '/report.json')); res = {f: [] for f, _ in files}
        for sev in ('high_issues', 'low_issues'):
            for i in (j.get(sev) or {}).get('issues', []):
                for x in i['instances']:
                    f = os.path.basename(x['contract_path'])[:-4]
                    if f in res:
                        res[f].append(dict(fn=None, line=x['line_no'], type=i['detector_name'], cls=cls_of(i['detector_name']),
                                           pid='AD:' + i['detector_name'], tier=sev.split('_')[0]))
        return res
    if len(files) == 1:
        log.write('%s\t%s\n' % (files[0][0], err.replace('\n', ' '))); return {files[0][0]: None}
    h = len(files) // 2
    out = run_set(P, files[:h], log); out.update(run_set(P, files[h:], log)); return out


def batch(job):
    bi, files = job
    P = '%s/b%04d' % (BASE, bi)
    with open('pick_by_class/rules_v10/aderyn_v1/errors.tsv', 'a') as log:
        res = run_set(P, files, log)
    shutil.rmtree(P, ignore_errors=True)
    return [dict(sha=f, findings=res.get(f) or [], fail=None if res.get(f) is not None else 'compile', offset=0) for f, _ in files]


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
    T.sort(); jobs = [(i // 100, T[i:i + 100]) for i in range(0, len(T), 100)]
    print('files', len(T), 'batches', len(jobs), flush=True)
    os.makedirs('pick_by_class/rules_v10/aderyn_v1', exist_ok=True); st = collections.Counter()
    with ThreadPoolExecutor(2) as ex, gzip.open('pick_by_class/rules_v10/aderyn_v1/findings.jsonl.gz', 'wt') as fo:
        for k, outs in enumerate(ex.map(batch, jobs)):
            for o in outs:
                off = OFF.get(o['sha'], 0); o['offset'] = off
                o['findings'] = [dict(x, line=x['line'] - off) for x in o['findings'] if x['line'] > off]
                fo.write(json.dumps(o) + '\n'); st['fail' if o['fail'] else 'ok'] += 1
            print('batch', k, dict(st), flush=True)
    print('done', dict(st))
