r"""aderyn_lf.py - run Aderyn (Cyfrin, Rust AST analyzer, 88 detectors) per file and write its findings as
per-function labelling functions on the same yardstick as slither_lf.py / mythril_lf.py.

Each file is copied alone into a fresh project root (`<tmp>/src/<name>.sol`), because Aderyn analyses a
project and a benchmark file is not one. That works for self-contained corpora (SmartBugs-curated,
Salzano); a file whose imports are not shipped fails here as it does under Slither.

Mapping: only detectors whose mechanism IS the CL10 class. `centralization-risk` is kept under its own
name (CENTRAL), never counted for AccessControl, because G53 measured that DAppSCAN files centralization
findings under AccessControl and the two must stay separable.
"""
import os, re, sys, json, gzip, shutil, argparse, tempfile, subprocess, collections, multiprocessing as mp

ADERYN = '/home/user/Cyfrin/aderyn/target/release/aderyn'
CL10 = {
    'reentrancy-state-change': 'Reentrancy',
    'arbitrary-transfer-from': 'AccessControl', 'eth-send-unchecked-address': 'AccessControl',
    'selfdestruct': 'AccessControl', 'tx-origin-used-for-auth': 'AccessControl',
    'unprotected-initializer': 'AccessControl',
    'delegate-call-unchecked-address': 'CallToUnknown', 'delegatecall-in-loop': 'CallToUnknown',
    'unchecked-low-level-call': 'UnusedReturn', 'unchecked-return': 'UnusedReturn',
    'unchecked-send': 'UnusedReturn', 'unsafe-erc20-operation': 'UnusedReturn',
    'weak-randomness': 'Timestamp',
    'costly-loop': 'DoSGas', 'msg-value-in-loop': 'DoSGas',
    'contract-locks-ether': 'DoS', 'strict-equality-contract-balance': 'DoS',
    'require-revert-in-loop': 'DoS', 'return-bomb': 'DoS',
    'unsafe-casting': 'IntegerOU',
    'block-timestamp-deadline': 'TOD',
    'centralization-risk': 'CENTRAL',
}


def run_one(args):
    bench, rel, timeout = args
    p = os.path.join(bench, rel)
    out = dict(path=rel, ok=False, err=None, results=[])
    d = tempfile.mkdtemp(prefix='ad_', dir='/tmp/claude-0/s/831440846204/scratchpad/io')
    try:
        os.makedirs(os.path.join(d, 'src'))
        shutil.copy(p, os.path.join(d, 'src', 'F.sol'))
        rep = os.path.join(d, 'r.json')
        try:
            cp = subprocess.run([ADERYN, d, '-o', rep], cwd=d, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            out['err'] = 'timeout'; return out
        if not os.path.exists(rep):
            m = re.search(r'(Error[^\n]{0,160}|error[^\n]{0,160})', (cp.stderr or '') + (cp.stdout or ''))
            out['err'] = 'aderyn_fail:' + (m.group(1) if m else 'no report'); return out
        r = json.load(open(rep))
        out['ok'] = True
        for sev in ('high_issues', 'low_issues'):
            for x in (r.get(sev) or {}).get('issues') or []:
                for i in x.get('instances') or []:
                    if (i.get('contract_path') or '').endswith('F.sol') and i.get('line_no'):
                        out['results'].append(dict(det=x.get('detector_name'), line=int(i['line_no'])))
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tag', required=True); ap.add_argument('--bench', required=True)
    ap.add_argument('--out', required=True); ap.add_argument('--workers', type=int, default=2)
    ap.add_argument('--timeout', type=int, default=180)
    a = ap.parse_args()
    files = [(a.bench, json.loads(l)['path'], a.timeout) for l in gzip.open(os.path.join(a.tag, 'ext_findings.jsonl.gz'), 'rt')]
    os.makedirs(a.out, exist_ok=True)
    raw = os.path.join(a.out, 'aderyn_raw.jsonl'); st = collections.Counter()
    with open(raw, 'w') as fo, mp.Pool(a.workers) as pool:
        for i, o in enumerate(pool.imap_unordered(run_one, files, chunksize=1), 1):
            fo.write(json.dumps(o) + '\n'); fo.flush()
            st['ok' if o['ok'] else (o['err'] or 'err').split(':')[0]] += 1
            if i % 100 == 0:
                print('  %d/%d %s' % (i, len(files), dict(st)), flush=True)
    print(json.dumps(dict(st), indent=1))
    byfile = {json.loads(l)['path']: json.loads(l)['results'] for l in open(raw) if json.loads(l)['ok']}
    outp = os.path.join(a.out, 'aderyn_lf.jsonl.gz')
    with gzip.open(outp, 'wt') as fo:
        for l in gzip.open(os.path.join(a.tag, 'ext_lf_spec.jsonl.gz'), 'rt'):
            r = json.loads(l); s, t = r['span']; fired = set()
            for x in byfile.get(r['path'], ()):
                if s <= x['line'] <= t:
                    c = CL10.get(x['det'])
                    fired.add('%s/ADERYN_%s' % (c, x['det']) if c else 'X/ADERYN_%s' % x['det'])
            fo.write(json.dumps(dict(path=r['path'], span=r['span'], gold=r.get('gold') or [],
                                     analysed=r['path'] in byfile, fired=sorted(fired))) + '\n')
    print('wrote', outp)


if __name__ == '__main__':
    main()
