r"""mythril_lf.py - run Mythril (ConsenSys, symbolic execution over EVM bytecode) and write its issues
as per-function labelling functions, on the same yardstick as slither_lf.py and the project's rules.

WHY MYTHRIL. It covers exactly the two CL10 classes Slither has no detector for: SWC-101 integer
overflow (for pre-0.8 code) and SWC-114 transaction order dependence. And it is a different KIND of
analysis - symbolic, on bytecode - so its agreement with the AST-based tools is closer to independent
evidence than two AST tools agreeing.

COST, stated: symbolic execution is slow. With --execution-timeout per file it is run on corpora where
that is affordable; where it is not, that is said in the results rather than sampled silently.

The solc version comes from the file's pragma (slither_lf.pick_solc); SWC ids map to CL10 below.
"""
import os, re, sys, json, gzip, argparse, subprocess, collections, multiprocessing as mp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from slither_lf import pick_solc, solc_path

MYTH = '/home/user/tools/venv_myth/bin/myth'
SWC2CL = {'101': 'IntegerOU', '107': 'Reentrancy', '104': 'UnusedReturn', '106': 'AccessControl',
          '105': 'AccessControl', '115': 'AccessControl', '124': 'AccessControl', '116': 'Timestamp',
          '120': 'Timestamp', '112': 'CallToUnknown', '113': 'DoS', '114': 'TOD', '128': 'DoSGas'}


def run_one(args):
    bench, rel, ver, timeout, exec_timeout = args
    p = os.path.join(bench, rel)
    sp = pick_solc(p) or solc_path(ver)
    out = dict(path=rel, ok=False, err=None, results=[])
    if not sp:
        out['err'] = 'no_solc'
        return out
    v = re.search(r'solc-v(\d+\.\d+\.\d+)', sp).group(1)
    cmd = [MYTH, 'analyze', p, '--solv', v, '-o', 'json', '--execution-timeout', str(exec_timeout),
           '--max-depth', '22']
    try:
        cp = subprocess.run(cmd, cwd=os.path.dirname(p), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        out['err'] = 'timeout'
        return out
    try:
        d = json.loads(cp.stdout or '{}')
    except Exception:
        out['err'] = 'bad_json:' + (cp.stderr or '').strip()[-160:]
        return out
    if d.get('error'):
        out['err'] = 'myth_fail:' + str(d['error'])[:160]
        return out
    out['ok'] = True
    want = os.path.basename(p)
    for x in d.get('issues') or []:
        fn = x.get('filename') or ''
        if fn and os.path.basename(fn) != want:
            continue
        if x.get('lineno'):
            out['results'].append(dict(swc=str(x.get('swc-id')), title=x.get('title'),
                                       fn=x.get('function'), line=int(x['lineno'])))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tag', required=True)
    ap.add_argument('--bench', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--workers', type=int, default=3)
    ap.add_argument('--timeout', type=int, default=240)
    ap.add_argument('--exec-timeout', type=int, default=60)
    ap.add_argument('--resume', action='store_true')
    a = ap.parse_args()
    files = [(a.bench, json.loads(l)['path'], json.loads(l).get('solc'), a.timeout, a.exec_timeout)
             for l in gzip.open(os.path.join(a.tag, 'ext_findings.jsonl.gz'), 'rt')]
    os.makedirs(a.out, exist_ok=True)
    raw = os.path.join(a.out, 'mythril_raw.jsonl')
    st = collections.Counter()
    # --resume: a run of hours does not survive a container restart; the raw file is written one line
    # per finished file, so a restart re-runs only what is missing, with the same parameters.
    mode = 'w'
    if a.resume and os.path.exists(raw):
        done = {json.loads(l)['path'] for l in open(raw) if l.strip()}
        files = [f for f in files if f[1] not in done]
        mode = 'a'
        print('resume: %d already done, %d to go' % (len(done), len(files)), flush=True)
    with open(raw, mode) as fo, mp.Pool(a.workers) as pool:
        for i, o in enumerate(pool.imap_unordered(run_one, files, chunksize=1), 1):
            fo.write(json.dumps(o) + '\n'); fo.flush()
            st['ok' if o['ok'] else (o['err'] or 'err').split(':')[0]] += 1
            if i % 20 == 0:
                print('  %d/%d %s' % (i, len(files), dict(st)), flush=True)
    print(json.dumps(dict(st), indent=1))
    byfile = {}
    for l in open(raw):
        o = json.loads(l)
        if o['ok']:
            byfile[o['path']] = o['results']
    outp = os.path.join(a.out, 'mythril_lf.jsonl.gz')
    with gzip.open(outp, 'wt') as fo:
        for l in gzip.open(os.path.join(a.tag, 'ext_lf_spec.jsonl.gz'), 'rt'):
            r = json.loads(l)
            s, t = r['span']
            fired = set()
            for x in byfile.get(r['path'], ()):
                if s <= x['line'] <= t:
                    c = SWC2CL.get(x['swc'])
                    fired.add('%s/MYTH_SWC%s' % (c, x['swc']) if c else 'X/MYTH_SWC%s' % x['swc'])
            fo.write(json.dumps(dict(path=r['path'], span=r['span'], gold=r.get('gold') or [],
                                     analysed=r['path'] in byfile, fired=sorted(fired))) + '\n')
    print('wrote', outp)


if __name__ == '__main__':
    main()
