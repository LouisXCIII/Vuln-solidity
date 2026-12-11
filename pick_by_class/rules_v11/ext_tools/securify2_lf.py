r"""securify2_lf.py - run Securify2 (ETH Zurich, CCS 2018; Datalog over a dataflow IR) and write its
violations as per-function labelling functions, same yardstick as the other ext_tools runners.

Scope, stated: Securify2 analyses Solidity >= 0.5.8 and its Docker image carries ONE solc (0.5.12), so
only files whose pragma admits 0.5.12 can run - on DAppSCAN 24 self-contained files plus 61 that import.
SmartBugs-curated and Salzano are 0.4-era and outside it entirely. Numbers from this tool rest on a few
dozen files and are reported as coverage, not as a verdict.

The image is built from a COPY of eth-sri/securify2 whose Dockerfile was changed in two ways only:
trust this session's egress CAs (four certificates from /root/.ccr/ca-bundle.crt), and pin graphviz to
0.20.1 because the unpinned requirement now resolves to a release that needs Python >= 3.9 while the
image is 3.7. No analysis code was changed.

Pattern -> CL10 follows the same rule as slither_lf: only patterns whose own definition is the class's
mechanism. reentrancy-benign is excluded for the same reason as Slither's.
"""
import os, re, sys, json, gzip, argparse, subprocess, collections, multiprocessing as mp

KEYS = [  # (substring of the printed Pattern name, lowercase) -> CL10
    ('benign', None),
    ('reentrancy', 'Reentrancy'), ('dao', 'Reentrancy'),
    ('transaction order', 'TOD'), ('tod ', 'TOD'),
    ('unrestricted ether', 'AccessControl'), ('selfdestruct', 'AccessControl'),
    ('unrestricted write', 'AccessControl'), ('arbitrary send', 'AccessControl'), ('tx.origin', 'AccessControl'),
    ('tx origin', 'AccessControl'),
    ('delegatecall', 'CallToUnknown'),
    ('unhandled exception', 'UnusedReturn'), ('unused return', 'UnusedReturn'),
    ('timestamp', 'Timestamp'),
    ('call in loop', 'DoSGas'), ('gas limit', 'DoSGas'),
    ('locked ether', 'DoS'),
]


def cls_of(pattern):
    p = pattern.lower()
    for k, c in KEYS:
        if k in p:
            return c, k
    return 'X', None


BLOCK = re.compile(r'Severity:\s*(\S+).*?Pattern:\s*([^\n]+).*?Type:\s*(\S+).*?Line:\s*(\d+)', re.S)


def run_one(args):
    bench, rel, timeout = args
    p = os.path.join(bench, rel)
    out = dict(path=rel, ok=False, err=None, results=[])
    try:
        cp = subprocess.run(['docker', 'run', '--rm', '-v', '%s:/share:ro' % os.path.dirname(p),
                             'securify2', '/share/' + os.path.basename(p)],
                            capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        out['err'] = 'timeout'; return out
    txt = re.sub(r'\x1b\[[0-9;]*m', '', (cp.stdout or '') + (cp.stderr or ''))
    if 'Severity:' not in txt:
        m = re.search(r'(Error[^\n]{0,160}|error[^\n]{0,160}|Exception[^\n]{0,160})', txt)
        if m or cp.returncode:
            out['err'] = 'sec2_fail:' + (m.group(1) if m else 'rc=%d' % cp.returncode); return out
    out['ok'] = True
    for sev, pat, typ, line in BLOCK.findall(txt):
        out['results'].append(dict(sev=sev, pattern=pat.strip(), type=typ, line=int(line)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tag', required=True); ap.add_argument('--bench', required=True)
    ap.add_argument('--out', required=True); ap.add_argument('--files', required=True)
    ap.add_argument('--workers', type=int, default=2); ap.add_argument('--timeout', type=int, default=900)
    a = ap.parse_args()
    files = [(a.bench, p, a.timeout) for p in json.load(open(a.files))]
    os.makedirs(a.out, exist_ok=True)
    raw = os.path.join(a.out, 'securify2_raw.jsonl'); st = collections.Counter()
    with open(raw, 'w') as fo, mp.Pool(a.workers) as pool:
        for i, o in enumerate(pool.imap_unordered(run_one, files, chunksize=1), 1):
            fo.write(json.dumps(o) + '\n'); fo.flush()
            st['ok' if o['ok'] else (o['err'] or 'err').split(':')[0]] += 1
            print('  %d/%d %s' % (i, len(files), dict(st)), flush=True)
    byfile = {json.loads(l)['path']: json.loads(l)['results'] for l in open(raw) if json.loads(l)['ok']}
    outp = os.path.join(a.out, 'securify2_lf.jsonl.gz')
    with gzip.open(outp, 'wt') as fo:
        for l in gzip.open(os.path.join(a.tag, 'ext_lf_spec.jsonl.gz'), 'rt'):
            r = json.loads(l); s, t = r['span']; fired = set()
            for x in byfile.get(r['path'], ()):
                if s <= x['line'] <= t and x['type'].lower() == 'violation':
                    c, k = cls_of(x['pattern'])
                    if c:
                        fired.add('%s/SEC2_%s' % (c, re.sub(r'\W+', '_', x['pattern'])))
            fo.write(json.dumps(dict(path=r['path'], span=r['span'], gold=r.get('gold') or [],
                                     analysed=r['path'] in byfile, fired=sorted(fired))) + '\n')
    print('wrote', outp)


if __name__ == '__main__':
    main()
