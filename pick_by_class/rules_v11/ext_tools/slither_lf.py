r"""slither_lf.py - run Slither (crytic/slither, Trail of Bits) over a benchmark and write its findings
as per-function labelling functions, so it is measured with the SAME yardstick as this project's rules.

WHY. METHOD_CHARTER step 4 says read reputable tools before inventing fixes, and rule 8 says take their
VOCABULARY, not their thresholds. Until 2026-12-11 the tool repos were cloned on disk and none was
installed or run; the project's own rules were the only labelling functions measured. This is the
first of the external tools to be run end to end.

HOW. For every file the project's own measurement analysed (ext_findings.jsonl.gz), Slither is run
with the SAME solc version the pipeline compiled that file with, so a difference in results is a
difference in analysis, not in compiler. Each detector result is attached to the function span that
contains its first `function` element (or its first source line), and written as
`SLITHER/<check>` in the same row shape as ext_lf_spec.jsonl.gz.

Mapping to CL10 is explicit and documented below; a check with no defensible CL10 class is kept as
`SLITHER_X/<check>` and never counted for any class.

Run:
  python3 -I slither_lf.py --tag <dir with ext_findings.jsonl.gz> --bench <bench root> --out <dir>
"""
import os, re, sys, json, gzip, glob, argparse, subprocess, collections, multiprocessing as mp

SLITHER = '/home/user/tools/venv/bin/slither'
SOLCX = os.path.expanduser('~/.solcx')

# Slither check -> CL10. Each line states the mechanism the check detects. Checks that detect a
# different mechanism than the class names (e.g. divide-before-multiply is precision loss, not
# overflow) are NOT mapped; there is no Slither detector for pre-0.8 overflow or for TOD at all.
CL10 = {
    # Only the reentrancy checks whose OWN DEFINITION is a state-corrupting re-entry. My first mapping also
    # sent reentrancy-benign, reentrancy-events and reentrancy-unlimited-gas here; Slither documents those
    # as re-entry that cannot corrupt state, re-entry that only reorders events, and an informational
    # note about send/transfer. Measured once mapped wrongly: P 0.006 / 0.019 / 0.008 on Salzano against
    # 0.276 for reentrancy-eth. The correction follows Slither's definitions, not those numbers.
    'reentrancy-eth': 'Reentrancy', 'reentrancy-no-eth': 'Reentrancy', 'reentrancy-balance': 'Reentrancy',
    'suicidal': 'AccessControl', 'arbitrary-send-eth': 'AccessControl', 'arbitrary-send-erc20': 'AccessControl',
    'arbitrary-send-erc20-permit': 'AccessControl', 'unprotected-upgrade': 'AccessControl',
    'tx-origin': 'AccessControl', 'protected-vars': 'AccessControl', 'controlled-array-length': 'AccessControl',
    'controlled-delegatecall': 'CallToUnknown', 'delegatecall-loop': 'CallToUnknown',
    'unchecked-transfer': 'UnusedReturn', 'unchecked-lowlevel': 'UnusedReturn', 'unchecked-send': 'UnusedReturn',
    'unused-return': 'UnusedReturn',
    'timestamp': 'Timestamp', 'weak-prng': 'Timestamp',
    'calls-loop': 'DoSGas', 'costly-loop': 'DoSGas', 'msg-value-loop': 'DoSGas',
    'locked-ether': 'DoS', 'incorrect-equality': 'DoS',
}


def solc_path(ver):
    if not ver:
        return None
    v = re.match(r'(\d+\.\d+\.\d+)', str(ver))
    if not v:
        return None
    p = os.path.join(SOLCX, 'solc-v' + v.group(1))
    return p if os.path.exists(p) else None


# --- compiler from the PRAGMA, not from the pipeline's `solc` field --------------------------------
# The pipeline records the compiler it ended up PARSING with, which under PIPELINE_FIX_V3_PARSEONLY is
# often a fallback (0.8.19) rather than a version the file accepts - Slither then fails with "Source
# file requires different compiler version". So the version is chosen here the way solc-select
# would: the highest installed solc that satisfies the file's own pragma.
_INSTALLED = sorted((tuple(int(x) for x in m.group(1).split('.')), m.group(0))
                    for m in (re.match(r'solc-v(\d+\.\d+\.\d+)$', f) for f in os.listdir(SOLCX)) if m)
_PRAGMA = re.compile(r'pragma\s+solidity\s+([^;]+);')


def _v(s):
    t = [int(x) for x in re.findall(r'\d+', s)[:3]]
    return tuple(t + [0] * (3 - len(t)))


def _sat(ver, expr):
    for alt in expr.split('||'):
        ok = True
        for tok in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?(\d+(?:\.\d+){0,2})', alt):
            op, num = tok
            b = _v(num)
            if op == '^':
                hi = (b[0], b[1] + 1, 0) if b[0] == 0 else (b[0] + 1, 0, 0)
                ok &= b <= ver < hi
            elif op == '~':
                ok &= b <= ver < (b[0], b[1] + 1, 0)
            elif op == '>=':
                ok &= ver >= b
            elif op == '<=':
                ok &= ver <= b
            elif op == '>':
                ok &= ver > b
            elif op == '<':
                ok &= ver < b
            else:
                ok &= ver == b
        if ok:
            return True
    return False


def pick_solc(path):
    try:
        src = open(path, encoding='utf-8', errors='replace').read()
    except Exception:
        return None
    exprs = [m.group(1).strip() for m in _PRAGMA.finditer(src)]
    if not exprs:
        return None
    for ver, name in reversed(_INSTALLED):
        if all(_sat(ver, e) for e in exprs):
            return os.path.join(SOLCX, name)
    return None


# --- package imports, by compiler era --------------------------------------------------------------
# 449 of 948 DAppSCAN files import a package (@openzeppelin/contracts 304, -upgradeable 32,
# openzeppelin-solidity 26, contracts-ethereum-package 22, hardhat 22, zeppelin-solidity 16, uniswap 20)
# and none ships node_modules. Era-matched releases are installed under /home/user/tools/deps/vXX and
# remapped. A file pinned to a specific minor release can still fail against the era's release; that
# residue is counted, not hidden.
DEPS = '/home/user/tools/deps'
SOL_PKGS = {'@openzeppelin', '@uniswap', 'openzeppelin-solidity', 'zeppelin-solidity', 'hardhat'}


def remaps_for(solc):
    m = re.search(r'solc-v0\.(\d+)\.', solc or '')
    if not m:
        return ''
    nm = os.path.join(DEPS, 'v%02d' % int(m.group(1)), 'node_modules')
    if not os.path.isdir(nm):
        return ''
    out = []
    for name in sorted(os.listdir(nm)):
        if name not in SOL_PKGS:
            continue                 # hardhat pulls in hundreds of JS packages; remap Solidity ones only
        if name.startswith('@'):
            out.append('%s/=%s/' % (name, os.path.join(nm, name)))
        elif os.path.isdir(os.path.join(nm, name)):
            out.append('%s/=%s/' % (name, os.path.join(nm, name)))
    return ' '.join(out)


def run_one(args):
    bench, rel, ver, timeout = args
    p = os.path.join(bench, rel)
    sp = pick_solc(p) or solc_path(ver)
    out = dict(path=rel, ok=False, err=None, results=[], solc=os.path.basename(sp or ''))
    if not sp:
        out['err'] = 'no_solc_%s' % ver
        return out
    cmd = [SLITHER, p, '--solc', sp, '--json', '-', '--disable-color',
           '--solc-args', '--allow-paths /home/user/tools/deps,/home/user/inpluslab,/home/user/fsalzano']
    rm = remaps_for(sp)
    if rm:
        cmd += ['--solc-remaps', rm]
    try:
        cp = subprocess.run(cmd, cwd=os.path.dirname(p), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        out['err'] = 'timeout'
        return out
    try:
        d = json.loads(cp.stdout or '{}')
    except Exception:
        m = re.search(r'(Error: [^\n]{0,160})', cp.stderr or '')
        out['err'] = 'slither_fail:' + (m.group(1) if m else 'bad_json')
        return out
    if not d.get('success'):
        # Slither's JSON leaves `error` empty on a compile failure; the reason is on stderr. Keep the
        # first compiler error line, so a missing import (the dataset does not ship it) can be told
        # from a version mismatch or a real parse error.
        err = str(d.get('error') or '')
        if not err:
            m = re.search(r'(Error: [^\n]{0,160}|ParserError[^\n]{0,160}|TypeError[^\n]{0,160})', cp.stderr or '')
            err = m.group(1) if m else (cp.stderr or '').strip().splitlines()[-1:][0][:160] if cp.stderr else ''
        out['err'] = 'slither_fail:' + err[:200]
        return out
    out['ok'] = True
    want = os.path.abspath(p)
    for x in (d.get('results') or {}).get('detectors') or []:
        lines, fname = [], None
        for e in x.get('elements') or []:
            sm = e.get('source_mapping') or {}
            fa = sm.get('filename_absolute') or ''
            if fa and os.path.abspath(fa) != want:
                continue                     # a finding located in an imported file is not this file's
            if e.get('type') == 'function' and fname is None:
                fname = e.get('name')
                lines = sm.get('lines') or []
                break
            if not lines:
                lines = sm.get('lines') or []
        if lines:
            out['results'].append(dict(check=x['check'], impact=x.get('impact'),
                                       confidence=x.get('confidence'), fn=fname, line=lines[0]))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--tag', required=True)
    ap.add_argument('--bench', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--workers', type=int, default=3)
    ap.add_argument('--timeout', type=int, default=180)
    ap.add_argument('--attach-only', action='store_true',
                    help='rebuild slither_lf.jsonl.gz from an existing slither_raw.jsonl.gz')
    a = ap.parse_args()
    if a.attach_only:
        attach(a.tag, a.out)
        return
    files = []
    for ln in gzip.open(os.path.join(a.tag, 'ext_findings.jsonl.gz'), 'rt'):
        o = json.loads(ln)
        files.append((a.bench, o['path'], o.get('solc'), a.timeout))
    os.makedirs(a.out, exist_ok=True)
    raw = os.path.join(a.out, 'slither_raw.jsonl.gz')
    st = collections.Counter()
    with gzip.open(raw, 'wt') as fo, mp.Pool(a.workers) as pool:
        for i, o in enumerate(pool.imap_unordered(run_one, files, chunksize=2), 1):
            fo.write(json.dumps(o) + '\n')
            st['ok' if o['ok'] else (o['err'] or 'err').split(':')[0]] += 1
            if i % 100 == 0:
                print('  %d/%d %s' % (i, len(files), dict(st)), flush=True)
    print(json.dumps(dict(st), indent=1))
    attach(a.tag, a.out)


def attach(tag, outdir):
    """slither_raw.jsonl.gz -> slither_lf.jsonl.gz under the CURRENT CL10 mapping."""
    raw = os.path.join(outdir, 'slither_raw.jsonl.gz')
    a = argparse.Namespace(tag=tag, out=outdir)
    # attach to function spans -> one row per function, ext_lf_spec shape, fired = SLITHER/<check>
    byfile = collections.defaultdict(list)
    for ln in gzip.open(raw, 'rt'):
        o = json.loads(ln)
        if o['ok']:
            byfile[o['path']] = o['results']
    outp = os.path.join(a.out, 'slither_lf.jsonl.gz')
    n = 0
    with gzip.open(outp, 'wt') as fo:
        for ln in gzip.open(os.path.join(a.tag, 'ext_lf_spec.jsonl.gz'), 'rt'):
            r = json.loads(ln)
            s, t = r['span']
            fired = set()
            for x in byfile.get(r['path'], ()):
                if s <= x['line'] <= t:
                    c = CL10.get(x['check'])
                    fired.add('%s/SLITHER_%s' % (c, x['check']) if c else 'X/SLITHER_%s' % x['check'])
            fo.write(json.dumps(dict(path=r['path'], span=r['span'], gold=r.get('gold') or [],
                                     analysed=r['path'] in byfile, fired=sorted(fired))) + '\n')
            n += 1
    print('wrote', outp, n, 'function rows')


if __name__ == '__main__':
    main()
