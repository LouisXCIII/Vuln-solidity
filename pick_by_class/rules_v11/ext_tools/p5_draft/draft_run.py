#!/usr/bin/env python3
"""draft_run.py - assemble a per-contract DRAFTED harness, compile, run it, and read the FIXED-oracle verdict.

P5 step-2 (the recall finisher). A drafter (an LLM, or the heuristic in drafters.py) produces
{decls, setup, attack} for ONE contract; this fills drafted.t.sol.tmpl, appends a FIXED differential oracle
(the attacker's profit must strictly increase), compiles the target with its own solc (cross-version),
deploys it from injected creation bytecode, and runs `forge test`. The drafter owns SETUP/ATTACK; the oracle
owns the assertion -> a wrong draft is not_triggered, never a false confirm (0-FP by construction). LLM
explores, EVM decides; the LLM does harness synthesis, not labelling.

Self-contained (stdlib only; no sigmine import): the solc helpers are inlined so this runs in this repo
beside mythril_lf.py / consensus_tier.py. Confirmed rows feed the existing p5 LF (consensus_tier STRONG['p5']
/ the label fusion), same as template P5.

    python3 -I pick_by_class/rules_v11/ext_tools/p5_draft/draft_run.py --row row.json --draft draft.json \
        --forge <forge> --solc-dir <dir of solc-vX.Y.Z> [--keep-work]
row.json:   {id, file|code, contract, func, cls}        draft.json: {decls, setup, attack}
"""
import argparse, json, os, re, shutil, subprocess, sys, time, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
TPL = os.path.join(HERE, 'drafted.t.sol.tmpl')
SIG = os.path.join(HERE, 'SigmineTest.sol')


def pick_solc(src, solc_dir):
    if not solc_dir:
        return None
    vers = []
    for f in os.listdir(solc_dir):
        m = re.fullmatch(r'solc-v?(\d+)\.(\d+)\.(\d+)', f)
        if m:
            vers.append(tuple(int(x) for x in m.groups()))
    if not vers:
        return None
    m = re.search(r'pragma\s+solidity\s*([^;]*);', src)
    spec = m.group(1) if m else ''
    good = []
    for v in sorted(vers):
        ok = True
        for op, a, b, c in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*(\d+)\.(\d+)(?:\.(\d+))?', spec):
            w = (int(a), int(b), int(c or 0)); op = op or '='
            cond = {'^': v >= w and (v[0] == w[0] if w[0] else v[:2] == w[:2]), '~': v >= w and v[:2] == w[:2],
                    '>=': v >= w, '>': v > w, '<=': v <= w, '<': v < w, '=': v == w}[op]
            ok = ok and cond
        if ok:
            good.append(v)
    v = max(good) if good else max(vers)
    return os.path.join(os.path.abspath(solc_dir), 'solc-v%d.%d.%d' % v)


def contract_of(src, want):
    return bool(re.search(r'\bcontract\s+%s\b' % re.escape(want), src))


def build_bin(src, contract, work, solc, timeout):
    solc_bin = solc or shutil.which('solc')
    if not solc_bin:
        return dict(error='no solc (pass --solc-dir)')
    srcpath = os.path.join(work, 'targetsrc', 'Target.sol')
    try:
        pr = subprocess.run([solc_bin, '--combined-json', 'abi,bin', '--optimize', srcpath],
                            capture_output=True, text=True, timeout=timeout, cwd=work)
    except subprocess.TimeoutExpired:
        return dict(error='solc timeout')
    if pr.returncode != 0:
        msg = (pr.stderr or pr.stdout).strip().splitlines()
        return dict(error='; '.join(l for l in msg if 'rror' in l)[:200] or 'solc failed')
    try:
        J = json.loads(pr.stdout)
    except Exception:
        return dict(error='solc json parse')
    key = next((k for k in J.get('contracts', {}) if k.split(':')[-1] == contract), None)
    if key is None:
        return dict(error='contract %s not produced (abstract/interface?)' % contract)
    c = J['contracts'][key]
    if not c.get('bin'):
        return dict(error='no bytecode for %s (abstract?)' % contract)
    return dict(ok=True, bin=c['bin'])


def assemble(bytecode, draft):
    t = open(TPL).read()
    for k, key in (('{{BYTECODE}}', None), ('{{DECLS}}', 'decls'), ('{{SETUP}}', 'setup'), ('{{ATTACK}}', 'attack')):
        t = t.replace(k, bytecode if key is None else (draft.get(key) or ''))
    return t


def run_draft(row, draft, a):
    rid = row.get('id') or '%s:%s' % (row.get('contract'), row.get('func'))
    base = dict(id=rid, cls=row.get('cls'), contract=row.get('contract'))
    src = row.get('code_full') or (open(row['file'], encoding='utf-8', errors='replace').read()
                                   if row.get('file') and os.path.exists(row['file']) else row.get('code'))
    if not src or not row.get('contract') or not contract_of(src, row['contract']):
        return dict(base, verdict='inconclusive', reason='no deployable contract source')
    work = tempfile.mkdtemp(prefix='p5draft_')
    try:
        for d in ('test', 'targetsrc'):
            os.makedirs(os.path.join(work, d))
        os.makedirs(os.path.join(work, 'src'))
        open(os.path.join(work, 'targetsrc', 'Target.sol'), 'w', encoding='utf-8', errors='surrogateescape').write(src)
        shutil.copy(SIG, os.path.join(work, 'test', 'SigmineTest.sol'))
        art = build_bin(src, row['contract'], work, pick_solc(src, a.solc_dir), a.timeout)
        if art.get('error'):
            return dict(base, verdict='inconclusive', reason='target compile: ' + art['error'])
        open(os.path.join(work, 'test', 'Exploit.t.sol'), 'w').write(assemble(art['bin'], draft))
        open(os.path.join(work, 'foundry.toml'), 'w').write(
            '[profile.default]\nsrc="src"\ntest="test"\nout="out"\nlibs=[]\nsolc="%s"\nevm_version="%s"\nauto_detect_solc=false\n'
            % (a.harness_solc, a.evm_version))
        env = dict(os.environ, FOUNDRY_DISABLE_NIGHTLY_WARNING='1')
        t0 = time.time()
        try:
            pr = subprocess.run([a.forge, 'test', '--match-path', 'test/Exploit.t.sol', '--json'],
                                cwd=work, env=env, capture_output=True, text=True, timeout=a.timeout)
        except subprocess.TimeoutExpired:
            return dict(base, verdict='inconclusive', reason='forge timeout')
        secs = round(time.time() - t0, 1)
        report = None
        for l in pr.stdout.splitlines():
            if l.startswith('{'):
                try:
                    report = json.loads(l); break
                except Exception:
                    pass
        if report is None:
            err = pr.stdout + pr.stderr
            why = 'compile_failed' if ('Compiler run failed' in err or 'error[' in err or 'ParserError' in err) else 'setup_or_compile'
            return dict(base, verdict='inconclusive', reason=why, seconds=secs, log=err[-500:] if a.keep_work else None)
        tests = {n: r for s in report.values() for n, r in (s.get('test_results') or {}).items()}
        exp = {n: r for n, r in tests.items() if n.startswith('test_exploit')}
        sts = [r.get('status') for r in exp.values()]
        if sts and all(s == 'Success' for s in sts):
            return dict(base, verdict='confirmed', seconds=secs)
        if any(s not in ('Success', 'Skipped') for s in sts):
            return dict(base, verdict='not_triggered', seconds=secs,
                        reason={n: (r.get('reason') or 'oracle not met') for n, r in exp.items() if r.get('status') != 'Success'})
        return dict(base, verdict='inconclusive', reason='skipped/no exploit test', seconds=secs)
    finally:
        if a.keep_work:
            base['work'] = work
        else:
            shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--row', required=True); ap.add_argument('--draft', required=True)
    ap.add_argument('--forge', default=shutil.which('forge') or 'forge'); ap.add_argument('--solc-dir')
    ap.add_argument('--timeout', type=int, default=120); ap.add_argument('--keep-work', action='store_true')
    ap.add_argument('--evm-version', default='cancun'); ap.add_argument('--harness-solc', default='0.8.24')
    a = ap.parse_args()
    print(json.dumps(run_draft(json.load(open(a.row)), json.load(open(a.draft)), a), indent=1))


if __name__ == '__main__':
    main()
