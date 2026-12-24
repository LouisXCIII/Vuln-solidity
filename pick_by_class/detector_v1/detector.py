"""detector_v1: one Solidity file in, alerts or abstention out. Rules first, then a run of the code; no language model and no trained model.

  scan(source) -> {'status': 'ok' or why nothing could be compiled, 'solc', 'alerts': [...], 'dropped': [...], 'errors': [...]}
  1. rules      only the shapes in shapes.ALERT, each from its own unchanged file (rules v13, v14, v14_ctu_ac, v15_tod)
  2. filter     UnusedReturn: exec_check_v1 (the failing call must go unnoticed); all others: alert_filter_v1
  3. decision   kept by the filter -> alert. Everything else, a crash or the time limit included -> silent, listed in 'dropped' with the reason.
An empty 'alerts' means "nothing to say", never "safe".

Off by default: detect() answers only with DETECTOR_V1=1, and nothing in the repository imports this file. The flags of the single rules are not used and stay off.
  SOLC_DIR=DIR python3 -I detector.py FILES.txt OUT.jsonl [--jobs 4]      (DIR: solc-v0.8.28, ...; pip: pyrevm eth-abi "eth-hash[pycryptodome]")
"""
import argparse
import collections
import hashlib
import json
import multiprocessing
import os
import re
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
P = os.path.dirname(HERE)
sys.path[:0] = [HERE] + [os.path.join(P, d) for d in ('rules_v13', 'rules_v14', 'rules_v14_ctu_ac', 'rules_v15_tod', 'alert_filter_v1', 'exec_check_v1')]
sys.setrecursionlimit(max(8000, sys.getrecursionlimit()))
import ac_more  # noqa: E402
import alert_filter  # noqa: E402
import ctu_ac  # noqa: E402
import facts  # noqa: E402
import flow_exec  # noqa: E402
import shapes  # noqa: E402
import time_reen_typed  # noqa: E402
import tod_typed  # noqa: E402
import unused_return_exec as ur_exec  # noqa: E402
import ur_typed as U  # noqa: E402
from flat import flat  # noqa: E402

ur_exec.U = U
RULE_SECONDS, FILTER_SECONDS, COMPILE_SECONDS = 40, 240, 60
_COMMENT = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/')
_TRADE = re.compile(r'\.\s*(?:swap\w*|exchange\w*|exact(?:Input|Output)\w*|\w*[tT]oToken\w*|\w*ToEth\w*|add_?[lL]iquidity\w*|remove_?[lL]iquidity\w*|increaseLiquidity|joinPool|exitPool)'
                    r'\s*(?:\{[^}]*\})?\s*(?:\.value\([^)]*\))?\(')
_HASH, _CLOCK = re.compile(r'keccak256|sha3|sha256'), re.compile(r'\bnow\b|block\.timestamp')
_candidates = U.candidate_versions
_ur_sites = ur_exec.sites


class Late(BaseException):
    """Time limit. Not an Exception, so that no `except Exception` in the rules swallows it."""


class limit:
    def __init__(self, seconds): self.seconds = seconds

    def __enter__(self):
        def late(*_):
            signal.alarm(2)                                                  # again, should a bare except eat the first one
            raise Late()
        self.old = signal.signal(signal.SIGALRM, late); signal.alarm(self.seconds)

    def __exit__(self, *_):
        signal.alarm(0); signal.signal(signal.SIGALRM, self.old)


class versions_fixed:
    """The checks pick a compiler from the text they get; the joined text has lost its pragmas, so they are told the versions of the original."""
    def __init__(self, fit): self.fit = fit
    def __enter__(self): U.candidate_versions = lambda *a, **k: self.fit
    def __exit__(self, *_): U.candidate_versions = _candidates


_have = None


def versions(source):
    global _have
    if _have is None:
        _have = U.installed(); U.installed = lambda: _have
    fit = _candidates({'a': source})
    if not fit:                                                             # pragmas that contradict each other: the newest one named
        named = [tuple(map(int, y)) for x in re.findall(r'\bpragma\s+solidity\s+([^;]+);', U.V12.strip(source)) for y in re.findall(r'(\d+)\.(\d+)\.(\d+)', x)]
        fit = [v for v in sorted(_have) if named and v[:2] == max(named)[:2] and v >= max(named)][-1:]
    return fit


class Build:
    """Bytecode and interfaces of one file for flow_exec, compiled at most once per setting."""
    def __init__(self, source, joined, fit): self.texts, self.fit, self.done = (source, joined), fit, {}

    def _out(self, v, k, how):
        if (v, k, how) not in self.done:
            keys = ['abi', 'evm.methodIdentifiers'] if how == 'abi' else ['abi', 'evm.deployedBytecode.object', 'evm.methodIdentifiers'] + ['evm.deployedBytecode.immutableReferences'] * (v >= (0, 6, 5))
            settings = {'outputSelection': {'*': {'*': keys}}}
            if how != 'abi': settings['optimizer'] = {'enabled': True, 'runs': 200} if how == 'opt' else {'enabled': True}
            if how == 'ir': settings['viaIR'] = True
            req = {'language': 'Solidity', 'sources': {'a.sol': {'content': U._SPDX.sub('SPDX-License-Identifier.', self.texts[k])}}, 'settings': settings}
            try:
                r = subprocess.run([_have[v], '--standard-json'], input=json.dumps(req).encode('utf-8', 'replace'), capture_output=True, timeout=COMPILE_SECONDS)
                self.done[v, k, how] = json.loads(r.stdout)['contracts']['a.sol']
            except (subprocess.TimeoutExpired, ValueError, KeyError, OSError):
                self.done[v, k, how] = {}
        return self.done[v, k, how]

    def contract(self, name):
        for v in self.fit:
            for k in (0, 1):
                for how in ('opt',) + (('ir',) if v >= (0, 8, 13) else ()):
                    c = self._out(v, k, how).get(name)
                    code = c and re.sub(r'__.{38}', '00' * 20, c['evm']['deployedBytecode']['object'])
                    if code:
                        refs = c['evm']['deployedBytecode'].get('immutableReferences') or {}
                        return dict(v=v, abi=c['abi'], code=bytes.fromhex(code), ids=c['evm']['methodIdentifiers'], imm=[(x['start'], n) for n, l in refs.items() for x in l])
        return None

    def venues(self):
        for v in self.fit:
            for k in (0, 1):
                got = self._out(v, k, 'abi')
                if got: return flow_exec.venues([(c['abi'], c['evm']['methodIdentifiers']) for c in got.values()])
        return flow_exec.venues([])


def candidates(source, joined, fit, errors):
    """-> (alerts of the allowed shapes, version) or (None, reason)."""
    why = 'no_solc_for_pragma'
    for v in fit:
        got, why = U._solc(v, {'a.sol': joined}, (), RULE_SECONDS)
        if got: ast = got['a.sol']; break
    else:
        return None, why
    raw = joined.encode('utf-8', 'replace'); text = raw.decode('utf-8', 'replace'); bare = _COMMENT.sub(' ', source); out = []

    def cut(src):
        a, n = map(int, src.split(':')[:2]); return raw[a:a + n].decode('utf-8', 'replace')

    def rules_ctu_ac():
        unit = facts.Unit({'a.sol': ast}, {'a.sol': joined})
        for f in ctu_ac.findings(unit) + ac_more.findings(unit):
            yield dict(pid=f['pid'], contract=f['contract'], function=f['function'], line=f['line'], src=unit.text(unit.functions[f['fn_id']]))

    def rules_tod():
        for f in tod_typed.findings([ast], [text], v, []):
            yield dict(pid=f['pid'], contract=f['contract'], function=f['entry'], line=f['line'], src=cut(f['entry_src']) + ('' if f['fn_src'] == f['entry_src'] else '\n' + cut(f['fn_src'])))

    def rules_time():
        for f in time_reen_typed.findings([ast], [text], v, want=('Timestamp',), errors=[]):
            yield dict(pid=f['pid'], contract=f['contract'], function=f['function'], line=f['line'], src=cut(f['fsrc']))

    def rules_ur():
        at = {}
        for con in ast['nodes']:
            for fn in con.get('nodes', []) if con['nodeType'] == 'ContractDefinition' else []:
                if fn['nodeType'] == 'FunctionDefinition':
                    a, n = map(int, fn['src'].split(':')[:2]); at.setdefault(con['name'], []).append((raw.count(b'\n', 0, a) + 1, raw.count(b'\n', 0, a + n) + 1, fn))
        for f in U.findings(ast, joined):
            fn = [x for lo, hi, x in at[f['contract']] if lo <= f['line'] <= hi and (x.get('name') or x.get('kind') or '') == f['function']][0]
            yield dict(f, src=cut(fn['src']))

    for name, wanted, rule in (('ctu_ac', True, rules_ctu_ac), ('tod', _TRADE.search(bare), rules_tod),
                               ('time', '%' in bare and _HASH.search(bare) and _CLOCK.search(bare), rules_time), ('ur', True, rules_ur)):
        if not wanted: continue
        try:
            with limit(RULE_SECONDS): found = list(rule())
        except Late: errors.append(name + ': time limit'); continue
        except Exception as e: errors.append('%s: %s' % (name, repr(e)[:120])); continue
        out += [f for f in found if f['pid'] in shapes.ALERT]
    return out, '%d.%d.%d' % v


def unused_return_seen(joined, fit, alerts):
    """-> {(contract, function, line): verdict of exec_check_v1} for the alerted calls only."""
    rows = {}
    ur_exec.sites = lambda ast, src: (s for s in _ur_sites(ast, src) if s[0]['v13'])
    try:
        with tempfile.NamedTemporaryFile('w', suffix='.sol', encoding='utf-8', errors='replace') as f, versions_fixed(fit):
            f.write(joined); f.flush()
            for r in ur_exec.check_file(f.name):
                if 'contract' in r: rows.setdefault((r['contract'], r['function']), []).append(r)
    finally:
        ur_exec.sites = _ur_sites
    out = {}
    for a in alerts:                                                        # the rule names the line of the statement, the check that of the call
        near = [r for r in rows.get((a['contract'], a['function']), []) if r['line'] >= a['line']]
        out[a['contract'], a['function'], a['line']] = min(near, key=lambda r: r['line'])['res'] if near else 'NOT_RUN'
    return out


def scan(source):
    began, errors = time.time(), []
    joined, fit = flat(source), versions(source)
    found, how = candidates(source, joined, fit, errors)
    if found is None:
        return dict(status=str(how)[:120], solc=None, alerts=[], dropped=[], errors=errors, seconds=round(time.time() - began, 1))
    build, art, venues, ur = Build(source, joined, fit), {}, None, None
    for f in found:
        cls, f['group'] = shapes.ALERT[f['pid']][:2]
        f['class'] = cls
        try:
            with limit(FILTER_SECONDS):
                if cls == 'UnusedReturn':
                    if ur is None: ur = 'failed'; ur = unused_return_seen(joined, fit, [x for x in found if x['pid'].startswith('RET_')])
                    verdict = ur[f['contract'], f['function'], f['line']] if ur != 'failed' else 'NOT_RUN'
                    f['keep'], f['why'] = verdict in ('IGNORED', 'DIFFERS'), 'the call fails: ' + verdict
                else:
                    if f['contract'] not in art: art[f['contract']] = build.contract(f['contract'])
                    a = art[f['contract']]
                    if a and cls in ('TOD', 'Timestamp'):
                        if venues is None: venues = build.venues()
                        a['venues'] = venues
                    with versions_fixed(fit):
                        f['keep'], f['why'] = alert_filter.keep(f['pid'], f['function'], art=a, source=joined if cls in ('AccessControl', 'CallToUnknown') else None, contract=f['contract'])
        except Late: f['keep'], f['why'] = False, 'time limit'
        except Exception as e: f['keep'], f['why'] = False, 'error ' + repr(e)[:120]
        f['why'] = str(f['why'])[:200]
    split = lambda want: [{k: x for k, x in f.items() if k != 'keep'} for f in found if bool(f['keep']) == want]
    return dict(status='ok', solc=how, alerts=split(True), dropped=split(False), errors=errors, seconds=round(time.time() - began, 1))


def enabled():
    return os.environ.get('DETECTOR_V1', '0') == '1'


def detect(source, on=None):
    """Alerts only; [] while the flag is off."""
    return scan(source)['alerts'] if (enabled() if on is None else on) else []


# ---- freeze ----------------------------------------------------------------------------------------------------------------------------

FILES = ('detector_v1/detector.py', 'detector_v1/shapes.py', 'rules_v12/template_rules.py', 'rules_v13/ur_typed.py', 'rules_v14/time_reen_typed.py', 'rules_v14_ctu_ac/facts.py',
         'rules_v14_ctu_ac/ctu_ac.py', 'rules_v14_ctu_ac/ac_more.py', 'rules_v14_ctu_ac/flat.py', 'rules_v14_ctu_ac/exec_confirm.py', 'rules_v15_tod/tod_typed.py',
         'alert_filter_v1/alert_filter.py', 'alert_filter_v1/flow_exec.py', 'exec_check_v1/unused_return_exec.py', 'exec_check_v1/forced_evm.py')


def fingerprint():
    return {f: hashlib.sha256(open(os.path.join(P, f), 'rb').read()).hexdigest() for f in FILES}


def frozen():
    """Files that differ from FROZEN.json; [] = this is the frozen version."""
    want = json.load(open(os.path.join(HERE, 'FROZEN.json')))['sha256']; have = fingerprint()
    return sorted(f for f in set(want) | set(have) if want.get(f) != have.get(f))


def _one(path):
    try: r = scan(open(path, encoding='utf-8', errors='replace').read())
    except Exception as e: r = dict(status='crash ' + repr(e)[:120], solc=None, alerts=[], dropped=[], errors=[], seconds=None)
    return dict(path=path, **r)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('files'); ap.add_argument('out'); ap.add_argument('--jobs', type=int, default=os.cpu_count())
    ap.add_argument('--stop-after', type=float, default=0, help='seconds; a later run continues where this one stopped'); a = ap.parse_args()
    done = {json.loads(l)['path'] for l in open(a.out)} if os.path.exists(a.out) else set()
    todo = [x for x in open(a.files).read().split('\n') if x and x not in done]
    n, end = collections.Counter(), time.time() + a.stop_after
    with multiprocessing.Pool(a.jobs, maxtasksperchild=300) as pool, open(a.out, 'a', buffering=1) as f:
        for r in pool.imap_unordered(_one, todo, 2):
            f.write(json.dumps(r) + '\n'); n['files'] += 1; n['compiled'] += r['status'] == 'ok'
            for x in r['alerts']: n['alert ' + x['pid']] += 1
            for x in r['dropped']: n['dropped ' + x['pid']] += 1
            if a.stop_after and time.time() > end: pool.terminate(); break
    print(json.dumps(n, indent=1, sort_keys=True))


if __name__ == '__main__': main()
