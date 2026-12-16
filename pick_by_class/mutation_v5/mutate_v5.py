"""mutate_v5.py (2026-12-16) - mutation v5 Arm A candidate generation (PREREG_mutation_v5 §2, R1, A1, A1.1). Candidates only: nothing is
used before the per-operator, per-validity-level gate (§3, A1.1).

Hosts = disl_hosts + local_hosts rows minus every formal EXCLUDE list (contracts by src_sha1, functions by src_sha1 + fn). Per host and op:
  CT_G1   delete every access gate of the function (only* modifier invocations, msg.sender require / if-revert, _check*(...);, hasRole)
  CT_G2   delete the whitelist require(s) on the target
  RE_G1   delete the nonReentrant modifier (skipped if another lock is visible: locked / _status / reentr* / mutex)
  TOD_G1  delete the require(s) enforcing the slippage parameter; if none, replace the slippage argument passed on with 0
  DOS_G1  delete the length-bound require(s)
Spans are found on comment-blanked text and deleted from the original text (comments kept). Postconditions (pinned rules, every level):
CT_* -> CTU v12 fires on the mutant and not on the host; RE_G1 -> no nonReentrant / lock left; TOD_G1 / DOS_G1 -> no enforcing require left.
Every mutant: token-level check that each deleted span is one complete modifier invocation or one complete statement (or one identifier
replaced by 0 for TOD_G1) and that the mutant's tokens equal the host's tokens minus the span tokens (diff = span only).
Validity (A1): 'compile' if the host compiles standalone with the pragma-matched solc, then the mutant must compile; else 'parse' for
>= 0.7 (solc --stop-after parsing on host and mutant); else 'structural'. solc actually used is recorded.
Decoys (§3, R1.4): a sibling public / external non-host function of the same source with one complete `emit ...;` deleted, the closest in
deleted-token count to the mutant; same checks.
External tool calls: solc under prlimit --as=8000000000, 4 workers.
  python3 pick_by_class/mutation_v5/mutate_v5.py [--workers 4]
Out: mutants/cands.jsonl.gz, mutants/src/<id>.sol, mutants/RECHECK.tsv (mutant_id, src_sha1, fn, code_path), mutants/GEN_STATS.json
"""
import os, sys, re, json, gzip, glob, hashlib, argparse, subprocess, tempfile, collections, multiprocessing as mp
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import scan_disl_hosts as S, hosts_v5 as H
R = H.R; BP = S.C.BP; OUT = os.path.join(HERE, 'mutants'); SOLCX = os.path.expanduser('~/.solcx')
CLS = {'CT_G1': 'CallToUnknown', 'CT_G2': 'CallToUnknown', 'RE_G1': 'Reentrancy', 'TOD_G1': 'TOD', 'DOS_G1': 'DoS'}
LOCK = re.compile(r'\b(locked|_locked|_status|reentr\w*|mutex|_lock)\b', re.I)
IDENT = re.compile(r'[A-Za-z_$][\w$]*$')


def vtuple(v): return tuple(int(x) for x in v.split('.'))


VERS = sorted([d.split('-v')[1] for d in os.listdir(SOLCX) if d.startswith('solc-v') and d != 'solc-v0.5.17'], key=vtuple)


def solc_for(src):
    m = re.search(r'pragma\s+solidity\s+([^;]+);', src)
    if not m: return None
    ok = []
    for v in VERS:
        t = vtuple(v); good = True
        for op, x in re.findall(r'(\^|~|>=|<=|>|<|=)?\s*(\d+\.\d+\.\d+)', m.group(1)):
            x = vtuple(x)
            if op == '^': good &= (t >= x and t[:2] == x[:2]) if x[0] == 0 else (t[0] == x[0] and t >= x)
            elif op == '~': good &= t >= x and t[:2] == x[:2]
            elif op == '>=': good &= t >= x
            elif op == '>': good &= t > x
            elif op == '<=': good &= t <= x
            elif op == '<': good &= t < x
            else: good &= t == x
        if good: ok.append(v)
    return ok[-1] if ok else None


def run_solc(v, src, parse_only):
    with tempfile.NamedTemporaryFile('w', suffix='.sol', delete=False, encoding='utf-8', errors='surrogateescape') as f: f.write(src)
    try:
        args = ['prlimit', '--as=8000000000', os.path.join(SOLCX, 'solc-v' + v)] + (['--stop-after', 'parsing'] if parse_only else ['--bin']) + [f.name]
        return subprocess.run(args, capture_output=True, text=True, timeout=180).returncode == 0
    except subprocess.TimeoutExpired: return False
    finally: os.unlink(f.name)


def blank_comments(t): return H.CMT.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), t)


def spans(op, t):
    """(start, end, replacement) spans on the function text t (same offsets in t and its comment-blanked copy)."""
    b = blank_comments(t); i = b.find('{'); hd = b[:i]; out = []
    if op == 'CT_G1':
        out += [(m.start(), m.end(), '') for m in H.GATE_MOD.finditer(hd) if m.group(1).lower().startswith('only')]
        out += [(i + m.start(), i + m.end(), '') for m in H.GATE_REQ.finditer(b[i:])]
    elif op == 'CT_G2':
        out += [(i + m.start(), i + m.end(), '') for m in H.WL.finditer(b[i:])]
    elif op == 'RE_G1':
        out += [(m.start(), m.end(), '') for m in re.finditer(r'\bnonReentrant\b(\s*\(\s*\))?', hd)]
    elif op == 'TOD_G1':
        req = [(i + m.start(), i + m.end(), '') for m in re.finditer(r'require\s*\([^;]*' + H.SLIP + r'[^;]*\)\s*;', b[i:])]
        if req: out += req
        else:
            ps = {m.group(1) for m in re.finditer(H.SLIP, hd)}
            for m in (re.finditer(r'[,(]\s*(' + '|'.join(map(re.escape, ps)) + r')\s*(?=[,)])', b[i:]) if ps else []):
                out.append((i + m.start(1), i + m.end(1), '0'))
    elif op == 'DOS_G1':
        out += [(i + m.start(), i + m.end(), '') for m in re.finditer(r'require\s*\([^;]*\.length\s*(<=|<)[^;]*\)\s*;', b[i:])]
    out = sorted(set(out))
    return [s for k, s in enumerate(out) if all(s[0] >= o[1] or s[1] <= o[0] for o in out[:k])]   # drop overlaps


def apply(t, sp):
    for s, e, rep in sorted(sp, reverse=True): t = t[:s] + rep + t[e:]
    return t


def bal(tk): return all(tk.count(a) == tk.count(c) for a, c in (('(', ')'), ('{', '}'), ('[', ']')))


def complete_unit(txt, rep):
    """token-level: one complete modifier invocation, one complete statement, or one identifier replaced by 0."""
    tk = BP.toks(txt)
    if not tk or not bal(tk): return False
    if rep == '0': return len(tk) == 1 and bool(IDENT.match(tk[0]))
    if IDENT.match(tk[0]) and (len(tk) == 1 or (tk[1] == '(' and tk[-1] == ')' and tk.count(';') == 0)): return True       # modifier
    if tk[-1] == ';' and tk.count(';') == 1: return True                                                                     # statement
    if tk[0] == 'if' and tk[-1] == '}' and tk.count('{') == 1: return True                                                  # if (...) { revert ...; }
    return False


def diff_only(host, sp, mfn):
    exp, cur = [], 0
    for s, e, rep in sorted(sp):
        exp += BP.toks(host[cur:s]) + BP.toks(rep); cur = e
    return BP.toks(mfn) == exp + BP.toks(host[cur:])


def post(op, host, mut):
    m = H.CMT.sub(' ', mut)
    if op in ('CT_G1', 'CT_G2'): return bool(R.detect(mut)) and not R.detect(host)
    if op == 'RE_G1': return 'nonReentrant' not in m and not LOCK.search(m)
    if op == 'TOD_G1': return not re.search(r'require\s*\([^;]*' + H.SLIP, m) and mut != host
    if op == 'DOS_G1': return not re.search(r'require\s*\([^;]*\.length\s*(<=|<)', m)
    return False


def validity(src, msrc):
    v = solc_for(src)
    if v and run_solc(v, src, False): return ('compile', v) if run_solc(v, msrc, False) else (None, v)
    if v and vtuple(v) >= (0, 7, 0): return ('parse', v) if run_solc(v, src, True) and run_solc(v, msrc, True) else (None, v)
    return 'structural', v


def splice(src, ls, le, new_fn):
    L = src.split('\n'); return '\n'.join(L[:ls - 1] + new_fn.split('\n') + L[le:])


def job(item):
    r, src = item; L = src.split('\n'); host = '\n'.join(L[r['ls'] - 1:r['le']]); res = []
    for op in r['ops']:
        if op not in CLS: continue
        sp = spans(op, host)
        if not sp: res.append(('skip', op, 'no_span')); continue
        if not all(complete_unit(host[s:e], rep) for s, e, rep in sp): res.append(('skip', op, 'incomplete_unit')); continue
        mfn = apply(host, sp)
        if not diff_only(host, sp, mfn): res.append(('skip', op, 'diff_not_span_only')); continue
        if not post(op, host, mfn): res.append(('skip', op, 'postcondition')); continue
        msrc = splice(src, r['ls'], r['le'], mfn); lvl, v = validity(src, msrc)
        if not lvl: res.append(('skip', op, 'validity')); continue
        ntok = len(BP.toks(host)) - len(BP.toks(mfn))
        res.append(('mutant', op, dict(r, op=op, cls=CLS[op], validity_level=lvl, solc=v, deleted=[host[s:e] for s, e, _ in sp], del_tok=ntok, msrc=msrc)))
        best = None
        for f in BP.functions(src):
            if f.get('kind') != 'function' or f['name'] == r['fn']: continue
            t = BP.func_text(src, f); bt = blank_comments(t); hb = bt[:max(0, bt.find('{'))]
            if not re.search(r'\b(public|external)\b', hb) or re.search(r'\b(view|pure)\b', hb) or H.classify(t): continue
            for m in re.finditer(r'\bemit\s+\w+\s*\([^;]*\)\s*;', bt):
                if not complete_unit(t[m.start():m.end()], ''): continue
                dt = apply(t, [(m.start(), m.end(), '')]); d = abs((len(BP.toks(t)) - len(BP.toks(dt))) - ntok)
                if best is None or d < best[0]: best = (d, f, t, dt, m)
        if best:
            _, f, t, dt, m = best
            if diff_only(t, [(m.start(), m.end(), '')], dt):
                dsrc = splice(src, f['ls'], f['le'], dt); dl, dv = validity(src, dsrc)
                if dl: res.append(('decoy', op, dict(r, op=op, cls=CLS[op], fn=f['name'], ls=f['ls'], le=f['le'], validity_level=dl, solc=dv,
                                                    deleted=[t[m.start():m.end()]], del_tok=len(BP.toks(t)) - len(BP.toks(dt)), msrc=dsrc, host_fn=r['fn'], host_ls=r['ls'])))
    return res


def load_hosts():
    F = S.D + '/pick_by_class/formal_check_mutation_v2/'
    exc, exf = set(), set()
    for t in glob.glob(F + '*_hosts_EXCLUDE_contracts.tsv'): exc |= {l.split('\t')[0] for l in open(t).read().split('\n')[1:] if l}
    for t in glob.glob(F + '*_hosts_EXCLUDE_functions.tsv'): exf |= {tuple(l.split('\t')[:2]) for l in open(t).read().split('\n')[1:] if l}
    rows = []
    for d in ('disl_hosts', 'local_hosts'):
        for p in sorted(glob.glob(os.path.join(HERE, d, 'part.*.jsonl.gz'))):
            for l in gzip.open(p, 'rt'):
                r = json.loads(l); r['pool'] = d
                if r['src_sha1'] in exc or (r['src_sha1'], r['fn']) in exf: continue
                rows.append(r)
    return rows, len(exc), len(exf)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--workers', type=int, default=4); ap.add_argument('--limit', type=int, default=0); a = ap.parse_args()
    rows, ne, nf = load_hosts(); os.makedirs(OUT + '/src', exist_ok=True)
    if a.limit: rows = rows[:a.limit]
    cl = {}
    if os.path.exists(os.path.join(HERE, 'disl_hosts', 'clusters.jsonl.gz')):
        for l in gzip.open(os.path.join(HERE, 'disl_hosts', 'clusters.jsonl.gz'), 'rt'):
            c = json.loads(l); cl[(c['src_sha1'], c['fn'], c['ls'])] = 'disl:%d' % c['cluster']
    items = [(r, open(os.path.join(HERE, r['pool'], 'src', r['src_sha1'] + '.sol'), errors='surrogateescape').read()) for r in rows]
    st = collections.Counter(); n = 0
    with mp.Pool(a.workers) as pool, gzip.open(OUT + '/cands.jsonl.gz', 'wt') as fo, open(OUT + '/RECHECK.tsv', 'w') as tv:
        tv.write('mutant_id\tsrc_sha1\tfn\tcode_path\n')
        for res in pool.imap_unordered(job, items, chunksize=4):
            for kind, op, x in res:
                if kind == 'skip': st[(op, 'skip_' + x)] += 1; continue
                msrc = x.pop('msrc'); mid = hashlib.sha1((kind + op + x['src_sha1'] + x['fn'] + str(x['ls'])).encode()).hexdigest()[:20]
                path = os.path.join(OUT, 'src', mid + '.sol'); open(path, 'w', encoding='utf-8', errors='surrogateescape').write(msrc)
                hk = (x['src_sha1'], x.get('host_fn', x['fn']), x.get('host_ls', x['ls']))
                x.update(id=mid, kind=kind, code_path=os.path.relpath(path, S.D), cluster=cl.get(hk, 'local' if x['pool'] == 'local_hosts' else 'disl:?'))
                fo.write(json.dumps(x) + '\n'); tv.write('%s\t%s\t%s\t%s\n' % (mid, x['src_sha1'], x['fn'], x['code_path']))
                st[(op, kind, x['validity_level'], 'era08' if str(x['era']).startswith('0.8') else 'old')] += 1; n += 1
    json.dump(dict(hosts=len(rows), excluded_contracts=ne, excluded_functions=nf, written=n, stats={'|'.join(k): v for k, v in sorted(st.items())}),
              open(OUT + '/GEN_STATS.json', 'w'), indent=1)
    print('hosts', len(rows), 'written', n); print(json.dumps({'|'.join(k): v for k, v in sorted(st.items())}, indent=0))


if __name__ == '__main__':
    main()
