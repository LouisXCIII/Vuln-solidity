"""mutate_v1.py (2026-12-15) - paired single-statement mutation positives, PREREG_mutation_v1.md (frozen aa1fba4 before generation).

Hosts: rule-silent OtherLogic rows of the target class (v10_pc15 features), never gold / FE.EXCL rows. Operators UR1-UR5 (UnusedReturn)
and IO1-IO3 (IntegerOU) rewrite exactly one single-line statement inside the host function and keep the line count, so the host's
ls..le span is the mutant's span. Static validity only (nothing is executed):
  full  - solc (highest installed version that satisfies the pragma) type-checks the file, imports inlined by project_context_v10
          for audit files; host and mutant must both pass;
  parse - files with unresolved imports and solc >= 0.7: --stop-after parsing (host and mutant); older such files are skipped.
Every solc call runs under prlimit --as=8000000000 with <= 4 workers.
  python3 -I pick_by_class/mutation_v1/mutate_v1.py --dry          # candidate counts only
  python3 -I pick_by_class/mutation_v1/mutate_v1.py                # compile-check, cap, write out/mutants.jsonl.gz + REPORT.md
  python3 -I pick_by_class/mutation_v1/mutate_v1.py --rules        # + v10 rule diagnostic on the kept mutants (PREREG §4.2)
"""
import os, sys, re, json, gzip, pickle, random, argparse, subprocess, tempfile, collections
from concurrent.futures import ThreadPoolExecutor
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class/unified_v1'); sys.path.insert(0, D)
import features as FE
import train_label_model as TL

SEED = 20261215
SOLC = os.path.expanduser('~/.solcx')
KITS = ['../agent_gold_v1_480', '../agent_gold_v1_714', '../agent_gold_v2_66', 'pick_by_class/human_gold_v1', 'pick_by_class/human_gold_v2',
        'pick_by_class/human_gold_v3', 'pick_by_class/human_gold_v4']
AUTH = re.compile(r'\bonly\w*|\bauth\b|\bisOwner\b|\bwhenOwner\b|\bownerOnly\b|\badminOnly\b|\brequiresAuth\b|\bmanagerOnly\b|\binitializer\b')
AUTH_BODY = re.compile(r'msg\.sender\s*[!=]=|[!=]=\s*msg\.sender|_?msgSender\s*\(\s*\)\s*[!=]=|hasRole\s*\(|_check\w*\(|isOwner\s*\(|require\s*\(\s*owner\b|tx\.origin\s*==')
STATE_WRITE = re.compile(r'(?:\w+\s*(?:\[[^\]]*\]\s*)+|\b\w+\.\w+\s*)(?:[-+*]?=)(?!=)|\b\w+\s*[-+*]=|\bdelete\s+\w')
ARGS = r'\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)'           # balanced parens, 3 levels
CALL = r'[A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?\s*\.\s*(?:transfer|transferFrom|send|call(?:\.value\([^()]*\))?(?:\{[^{}]*\})?)\s*' + ARGS


# ---------------- pragma -> solc ----------------
def _vt(s): return tuple(int(x) for x in s.split('.'))
INSTALLED = sorted((_vt(n[6:]) for n in os.listdir(SOLC) if n.startswith('solc-v')), reverse=True)


def pick_solc(text):
    m = re.search(r'pragma\s+solidity\s+([^;]+);', text)
    if not m: return None
    for alt in m.group(1).split('||'):
        cons = re.findall(r'(\^|~|>=|<=|>|<|=)?\s*v?(\d+\.\d+(?:\.\d+)?)', alt)
        if not cons: continue
        for v in INSTALLED:
            ok = True
            for op, x in cons:
                x = _vt(x + ('.0' if x.count('.') == 1 else ''))
                if op == '^': ok = v >= x and (v[:2] == x[:2] if x[0] == 0 else v[0] == x[0])
                elif op == '~': ok = v >= x and v[:2] == x[:2]
                elif op == '>=': ok = v >= x
                elif op == '<=': ok = v <= x
                elif op == '>': ok = v > x
                elif op == '<': ok = v < x
                else: ok = v == x
                if not ok: break
            if ok: return '%d.%d.%d' % v
    return None


def solc_ok(text, ver, mode):
    with tempfile.NamedTemporaryFile('w', suffix='.sol', dir=TMP, delete=False, encoding='utf-8', errors='surrogateescape') as f:
        f.write(text); p = f.name
    cmd = ['prlimit', '--as=8000000000', os.path.join(SOLC, 'solc-v' + ver)] + (['--stop-after', 'parsing'] if mode == 'parse' else []) + [p]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120, cwd=TMP)
        return r.returncode == 0, r.stderr.decode(errors='replace')[-300:]
    except subprocess.TimeoutExpired:
        return False, 'timeout'
    finally:
        os.remove(p)


# ---------------- function facts ----------------
def strip_comments(s):
    s = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), s, flags=re.S)
    return re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group()), s)


def fn_facts(code):
    c = strip_comments(code); hd = c[:c.find('{')] if '{' in c else c
    m = re.search(r'function\s+(\w+)\s*\(([^)]*)\)', hd)
    params = {}
    if m:
        for p in m.group(2).split(','):
            t = p.split()
            if len(t) >= 2: params[t[-1]] = t[0]
    tail = hd[m.end():] if m else hd
    return dict(params=params, uparams={p for p, t in params.items() if re.match(r'u?int\d*$', t)},
                view=bool(re.search(r'\b(view|pure|constant)\b', tail)),
                open=bool(m) and bool(re.search(r'\b(public|external)\b', tail)) and not AUTH.search(tail) and not AUTH_BODY.search(c),
                writes=bool(STATE_WRITE.search(c[c.find('{'):] if '{' in c else '')), body=c)


def locals_of(body):
    return set(re.findall(r'\b(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string)\s+(?:memory\s+|storage\s+)?([A-Za-z_]\w*)\s*[=;]', body))


def root(e): return re.split(r'[\[.(\s]', e.strip(), 1)[0]


def guarded(lines, skip, names):
    """True if any require/assert/if/while line (other than `skip`) mentions every name in names."""
    for i, l in enumerate(lines):
        if i == skip or not re.search(r'\b(require|assert|if|while)\s*\(', l): continue
        if all(re.search(r'\b' + re.escape(n) + r'\b', l) for n in names): return True
    return False


# ---------------- operators: (op, line_index, new_line) ----------------
def ops_unusedreturn(lines, F):
    if not F['writes'] or F['view']: return
    for i, l in enumerate(lines):
        m = re.match(r'^(\s*)require\s*\(\s*(' + CALL + r')\s*(?:,\s*(?:"[^"]*"|\'[^\']*\'))?\s*\)\s*;(\s*)$', l)
        if m: yield 'UR1', i, m.group(1) + m.group(2) + ';' + m.group(3)
        m = re.match(r'^(\s*)if\s*\(\s*!\s*(' + CALL + r')\s*\)\s*\{?\s*(?:revert\s*' + ARGS + r'|throw)\s*;\s*\}?(\s*)$', l)
        if m: yield 'UR2', i, m.group(1) + m.group(2) + ';' + m.group(3)
        m = re.match(r'^(\s*)([A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?)\s*\.\s*safeTransfer(From)?\s*(' + ARGS + r')\s*;(\s*)$', l)
        if m and m.group(2) not in ('SafeERC20', 'TransferHelper'):
            yield 'UR3', i, m.group(1) + m.group(2) + '.transfer' + (m.group(3) or '') + m.group(4) + ';' + m.group(5)
        m = re.match(r'^(\s*)require\s*\(\s*!?\s*([A-Za-z_]\w*)\s*(?:,\s*(?:"[^"]*"|\'[^\']*\'))?\s*\)\s*;\s*$', l)
        if m:
            v = m.group(2)
            if any(re.search(r'(?:\bbool\s+' + v + r'\b|\(\s*bool\s+' + v + r'\b[^)]*\))\s*=\s*[^;]*\.\s*(?:transfer|transferFrom|send|call)\b', p) for p in lines[:i]) \
                    and not any(re.search(r'\b' + v + r'\b', q) for q in lines[i + 1:]):
                yield 'UR4', i, ' ' * len(l)
        m = re.match(r'^(\s*)([A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?)\s*\.\s*transfer\s*\(([^,()]*(?:\([^()]*\))?[^,()]*)\)\s*;(\s*)$', l)
        if m and m.group(3).strip():
            yield 'UR5', i, m.group(1) + m.group(2) + '.send(' + m.group(3) + ');' + m.group(4)


def ops_integerou(lines, F, old):
    if F['view'] or not F['open'] or not F['uparams']: return
    body = F['body']; loc = locals_of(body); P = F['uparams']
    nonstate = loc | set(F['params'])
    for i, l in enumerate(lines):
        if re.search(r'\b(emit|for|return)\b|keccak256|sha3|sha256|\.length\b', l): continue
        lhs = re.match(r'^\s*([A-Za-z_]\w*)\s*((?:\[[^\]]*\])*)(?:\.\w+)?\s*(?:[-+*]?=)(?!=)', l)
        if not lhs or lhs.group(1) in nonstate: continue           # result must be written to state
        if old:
            for m in re.finditer(r'([A-Za-z_][\w.]*(?:\[[^\]]*\])*)\s*\.\s*(sub|add|mul)\s*\(\s*([A-Za-z_]\w*)\s*\)', l):
                A, op, p = m.group(1), m.group(2), m.group(3)
                if p not in P: continue
                uses = len(re.findall(r'\.\s*(?:sub|add|mul|div)\s*\(\s*' + re.escape(p) + r'\b|\b' + re.escape(p) + r'\s*[-+*/<>]|[-+*/<>]=?\s*' + re.escape(p) + r'\b', body))
                if op == 'sub':                                        # wrap needs only: no other guard relating A and p (PREREG §3)
                    if re.search(r'\.\s*sub\s*\(\s*' + re.escape(p) + r'\b', body[:body.find(l)] if l in body else '') or guarded(lines, i, [root(A), p]): continue
                else:                                                  # add/mul: p must be bounded nowhere (v3 A1 cause 1)
                    if uses > 1 or guarded(lines, i, [p]): continue
                    if re.search(r'\.\s*(?:transfer|transferFrom|safeTransfer\w*|send|call)\s*\([^;]*\b' + re.escape(p) + r'\b', body): continue
                sym = {'sub': '-', 'add': '+', 'mul': '*'}[op]
                yield 'IO1_' + op, i, l[:m.start()] + '(' + A + ' ' + sym + ' ' + p + ')' + l[m.end():]
        else:
            if re.search(r'\bunchecked\b', body): continue
            m = re.match(r'^(\s*)(([A-Za-z_][\w.]*(?:\[[^\]]*\])*)\s*(?:([-+*])=\s*([A-Za-z_]\w*)|=\s*([A-Za-z_][\w.]*(?:\[[^\]]*\])*)\s*([-+*])\s*([A-Za-z_]\w*))\s*;)(\s*)$', l)
            if not m: continue
            A = m.group(3); op = m.group(4) or m.group(7); p = m.group(5) or m.group(8)
            if m.group(6) and m.group(6).replace(' ', '') != A.replace(' ', ''): continue
            if p not in P: continue
            if op == '-':                                              # checked arithmetic was the only guard (PREREG §3)
                if guarded(lines, i, [root(A), p]): continue
            elif len(re.findall(r'\b' + re.escape(p) + r'\b', body)) > 2 + len(re.findall(r'\bemit\b[^;]*\b' + re.escape(p) + r'\b', body)) or guarded(lines, i, [p]):
                continue
            yield 'IO3_' + op, i, m.group(1) + 'unchecked { ' + m.group(2) + ' }' + m.group(9)
    if old:
        for i, l in enumerate(lines):
            m = re.match(r'^\s*require\s*\(\s*([A-Za-z_][\w.]*(?:\[[^\]]*\])*)\s*(>=|<=)\s*([A-Za-z_][\w.]*(?:\[[^\]]*\])*)\s*(?:,\s*(?:"[^"]*"|\'[^\']*\'))?\s*\)\s*;\s*$', l)
            if not m: continue
            A, p = (m.group(1), m.group(3)) if m.group(2) == '>=' else (m.group(3), m.group(1))
            if p not in P: continue
            later = '\n'.join(lines[i + 1:])
            sub = re.search(re.escape(A) + r'\s*-=?\s*' + re.escape(p) + r'\b', later)
            if not sub or re.search(r'\.\s*sub\s*\(\s*' + re.escape(p), later): continue
            a0 = later.rfind('\n', 0, sub.start()) + 1; a1 = later.find('\n', sub.end())
            st = later[a0:a1 if a1 > 0 else len(later)]
            lm = re.match(r'^\s*([A-Za-z_]\w*)', st)
            if not lm or lm.group(1) in nonstate or not re.search(r'(?<![=!<>])[-+*]?=(?!=)', st): continue
            if guarded(lines, i, [root(A), p]): continue
            yield 'IO2', i, ' ' * len(l)


# ---------------- data ----------------
def load(tag):
    os.chdir(D)
    X = FE.excluded_ids()                                              # shared loader, fails loudly on an empty list
    raw = {r['id']: r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X}
    feats = {r['id']: r for r in pickle.load(open('pick_by_class/unified_v1/out/features_%s.pkl' % tag, 'rb'))}
    gold = set()
    for k in KITS:
        p = os.path.join(k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): gold |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    U2R = collections.defaultdict(set)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
    R2F = {rid: f for f, rs in U2R.items() for rid in rs}
    T = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
        o = json.loads(l)
        if o['sha'] in U2R: T[o['sha']] = o['text']
    return raw, feats, gold, X, U2R, R2F, T


def flat_text(f, U2R, raw):
    """project-context text for audit files (same resolution as measure_rules --project-context): (text, offset) or None."""
    import project_context_v10 as PC
    ar = next((raw[i] for i in U2R[f] if i in raw and raw[i]['source'].startswith('audit') and raw[i].get('file')), None)
    if ar is None: return None
    try:
        root_ = PC.contest_root(ar['source'], ar['ref'].split(':')[0]); tgt = PC.find_target(root_, ar['file']) if root_ else None
        if not tgt: return None
        fl = PC.flatten(tgt, root_)
    except Exception:
        return None
    return (fl['text'], fl['offset']) if fl['n_files'] > 1 and not fl['missing'] else None


def main():
    global TMP
    ap = argparse.ArgumentParser(); ap.add_argument('--tag', default='v10_pc15'); ap.add_argument('--dry', action='store_true')
    ap.add_argument('--rules', action='store_true'); ap.add_argument('--workers', type=int, default=4); a = ap.parse_args()
    a.workers = min(a.workers, 4)
    raw, feats, gold, X, U2R, R2F, T = load(a.tag)
    cmap = TL.rule_class_map(a.tag)
    OUT = os.path.join(HERE, 'out'); os.makedirs(OUT, exist_ok=True); TMP = os.path.join(OUT, '_tmp'); os.makedirs(TMP, exist_ok=True)
    cand = collections.defaultdict(list); why = collections.Counter()
    for rid, r in sorted(raw.items()):
        f = feats.get(rid)
        if r['cls'] != 'OtherLogic' or not f or not f['ok'] or not r.get('code') or rid in gold or not r.get('ls'):
            continue
        fsha = R2F.get(rid)
        if not fsha or fsha not in T: why['no_file'] += 1; continue
        text = T[fsha]; L = text.split('\n'); ls, le = int(r['ls']), int(r['le'])
        span = L[ls - 1:le]
        if ' '.join('\n'.join(span).split()) != ' '.join(r['code'].split()): why['span_mismatch'] += 1; continue
        ver = pick_solc(text)
        if not ver: why['no_solc'] += 1; continue
        old = _vt(ver) < (0, 8, 0)
        Fx = fn_facts('\n'.join(span)); sl = strip_comments('\n'.join(span)).split('\n')
        for c, gen in (('UnusedReturn', ops_unusedreturn(sl, Fx)), ('IntegerOU', ops_integerou(sl, Fx, old))):
            if any(cmap.get(x) == c for x in f['feats']): continue           # host must be rule-silent for c
            for op, i, new in gen:
                if strip_comments(span[i]) != span[i]: continue             # no comment on the mutated line
                cand[c].append(dict(host=rid, cls=c, op=op, li=ls - 1 + i, before=span[i], after=new, file=fsha, ver=ver,
                                    family=r['family'], split=f['split'], fold=FE.fold_of(r)))
    print('skips', dict(why))
    for c in cand:
        print(c, 'candidates', len(cand[c]), 'hosts', len({x['host'] for x in cand[c]}), 'families', len({x['family'] for x in cand[c]}),
              dict(collections.Counter(x['op'] for x in cand[c])))
    if a.dry: return
    rng = random.Random(SEED); hostok = {}; flat = {}

    def text_for(x):
        if x['file'] not in flat:
            imp = re.search(r'^\s*import\b', T[x['file']], re.M)
            fl = flat_text(x['file'], U2R, raw) if imp else None
            flat[x['file']] = ('full', T[x['file']], 0) if not imp else (('full',) + fl if fl else ('parse', T[x['file']], 0))
        return flat[x['file']]

    def check(x):
        mode, txt, off = text_for(x)
        if mode == 'parse' and _vt(x['ver']) < (0, 7, 0): return x, 'skip_import_pre07', ''
        L = txt.split('\n'); j = x['li'] + off
        if j >= len(L) or L[j] != x['before']: return x, 'flat_line_mismatch', ''
        key = (x['file'], mode)
        if key not in hostok: hostok[key] = solc_ok(txt, x['ver'], mode)
        if not hostok[key][0]: return x, 'host_fails_' + mode, hostok[key][1]
        L[j] = x['after']; ok, err = solc_ok('\n'.join(L), x['ver'], mode)
        x['mode'] = mode
        return x, ('ok_' + mode) if ok else 'mutant_fails_' + mode, err

    kept = []; stats = collections.Counter(); per_op = collections.Counter()
    for c in ('UnusedReturn', 'IntegerOU'):
        byop = collections.defaultdict(list)
        for x in cand[c]: byop[x['op']].append(x)
        for L_ in byop.values(): rng.shuffle(L_)
        order = []                                                     # operators interleaved: every operator gets a share
        while any(byop.values()):
            for op in sorted(byop):
                if byop[op]: order.append(byop[op].pop())
        with ThreadPoolExecutor(a.workers) as ex:                      # compile every candidate once; caps applied afterwards
            res = {id(x): (st, err) for x, st, err in ex.map(check, order)}
        usedh, fam = set(), collections.Counter()
        for x in order:
            st, _ = res[id(x)]; stats[(c, x['op'], st)] += 1
            if not st.startswith('ok_') or x['host'] in usedh or fam[x['family']] >= 2: continue
            usedh.add(x['host']); fam[x['family']] += 1
            x['id'] = 'mu1_%s_%s' % (x['host'], x['op']); kept.append(x); per_op[(c, x['op'])] += 1
    write_mutants(kept, raw, T, OUT)
    rep = ['# Mutation v1 — generation report (%s)' % a.tag, '', 'skips: %s' % dict(why), '',
           '| class | op | candidates | compile status | kept (caps) |', '|---|---|---|---|---|']
    for c in ('UnusedReturn', 'IntegerOU'):
        for op in sorted({x['op'] for x in cand[c]}):
            sc = {k[2]: v for k, v in stats.items() if k[0] == c and k[1] == op}
            rep.append('| %s | %s | %d | %s | %d |' % (c, op, sum(1 for x in cand[c] if x['op'] == op), sc, per_op[(c, op)]))
        kc = [x for x in kept if x['cls'] == c]
        rep.append('| %s | ALL | %d | | %d (%d families, %d dev / %d hold) |' % (c, len(cand[c]), len(kc), len({x['family'] for x in kc}),
                                                                             sum(x['split'] == 'dev' for x in kc), sum(x['split'] == 'hold' for x in kc)))
    open(os.path.join(OUT, 'REPORT.md'), 'w').write('\n'.join(rep) + '\n'); print('\n'.join(rep))
    if a.rules: rule_diag(kept, raw, T, U2R, a.workers, OUT)


def write_mutants(kept, raw, T, OUT):
    with gzip.open(os.path.join(OUT, 'mutants.jsonl.gz'), 'wt') as fo:
        for x in kept:
            r = raw[x['host']]; ls, le = int(r['ls']), int(r['le']); fn = T[x['file']].split('\n')[ls - 1:le]
            fn[x['li'] - (ls - 1)] = x['after']
            fo.write(json.dumps(dict(x, code='\n'.join(fn), host_code=r['code'], ls=ls, le=le)) + '\n')


def rule_diag(kept, raw, T, U2R, workers, OUT):
    """PREREG §4.2: run the v10 rules (RULES_V10=1, as v10_pc15) on each mutant file; does a target-class finding land in the host span?"""
    import multiprocessing as mp
    sys.path.insert(0, D + '/pick_by_class/rules_v10'); import measure_rules as MR
    items = []
    for x in kept:
        txt, off = T[x['file']], 0
        if re.search(r'^\s*import\b', txt, re.M):
            fl = flat_text(x['file'], U2R, raw)
            if fl: txt, off = fl
        L = txt.split('\n'); L[x['li'] + off] = x['after']
        items.append((x['id'], '\n'.join(L), off))
    by = {x['id']: x for x in kept}; fire = collections.Counter(); n = collections.Counter()
    with mp.Pool(workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(OUT, '_rwork')), maxtasksperchild=40) as pool:
        for o in pool.imap_unordered(MR.job, items, chunksize=2):
            x = by[o['sha']]; r = raw[x['host']]; ls, le = int(r['ls']), int(r['le']); n[(x['cls'], x['op'])] += 1
            x['rule_fire'] = sorted({str(f['pid']) for f in o['findings'] if f['cls'] == x['cls'] and ls <= f['line'] <= le}); x['rule_fail'] = o['fail']
            if x['rule_fire']: fire[(x['cls'], x['op'])] += 1
    L = ['', '## Rule-anchor diagnostic (PREREG §4.2, reported, not a filter)', '', '| class | op | mutants | a class rule fires in span |', '|---|---|---|---|']
    for k in sorted(n): L.append('| %s | %s | %d | %d (%.2f) |' % (k[0], k[1], n[k], fire[k], fire[k] / n[k]))
    open(os.path.join(OUT, 'REPORT.md'), 'a').write('\n'.join(L) + '\n'); print('\n'.join(L))
    write_mutants(kept, raw, T, OUT)


TMP = None
if __name__ == '__main__':
    main()
