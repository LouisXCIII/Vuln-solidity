"""mutate_v2.py (2026-12-15) - PREREG_mutation_v2.md (frozen 6a11872 before generation). Reuses mutate_v1 operators / compile gate.

v2 changes: UR3 only on ERC20 receivers (declared or cast type /ERC20/, not /721|1155|NFT/, 2 or 3 args); host functions <= 6000 chars;
no operator > 50% of a class's kept mutants; second host source external_benchmarks/smartscan/full/.../evaluation-dataset (pre-0.8
etherscan code; injected-snippet files, sealed-set matches, trainset-identical functions and near-duplicates of evaluation gold items
removed); smartscan hosts must be rule-silent under the v10 rules (RULES_V10=1) in the function span. Solidity < 0.5 functions with
no visibility keyword are public (the language default). Static only; solc under prlimit with <= 4 workers; the analyzer is this
repo's Python code (no external tool) and runs with --rule-workers processes.
  python3 -I pick_by_class/mutation_v1/mutate_v2.py [--max-files 4000] [--rule-workers 12]
Writes out/mutants_v2.jsonl.gz and out/REPORT_v2.md.
"""
import os, sys, re, json, gzip, random, argparse, collections
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M
import train_eval_v1 as E

SEED = 20261215
SS = os.path.join(M.D, 'external_benchmarks/smartscan/full/SmartScan-Dataset-main/evaluation-dataset')
SEALED = [os.path.join(M.D, 'external_benchmarks', s, 'sealed_hashes.txt') for s in ('sealed_test_v1', 'sealed_test_contest_v1')] + \
         [os.path.join(M.D, 'external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2/sealed_hashes_v2.txt')]   # 2026-12-15
for _p in SEALED:
    if not os.path.exists(_p) or os.path.getsize(_p) == 0: raise RuntimeError('sealed hash list missing or empty: ' + _p)
INJECT = re.compile(r'\bcontract\s+(?:Inject|EthKeeper|TokenCheck)\b')
MAXC = 6000


def wsnorm(s): return re.sub(r'\s+', '', M.strip_comments(s))
def shingles(code, k=5):
    t = E.toks(code); return {' '.join(t[i:i + k]) for i in range(max(1, len(t) - k + 1))}


def recv_type(text, recv):
    m = re.match(r'\s*(\w+)\s*\(', recv)                          # cast: IERC20(token).safeTransfer(...)
    if m: return m.group(1)
    name = re.split(r'[\[.(]', recv.strip(), 1)[0]
    d = re.search(r'\b([A-Z]\w*)\s+(?:(?:public|private|internal|external|immutable|constant|override|memory|calldata|storage)\s+)*' + re.escape(name) + r'\s*[;=,)]', text)
    return d.group(1) if d else None


def erc20_ok(text, line):
    m = re.match(r'^\s*([A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?)\s*\.\s*safeTransfer(From)?\s*(' + M.ARGS + r')\s*;', line)
    if not m: return False
    t = recv_type(text, m.group(1)); depth, n = 0, 1
    for ch in m.group(3)[1:-1]:
        depth += ch in '([{'; depth -= ch in ')]}'; n += ch == ',' and depth == 0
    return bool(t) and bool(re.search(r'ERC20', t)) and not re.search(r'721|1155|NFT', t, re.I) and n == (3 if m.group(2) else 2)


def facts(code, ver):
    F = M.fn_facts(code)
    if M._vt(ver) < (0, 5, 0) and not F['open']:
        hd = M.strip_comments(code); hd = hd[:hd.find('{')] if '{' in hd else hd
        if not re.search(r'\b(internal|private|external|public)\b', hd) and not M.AUTH.search(hd.split(')', 1)[-1]) and not M.AUTH_BODY.search(F['body']):
            F['open'] = True
    return F


def gen_ops(c, sl, F, old, text):
    if c == 'UnusedReturn':
        for op, i, new in M.ops_unusedreturn(sl, F):
            if op == 'UR3' and not erc20_ok(text, sl[i]): continue
            yield op, i, new
    else:
        yield from M.ops_integerou(sl, F, old)


def functions(text):
    """(start_line, end_line) of every function with a body, from comment-stripped text (1-based)."""
    s = M.strip_comments(text); out = []
    for m in re.finditer(r'\bfunction\b[^;{]*\{', s):
        i = m.end() - 1; depth = 0; j = i
        for j in range(i, len(s)):
            depth += s[j] == '{'; depth -= s[j] == '}'
            if depth == 0: break
        out.append((s.count('\n', 0, m.start()) + 1, s.count('\n', 0, j) + 1))
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--max-files', type=int, default=4000); ap.add_argument('--rule-workers', type=int, default=12)
    a = ap.parse_args()
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    OUT = os.path.join(HERE, 'out'); M.TMP = os.path.join(OUT, '_tmp'); os.makedirs(M.TMP, exist_ok=True)
    v1kit = {l.split('\t')[1] for l in open(os.path.join(OUT, 'validity_UnusedReturn/KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    trainnorm = {wsnorm(r['code']) for r in raw.values() if r.get('code')}
    gsh = {c: [shingles(raw[r]['code']) for r in E.gold_items(c)[0] if r in raw] for c in ('UnusedReturn', 'IntegerOU')}
    sealed = set()
    for p in SEALED:
        for l in open(p):
            f = l.rstrip('\n').split('\t')
            if len(f) >= 2 and not l.startswith('#'): sealed.add(f[1].lower())
    sys.path.insert(0, M.D); import build_sealed_test as BS
    why = collections.Counter(); cand = collections.defaultdict(list); htext = {}
    # ---- trainset hosts (v1 definition, minus the v1 kit) ----
    for rid, r in sorted(raw.items()):
        f = feats.get(rid)
        if r['cls'] != 'OtherLogic' or not f or not f['ok'] or not r.get('code') or rid in gold or rid in v1kit or not r.get('ls'): continue
        fsha = R2F.get(rid)
        if not fsha or fsha not in T or len(r['code']) > MAXC: continue
        text = T[fsha]; L = text.split('\n'); ls, le = int(r['ls']), int(r['le']); span = L[ls - 1:le]
        if ' '.join('\n'.join(span).split()) != ' '.join(r['code'].split()): continue
        ver = M.pick_solc(text)
        if not ver: continue
        F = facts('\n'.join(span), ver); sl = M.strip_comments('\n'.join(span)).split('\n')
        for c in ('UnusedReturn', 'IntegerOU'):
            if any(cmap.get(x) == c for x in f['feats']): continue
            for op, i, new in gen_ops(c, sl, F, M._vt(ver) < (0, 8, 0), text):
                if M.strip_comments(span[i]) != span[i]: continue
                cand[c].append(dict(src='trainset', host=rid, cls=c, op=op, li=ls - 1 + i, before=span[i], after=new, file=fsha, ver=ver,
                                    family=r['family'], split=f['split'], ls=ls, le=le, host_code=r['code']))
    print('trainset candidates', {c: len(v) for c, v in cand.items()}, flush=True)
    # ---- smartscan hosts ----
    files = sorted(os.listdir(SS)); random.Random(SEED).shuffle(files)
    seen_fn = set(); nfiles = 0
    for fn in files:
        if nfiles >= a.max_files: break
        text = open(os.path.join(SS, fn), errors='replace').read()
        if INJECT.search(text): why['injected'] += 1; continue
        if not re.search(r'\.\s*(?:sub|add|mul)\s*\(|require\s*\([^;]*\.(?:transfer|send|call)|if\s*\(\s*!\s*[\w.\[\]()]+\.(?:send|transfer)|\.transfer\s*\(|-=|\+=', text): continue
        ver = M.pick_solc(text)
        if not ver: why['no_solc'] += 1; continue
        if BS.norm_hash(text).lower() in sealed or fn[:-4].lower() in sealed: why['sealed_file'] += 1; continue
        L = text.split('\n'); got = False
        for ls, le in functions(text):
            span = L[ls - 1:le]; code = '\n'.join(span)
            if len(code) > MAXC: continue
            nz = wsnorm(code)
            if nz in seen_fn: why['dup_fn'] += 1; continue
            if nz in trainnorm: why['in_trainset'] += 1; continue
            F = facts(code, ver); sl = M.strip_comments(code).split('\n'); sh = None; near = False
            for c in ('UnusedReturn', 'IntegerOU'):
                for op, i, new in gen_ops(c, sl, F, M._vt(ver) < (0, 8, 0), text):
                    if M.strip_comments(span[i]) != span[i]: continue
                    if sh is None:
                        sh = shingles(code); near = any(len(sh & g) / max(1, len(sh | g)) >= 0.7 for gg in gsh.values() for g in gg)
                    if near: why['near_gold'] += 1; break
                    seen_fn.add(nz); got = True
                    cand[c].append(dict(src='smartscan', host='ss:%s:%d' % (fn[:-4], ls), cls=c, op=op, li=ls - 1 + i, before=span[i], after=new,
                                        file='ss:' + fn, ver=ver, family='ss:' + fn[:-4], split='ext', ls=ls, le=le, host_code=code))
        if got: htext['ss:' + fn] = text; nfiles += 1
    print('smartscan files used', nfiles, 'skips', dict(why), flush=True)
    for c in cand:
        print(c, 'candidates', len(cand[c]), dict(collections.Counter((x['src'], x['op']) for x in cand[c])), flush=True)
    # ---- compile gate (v1 rules; smartscan files are single-file etherscan sources) ----
    T.update(htext); flat = {}; hostok = {}

    def check(x):
        if x['src'] == 'smartscan':
            txt, off = T[x['file']], 0; mode = 'parse' if re.search(r'^\s*import\b', txt, re.M) else 'full'
        else:
            if x['file'] not in flat:
                imp = re.search(r'^\s*import\b', T[x['file']], re.M); fl = M.flat_text(x['file'], U2R, raw) if imp else None
                flat[x['file']] = ('full', T[x['file']], 0) if not imp else (('full',) + fl if fl else ('parse', T[x['file']], 0))
            mode, txt, off = flat[x['file']]
        if mode == 'parse' and M._vt(x['ver']) < (0, 7, 0): return x, 'skip_import_pre07'
        L = txt.split('\n'); j = x['li'] + off
        if j >= len(L) or L[j] != x['before']: return x, 'line_mismatch'
        key = (x['file'], mode)
        if key not in hostok: hostok[key] = M.solc_ok(txt, x['ver'], mode)
        if not hostok[key][0]: return x, 'host_fails_' + mode
        L[j] = x['after']; ok, _ = M.solc_ok('\n'.join(L), x['ver'], mode); x['mode'] = mode; x['off'] = off
        return x, ('ok_' + mode) if ok else 'mutant_fails_' + mode

    stats = collections.Counter(); passed = collections.defaultdict(list)
    for c in ('UnusedReturn', 'IntegerOU'):
        with ThreadPoolExecutor(4) as ex:
            for x, st in ex.map(check, cand[c]):
                stats[(c, x['src'], x['op'], st)] += 1
                if st.startswith('ok_'): passed[c].append(x)
    print('compiled', {c: len(v) for c, v in passed.items()}, flush=True)
    # ---- rule silence for smartscan hosts (v10 rules on the host file) ----
    import multiprocessing as mp
    sys.path.insert(0, M.D + '/pick_by_class/rules_v10'); import measure_rules as MR
    need = sorted({x['file'] for c in passed for x in passed[c] if x['src'] == 'smartscan'})
    RF = {}
    with mp.Pool(a.rule_workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(OUT, '_rwork2')), maxtasksperchild=40) as pool:
        for o in pool.imap_unordered(MR.job, [(f, T[f], 0) for f in need], chunksize=2):
            RF[o['sha']] = o
            if len(RF) % 200 == 0: print('rules', len(RF), '/', len(need), flush=True)
    print('rule-checked smartscan files', len(RF), 'fail', sum(1 for o in RF.values() if o['fail']), flush=True)
    kept = []; rng = random.Random(SEED)
    for c in ('UnusedReturn', 'IntegerOU'):
        ok = []
        for x in passed[c]:
            if x['src'] == 'smartscan':
                o = RF.get(x['file'])
                if not o or o['fail']: stats[(c, x['src'], x['op'], 'rule_fail')] += 1; continue
                if any(f['cls'] == c and x['ls'] <= f['line'] <= x['le'] for f in o['findings']): stats[(c, x['src'], x['op'], 'rule_not_silent')] += 1; continue
            ok.append(x)
        byop = collections.defaultdict(list)
        for x in ok: byop[x['op']].append(x)
        for v in byop.values(): v.sort(key=lambda x: (x['host'], x['li'])); rng.shuffle(v)
        order = []
        while any(byop.values()):
            for op in sorted(byop):
                if byop[op]: order.append(byop[op].pop())
        usedh, fam, sel = set(), collections.Counter(), []
        for x in order:
            if x['host'] in usedh or fam[x['family']] >= 2: continue
            usedh.add(x['host']); fam[x['family']] += 1; sel.append(x)
        cnt = collections.Counter(x['op'] for x in sel)                  # operator share cap: no operator > 50%
        if cnt:
            top, tn = cnt.most_common(1)[0]
            if tn > len(sel) - tn:
                keep_top, k, sel2 = len(sel) - tn, 0, []
                for x in sel:
                    if x['op'] == top:
                        if k >= keep_top: continue
                        k += 1
                    sel2.append(x)
                sel = sel2
        for x in sel: x['id'] = 'mu2_%s_%s' % (x['host'].replace(':', '_'), x['op'])
        kept += sel
    with gzip.open(os.path.join(OUT, 'mutants_v2.jsonl.gz'), 'wt') as fo:
        for x in kept:
            fn_ = x['host_code'].split('\n'); fn_[x['li'] - (x['ls'] - 1)] = x['after']
            fo.write(json.dumps(dict(x, code='\n'.join(fn_))) + '\n')
    rep = ['# Mutation v2 — generation report', '', 'smartscan skips: %s; files used %d' % (dict(why), nfiles), '',
           '| class | source | op | status counts | kept |', '|---|---|---|---|---|']
    kc = collections.Counter((x['cls'], x['src'], x['op']) for x in kept)
    for k in sorted({s[:3] for s in stats}):
        rep.append('| %s | %s | %s | %s | %d |' % (k[0], k[1], k[2], {s[3]: v for s, v in stats.items() if s[:3] == k}, kc[k]))
    for c in ('UnusedReturn', 'IntegerOU'):
        kx = [x for x in kept if x['cls'] == c]
        rep.append('| %s | ALL | | | %d (%d families; %s) |' % (c, len(kx), len({x['family'] for x in kx}), dict(collections.Counter(x['src'] for x in kx))))
    open(os.path.join(OUT, 'REPORT_v2.md'), 'w').write('\n'.join(rep) + '\n'); print('\n'.join(rep))


if __name__ == '__main__':
    main()
