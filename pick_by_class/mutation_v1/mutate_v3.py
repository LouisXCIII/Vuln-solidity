"""mutate_v3.py (2026-12-15) - PREREG_mutation_v3.md (frozen 9753550 before generation).

Operators IO4 (IntegerOU), RE1 (Reentrancy), TS1/TS2 (Timestamp), TD1/TD2 (TOD) on trainset rule-silent OtherLogic hosts and smartscan
pre-0.8 hosts (v2 exclusions incl. sealed_test_v2 hashes), with the v3 strict untrusted-caller filter. A mutant is a list of line edits
inside the host function; the line count never changes (IO4 blanks the guard, RE1 moves one line). Compile gate, rule silence and caps
as v2.
  python3 -I pick_by_class/mutation_v1/mutate_v3.py [--max-files 8000] [--rule-workers 12]
Writes out/mutants_v3.jsonl.gz and out/REPORT_v3.md.
"""
import os, sys, re, json, gzip, random, argparse, collections
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M
import mutate_v2 as M2
import train_eval_v1 as E

SEED = 20261215
CLASSES = ('IntegerOU', 'Reentrancy', 'Timestamp', 'TOD')
OKWORDS = {'public', 'external', 'internal', 'private', 'view', 'pure', 'payable', 'constant', 'virtual', 'override'}
BODY_AUTH = re.compile(M.AUTH_BODY.pattern + r'|(?:require|if)\s*\(\s*!?\s*\w+\s*\[\s*msg\.sender\s*\]\s*[,)]|\b_?only\w*\s*\(|tx\.origin')
LOCK = re.compile(r'locked|mutex|reentr|_status|entered|nonReentrant', re.I)
PAYS = re.compile(r'\.\s*(?:transfer|send)\s*\(|\.call\s*(?:\.value|\{\s*value)|\b_?mint\s*\(')
TIME = r'(?:now|block\.timestamp)'
KEY = r'(?:msg\.sender|[A-Za-z_]\w*)'


def strict_open(code, ver):
    """v3 §1: public/external (or < 0.5 default public), no modifier other than visibility/mutability, no caller check in the body."""
    s = M.strip_comments(code); b = s.find('{')
    if b < 0: return False, {}
    hd = s[:b]; m = re.search(r'function\s+\w+\s*\(', hd)
    if not m: return False, {}
    depth, j = 0, m.end() - 1
    for j in range(m.end() - 1, len(hd)):
        depth += hd[j] == '('; depth -= hd[j] == ')'
        if depth == 0: break
    params = {}
    for p in hd[m.end():j].split(','):
        t = p.split()
        if len(t) >= 2: params[t[-1]] = t[0]
    tail = re.sub(r'\breturns\s*\((?:[^()]|\([^()]*\))*\)', ' ', hd[j + 1:])
    words = set(re.findall(r'[A-Za-z_]\w*', tail))
    if words - OKWORDS: return False, params                          # any custom modifier -> skip
    vis = words & {'public', 'external', 'internal', 'private'}
    if not (vis & {'public', 'external'} or (not vis and M._vt(ver) < (0, 5, 0))): return False, params
    if words & {'view', 'pure', 'constant'} or BODY_AUTH.search(s[b:]): return False, params
    return True, params


def ops(c, code, ver):
    """yield (op, [(i, new_line), ...]) on comment-stripped lines of the function."""
    ok, params = strict_open(code, ver)
    if not ok: return
    sl = M.strip_comments(code).split('\n'); body = '\n'.join(sl)
    up = {p for p, t in params.items() if re.match(r'u?int\d*$', t)}; addr = {p for p, t in params.items() if t.startswith('address')}
    keyok = lambda k: k == 'msg.sender' or k in addr
    if c == 'IntegerOU' and M._vt(ver) < (0, 8, 0):
        for i, l in enumerate(sl):
            g = (re.match(r'^\s*require\s*\(\s*(\w+\s*\[\s*(' + KEY + r')\s*\])\s*>=\s*(\w+)\s*(?:,[^;]*)?\)\s*;\s*$', l)
                 or re.match(r'^\s*if\s*\(\s*(\w+\s*\[\s*(' + KEY + r')\s*\])\s*<\s*(\w+)\s*\)\s*(?:revert\s*\(\s*\)|throw|return\s*(?:false)?)\s*;\s*$', l))
            if g: B, k, P = g.group(1), g.group(2), g.group(3)
            else:
                g = re.match(r'^\s*require\s*\(\s*(\w+)\s*<=\s*(\w+\s*\[\s*(' + KEY + r')\s*\])\s*(?:,[^;]*)?\)\s*;\s*$', l)
                if not g: continue
                P, B, k = g.group(1), g.group(2), g.group(3)
            if P not in up or not keyok(k): continue
            Bre = re.escape(re.sub(r'\s+', '', B)).replace(r'\[', r'\s*\[\s*').replace(r'\]', r'\s*\]')
            for j in range(i + 1, len(sl)):
                s2 = re.match(r'^(\s*)(' + Bre + r')\s*=\s*' + Bre + r'\s*\.\s*sub\s*\(\s*' + re.escape(P) + r'\s*\)\s*;(\s*)$', sl[j])
                if not s2: continue
                others = [q for q, ll in enumerate(sl) if q not in (i, j) and re.search(r'\b(require|assert|if|while)\s*\(', ll) and re.search(Bre, ll)]
                if not others:
                    yield 'IO4', [(i, ' ' * len(l)), (j, s2.group(1) + s2.group(2) + ' = ' + s2.group(2) + ' - ' + P + ';' + s2.group(3))]
                break
    elif c == 'Reentrancy':
        if LOCK.search(body): return
        for ci, l in enumerate(sl):
            cm = re.search(r'(?:payable\s*\(\s*)?(' + KEY + r')\s*\)?\s*\.\s*call\s*(?:\.value\s*\(|\{\s*value\s*:)', l)
            if not cm or not keyok(cm.group(1)) or not l.rstrip().endswith(';'): continue
            k = cm.group(1); after = ci
            cap = re.search(r'\(\s*bool\s+(\w+)|\bbool\s+(\w+)\s*=|^\s*(\w+)\s*=', l)
            v = cap and (cap.group(1) or cap.group(2) or cap.group(3))
            if v and ci + 1 < len(sl) and re.match(r'^\s*(?:require\s*\(\s*' + v + r'\b[^;]*\)\s*;|if\s*\(\s*!\s*' + v + r'\s*\)[^;]*;)\s*$', sl[ci + 1]): after = ci + 1
            for w in range(ci - 1, -1, -1):
                if '{' in sl[w] or '}' in sl[w]: break                     # same flat block only
                wm = re.match(r'^\s*(\w+)\s*\[\s*' + re.escape(k) + r'\s*\]\s*(?:=\s*0\s*;|-=\s*[^;]+;|=\s*\1\s*\[\s*' + re.escape(k) + r'\s*\]\s*\.\s*sub\s*\([^;]*\)\s*;)\s*$', sl[w])
                if not wm: continue
                new = sl[:w] + sl[w + 1:after + 1] + [sl[w]] + sl[after + 1:]
                yield 'RE1', [(q, new[q]) for q in range(w, after + 1)]
                break
            break
    elif c == 'Timestamp':
        if PAYS.search(body):
            for i, l in enumerate(sl):
                if not re.search(r'\b(require|if)\s*\(', l): continue
                m = re.search(r'(' + TIME + r')\s*(>=|<=|>|<)(?!=)|(?<![=!<>])(>=|<=|>|<)\s*(' + TIME + r')\b', l)
                if m:
                    a, b = (m.start(2), m.end(2)) if m.group(2) else (m.start(3), m.end(3))
                    yield 'TS1', [(i, l[:a] + '==' + l[b:])]; break
        for i, l in enumerate(sl):
            m = re.match(r'^(\s*(?:u?int\d*\s+)?([A-Za-z_]\w*)\s*=\s*)(.+?)\s*%\s*([\w.()]+)\s*;(\s*)$', l)
            if not m or not re.search(r'rand|random|winner|lucky|index|seed', m.group(2), re.I) or re.search(TIME, m.group(3)): continue
            e = 'uint(keccak256(abi.encodePacked(block.timestamp, msg.sender)))' if M._vt(ver) >= (0, 5, 0) else 'uint(keccak256(now, msg.sender))'
            yield 'TS2', [(i, m.group(1) + e + ' % ' + m.group(4) + ';' + m.group(5))]; break
    elif c == 'TOD':
        for i, l in enumerate(sl):
            m = (re.match(r'^\s*require\s*\(\s*\w+(?:\[[^\]]*\])?\s*>=\s*(\w+)\s*(?:,[^;]*)?\)\s*;\s*$', l)
                 or re.match(r'^\s*require\s*\(\s*(\w+)\s*<=\s*\w+(?:\[[^\]]*\])?\s*(?:,[^;]*)?\)\s*;\s*$', l))
            if m and m.group(1) in up and re.search(r'min', m.group(1), re.I):
                yield 'TD1', [(i, ' ' * len(l))]; continue
            m = (re.match(r'^\s*require\s*\(\s*(\w+)\s*>=?\s*' + TIME + r'\s*(?:,[^;]*)?\)\s*;\s*$', l)
                 or re.match(r'^\s*require\s*\(\s*' + TIME + r'\s*<=?\s*(\w+)\s*(?:,[^;]*)?\)\s*;\s*$', l))
            if m and m.group(1) in params and re.search(r'deadline|expir', m.group(1), re.I):
                yield 'TD2', [(i, ' ' * len(l))]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--max-files', type=int, default=8000); ap.add_argument('--rule-workers', type=int, default=12)
    a = ap.parse_args()
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    OUT = os.path.join(HERE, 'out'); M.TMP = os.path.join(OUT, '_tmp'); os.makedirs(M.TMP, exist_ok=True)
    kits = set()
    for d in os.listdir(OUT):
        k = os.path.join(OUT, d, 'KEY_local_do_not_share.tsv')
        if os.path.exists(k): kits |= {l.split('\t')[1] for l in open(k).read().split('\n')[1:] if l}
    trainnorm = {M2.wsnorm(r['code']) for r in raw.values() if r.get('code')}
    E.EVAL_KITS.append('pick_by_class/human_gold_v4')
    gsh = [M2.shingles(raw[r]['code']) for c in CLASSES for r in E.gold_items(c)[0] if r in raw]
    sealed = set()
    for p in M2.SEALED:
        for l in open(p):
            f = l.rstrip('\n').split('\t')
            if len(f) >= 2 and not l.startswith('#'): sealed.add(f[1].lower())
    sys.path.insert(0, M.D); import build_sealed_test as BS
    cand = collections.defaultdict(list); why = collections.Counter()

    def add(src, host, c, op, edits, ls, le, span, file, ver, family, split, code):
        if any(M.strip_comments(span[i]) != span[i] for i, _ in edits): return          # no comment on an edited line
        cand[c].append(dict(src=src, host=host, cls=c, op=op, edits=[(ls - 1 + i, span[i], new) for i, new in edits], file=file, ver=ver,
                            family=family, split=split, ls=ls, le=le, host_code=code))
    for rid, r in sorted(raw.items()):
        f = feats.get(rid)
        if r['cls'] != 'OtherLogic' or not f or not f['ok'] or not r.get('code') or rid in gold or rid in kits or not r.get('ls'): continue
        fsha = R2F.get(rid)
        if not fsha or fsha not in T or len(r['code']) > M2.MAXC: continue
        L = T[fsha].split('\n'); ls, le = int(r['ls']), int(r['le']); span = L[ls - 1:le]
        if ' '.join('\n'.join(span).split()) != ' '.join(r['code'].split()): continue
        ver = M.pick_solc(T[fsha])
        if not ver: continue
        for c in CLASSES:
            if any(cmap.get(x) == c for x in f['feats']): continue
            for op, edits in ops(c, '\n'.join(span), ver):
                add('trainset', rid, c, op, edits, ls, le, span, fsha, ver, r['family'], f['split'], r['code'])
    print('trainset candidates', {c: len(v) for c, v in cand.items()}, flush=True)
    files = sorted(os.listdir(M2.SS)); random.Random(SEED + 3).shuffle(files)
    seen_fn, nfiles, htext = set(), 0, {}
    for fn in files:
        if nfiles >= a.max_files: break
        text = open(os.path.join(M2.SS, fn), errors='replace').read()
        if M2.INJECT.search(text): why['injected'] += 1; continue
        if not re.search(r'\.sub\s*\(|\.call\s*(?:\.value|\{)|' + TIME + r'|min\w*|deadline', text): continue
        ver = M.pick_solc(text)
        if not ver: why['no_solc'] += 1; continue
        if BS.norm_hash(text).lower() in sealed or fn[:-4].lower() in sealed: why['sealed_file'] += 1; continue
        L = text.split('\n'); got = False
        for ls, le in M2.functions(text):
            span = L[ls - 1:le]; code = '\n'.join(span)
            if len(code) > M2.MAXC: continue
            nz = M2.wsnorm(code)
            if nz in seen_fn or nz in trainnorm: why['dup_or_trainset'] += 1; continue
            host = 'ss:%s:%d' % (fn[:-4], ls)
            if host in kits: continue
            got_fn = [(c, op, e) for c in CLASSES for op, e in ops(c, code, ver)]
            if not got_fn: continue
            sh = M2.shingles(code)
            if any(len(sh & g) / max(1, len(sh | g)) >= 0.7 for g in gsh): why['near_gold'] += 1; continue
            seen_fn.add(nz); got = True
            for c, op, e in got_fn: add('smartscan', host, c, op, e, ls, le, span, 'ss:' + fn, ver, 'ss:' + fn[:-4], 'ext', code)
        if got: htext['ss:' + fn] = text; nfiles += 1
    print('smartscan files used', nfiles, dict(why), flush=True)
    for c in CLASSES: print(c, len(cand[c]), dict(collections.Counter((x['src'], x['op']) for x in cand[c])), flush=True)
    T.update(htext); flat, hostok = {}, {}

    def check(x):
        if x['src'] == 'smartscan':
            txt, off = T[x['file']], 0; mode = 'parse' if re.search(r'^\s*import\b', txt, re.M) else 'full'
        else:
            if x['file'] not in flat:
                imp = re.search(r'^\s*import\b', T[x['file']], re.M); fl = M.flat_text(x['file'], U2R, raw) if imp else None
                flat[x['file']] = ('full', T[x['file']], 0) if not imp else (('full',) + fl if fl else ('parse', T[x['file']], 0))
            mode, txt, off = flat[x['file']]
        if mode == 'parse' and M._vt(x['ver']) < (0, 7, 0): return x, 'skip_import_pre07'
        L = txt.split('\n')
        if any(li + off >= len(L) or L[li + off] != b for li, b, _ in x['edits']): return x, 'line_mismatch'
        key = (x['file'], mode)
        if key not in hostok: hostok[key] = M.solc_ok(txt, x['ver'], mode)
        if not hostok[key][0]: return x, 'host_fails_' + mode
        for li, _, new in x['edits']: L[li + off] = new
        ok, _ = M.solc_ok('\n'.join(L), x['ver'], mode); x['mode'] = mode; x['off'] = off
        return x, ('ok_' + mode) if ok else 'mutant_fails_' + mode
    stats, passed = collections.Counter(), collections.defaultdict(list)
    for c in CLASSES:
        with ThreadPoolExecutor(4) as ex:
            for x, st in ex.map(check, cand[c]):
                stats[(c, x['src'], x['op'], st)] += 1
                if st.startswith('ok_'): passed[c].append(x)
    print('compiled', {c: len(v) for c, v in passed.items()}, flush=True)
    import multiprocessing as mp
    sys.path.insert(0, M.D + '/pick_by_class/rules_v10'); import measure_rules as MR
    need = sorted({x['file'] for c in passed for x in passed[c] if x['src'] == 'smartscan'}); RF = {}
    with mp.Pool(a.rule_workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(OUT, '_rwork3')), maxtasksperchild=40) as pool:
        for o in pool.imap_unordered(MR.job, [(f, T[f], 0) for f in need], chunksize=2): RF[o['sha']] = o
    print('rule-checked', len(RF), 'fail', sum(1 for o in RF.values() if o['fail']), flush=True)
    kept, rng = [], random.Random(SEED)
    for c in CLASSES:
        ok = []
        for x in passed[c]:
            if x['src'] == 'smartscan':
                o = RF.get(x['file'])
                if not o or o['fail']: stats[(c, x['src'], x['op'], 'rule_fail')] += 1; continue
                if any(f['cls'] == c and x['ls'] <= f['line'] <= x['le'] for f in o['findings']): stats[(c, x['src'], x['op'], 'rule_not_silent')] += 1; continue
            ok.append(x)
        byop = collections.defaultdict(list)
        for x in ok: byop[x['op']].append(x)
        for v in byop.values(): v.sort(key=lambda x: (x['host'], x['edits'][0][0])); rng.shuffle(v)
        order = []
        while any(byop.values()):
            for op in sorted(byop):
                if byop[op]: order.append(byop[op].pop())
        usedh, fam, sel = set(), collections.Counter(), []
        for x in order:
            if x['host'] in usedh or fam[x['family']] >= 2: continue
            usedh.add(x['host']); fam[x['family']] += 1; sel.append(x)
        cnt = collections.Counter(x['op'] for x in sel)
        if len(cnt) > 1:
            top, tn = cnt.most_common(1)[0]
            if tn > len(sel) - tn:
                keep_top, k, sel2 = len(sel) - tn, 0, []
                for x in sel:
                    if x['op'] == top:
                        if k >= keep_top: continue
                        k += 1
                    sel2.append(x)
                sel = sel2
        for x in sel: x['id'] = 'mu3_%s_%s' % (x['host'].replace(':', '_'), x['op'])
        kept += sel
    with gzip.open(os.path.join(OUT, 'mutants_v3.jsonl.gz'), 'wt') as fo:
        for x in kept:
            fn_ = x['host_code'].split('\n')
            for li, _, new in x['edits']: fn_[li - (x['ls'] - 1)] = new
            fo.write(json.dumps(dict(x, code='\n'.join(fn_))) + '\n')
    rep = ['# Mutation v3 — generation report', '', 'smartscan: %s; files used %d' % (dict(why), nfiles), '',
           '| class | source | op | status counts | kept |', '|---|---|---|---|---|']
    kc = collections.Counter((x['cls'], x['src'], x['op']) for x in kept)
    for k in sorted({s[:3] for s in stats}):
        rep.append('| %s | %s | %s | %s | %d |' % (k[0], k[1], k[2], {s[3]: v for s, v in stats.items() if s[:3] == k}, kc[k]))
    for c in CLASSES:
        kx = [x for x in kept if x['cls'] == c]
        rep.append('| %s | ALL | | | %d (%d families; %s; %s) |' % (c, len(kx), len({x['family'] for x in kx}), dict(collections.Counter(x['src'] for x in kx)),
                                                               dict(collections.Counter(x['op'] for x in kx))))
    open(os.path.join(OUT, 'REPORT_v3.md'), 'w').write('\n'.join(rep) + '\n'); print('\n'.join(rep))


if __name__ == '__main__':
    main()
