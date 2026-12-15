"""build_pool_w3.py (2026-12-16) - PREREG_agent_labels_v1 A14: wave 3 from Zellic D2 (modern era).

D2 split by contract key (60% label part / 40% eval reserve, never labelled); protected-set functions dropped (zellic_d2_fn_hits.tsv),
the sealed contract dropped; functions enumerated as zellic_fn_hits.py does. Per class 300 items: 180 targeted (v10 class rule on the
source or the class's targeted pattern), 60 class site without a rule hit, 60 uniform over public/external non-view functions; <= 3 per
contract per class. Items show the contract name and up to two same-source callers. QC as waves 1-2. Outputs under out/wave3/.
  python3 -I pick_by_class/agent_labels_v1/build_pool_w3.py [--per-class 300] [--rule-workers 12]
"""
import os, sys, re, json, gzip, glob, random, hashlib, argparse, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/mutation_v1', HERE, D + '/pick_by_class/human_gold_v1', D + '/pick_by_class/formal_check_mutation_v2'): sys.path.insert(0, p)
_argv = sys.argv; sys.argv = [sys.argv[0]]
import check_external_pool as C
sys.argv = _argv
import mutate_v1 as M
import validity_kit as V
import build_pool as BP1
import build_pool_w2 as BP2

SEED = 20261216
ROOT = os.path.join(D, 'external_benchmarks/zellic_d2/files')
HITS = os.path.join(D, 'pick_by_class/formal_check_mutation_v2/zellic_d2_fn_hits.tsv')
SEAL_KEY = '477359ec3c3b0aaaa838ff24e61bc8ea9300d8dde136e985929bc96bbec397ac'
PROTECTED = {'pairs_v3_val', 'pairs_v3_test', 'pairs_v3_sealed', 'gate98_t2', 'dhl_2025'}
OUT = os.path.join(HERE, 'out', 'wave3')
CLASSES = ('Reentrancy', 'CallToUnknown', 'TOD', 'IntegerOU', 'AccessControl', 'DoS', 'UnusedReturn', 'Timestamp')
NORM = {'DoSGas': 'DoS', 'UncheckedCall': 'UnusedReturn', 'IntegerUO': 'IntegerOU', 'BadRandomness': 'Timestamp'}
TARGET = {
    'Reentrancy': re.compile(r'(?:msg\.sender|\b_?\w+)\s*\)?\s*\.\s*(?:call\s*\{[^}]*value|call\s*\.value|safeTransferFrom|safeTransfer|send)\b[\s\S]*?(?<![=!<>])[-+]?=(?!=)'),
    'IntegerOU': re.compile(r'\bunchecked\s*\{|\bu?int(?:8|16|32|64|96|128)\s*\(|\bassembly\s*\{[\s\S]*?\b(?:add|sub|mul)\s*\('),
    'TOD': re.compile(r'\b\w*(?:swap|price|reserve|slippage|deadline|bid|claim|approve)\w*\s*\(', re.I),
    'CallToUnknown': re.compile(r'\b(\w+)\s*\.\s*(?:call|delegatecall)\s*[({]'),
    'AccessControl': re.compile(r'\b(?:owner|admin|role|minter|_?mint|_?burn|initialize|upgradeTo\w*|selfdestruct)\b', re.I),
    'DoS': BP2.SITE['DoS'],
    'UnusedReturn': re.compile(r'^\s*(?!require|if|return|emit|assert|bool|\()[A-Za-z_][\w.]*(?:\[[^\]]*\])*(?:\([^()]*\))?\s*\.\s*(?:transfer\s*\([^;]*,[^;]*\)|transferFrom|send|call)\b[^;=]*;', re.M),
    'Timestamp': re.compile(r'block\.timestamp\s*(?:==|!=|<=?|>=?)|(?:==|!=|<=?|>=?)\s*block\.timestamp|\bnow\b\s*(?:==|!=|<=?|>=?)'),
}


def site(c, code):
    if c in BP2.SITE: return BP2.site(c, code)
    return BP1.site(c, code)


def ctx_of(src, f, fs):
    L = src.split('\n'); pre = '\n'.join(L[:f['ls'] - 1])
    cn = None
    for m in re.finditer(r'\b(?:abstract\s+)?(contract|library|interface)\s+(\w+)', M.strip_comments(pre)): cn = (m.group(1), m.group(2))
    callers = []
    for g in fs:
        if g is f or g.get('kind') != 'function': continue
        t = C.BP.func_text(src, g)
        if re.search(r'\b' + re.escape(f['name']) + r'\s*\(', M.strip_comments(t)) and not t.strip().startswith('function ' + f['name']): callers.append(t[:1500])
        if len(callers) == 2: break
    return cn, callers


def main():
    import build_kit as BK
    ap = argparse.ArgumentParser(); ap.add_argument('--per-class', type=int, default=300); ap.add_argument('--rule-workers', type=int, default=12); a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    prot = collections.defaultdict(set)
    for l in open(HITS).read().split('\n')[1:]:
        f = l.split('\t')
        if len(f) >= 5 and set(f[4].split(',')) & PROTECTED: prot[(f[0], f[1])].add(f[2])
    # ---- enumerate D2 (label part only) ----
    fns, sources, why = [], {}, collections.Counter()
    for p in sorted(glob.glob(ROOT + '/**/*', recursive=True)):
        if not (os.path.isfile(p) and (p.endswith('.sol') or p.endswith('contract.json'))): continue
        key = os.path.relpath(os.path.dirname(p), ROOT)
        if key == SEAL_KEY: why['seal_contract'] += 1; continue
        part = 'label' if int(hashlib.sha256((key + str(SEED)).encode()).hexdigest(), 16) % 10 < 6 else 'reserve'
        if part != 'label': why['reserve_source'] += 1; continue
        for si, src in enumerate(C.sources_of(p)):
            fid = os.path.basename(p) + '#%d' % si; fs = C.BP.functions(src); sid = key + '|' + fid
            m = re.search(r'pragma\s+solidity[^;]*;', src); prag = m.group(0) if m else '(no pragma line in the file)'
            used = False
            for f in fs:
                if f.get('kind') != 'function': continue
                if f['name'] in prot.get((key, fid), ()): why['protected_fn'] += 1; continue
                code = C.BP.func_text(src, f)
                if '{' not in code or len(code) > 6000: continue
                cn, callers = ctx_of(src, f, fs)
                if not cn or cn[0] != 'contract': why['not_in_contract'] += 1; continue
                hd = M.strip_comments(code); hd = hd[:hd.find('{')]
                pub = bool(re.search(r'\b(public|external)\b', hd)) and not re.search(r'\b(view|pure|constant)\b', hd)
                fns.append(dict(key=key, sid=sid, name=f['name'], ls=f['ls'], le=f['le'], code=code, contract=cn[1], callers=callers, pragma=prag, pub=pub)); used = True
            if used: sources[sid] = src
    print('label-part functions', len(fns), 'sources', len(sources), dict(why), flush=True)
    # ---- v10 rules on the label-part sources ----
    cache = os.path.join(OUT, 'd2_rules.jsonl.gz'); RF = {}
    if os.path.exists(cache):
        try:
            for l in gzip.open(cache, 'rt'): o = json.loads(l); RF[o['sha']] = o
        except EOFError: pass
    need = [s for s in sorted(sources) if s not in RF]
    if need:
        import multiprocessing as mp
        sys.path.insert(0, D + '/pick_by_class/rules_v10'); import measure_rules as MR
        with mp.Pool(a.rule_workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(OUT, '_rwork')), maxtasksperchild=40) as pool_, gzip.open(cache, 'at') as fo:
            for n, o in enumerate(pool_.imap_unordered(MR.job, [(s, sources[s], 0) for s in need], chunksize=2)):
                RF[o['sha']] = o; fo.write(json.dumps(o) + '\n')
                if n % 500 == 0: print('rules', n, '/', len(need), flush=True)
    # ---- pools per class ----
    rng = random.Random(SEED); picks = {}
    for c in CLASSES:
        tg, st = [], []
        for x in fns:
            o = RF.get(x['sid']); hit = bool(o and not o['fail'] and any(NORM.get(f['cls'], f['cls']) == c and x['ls'] <= f['line'] <= x['le'] for f in o['findings']))
            s = M.strip_comments(x['code'])
            if c == 'CallToUnknown':
                hd = s[:s.find('{')]; m_ = TARGET[c].search(s); tgt = bool(m_ and (re.search(r'\b' + re.escape(m_.group(1)) + r'\b', hd) or re.search(r'\.\s*(?:call|delegatecall)\s*\(\s*\w+\s*\)', s)))
            else: tgt = bool(TARGET[c].search(s))
            if hit or tgt: tg.append((x, 'D2_rule_hit' if hit else 'D2_targeted'))
            elif site(c, x['code']): st.append(x)
        uni = [x for x in fns if x['pub']]
        n_t, n_s = round(a.per_class * 0.6), round(a.per_class * 0.2); n_u = a.per_class - n_t - n_s
        per = collections.Counter(); got = []; seen = set()

        def take(L, n, lab):
            L = list(L); rng.shuffle(L); k = 0
            for e in L:
                x, s_ = (e if isinstance(e, tuple) else (e, lab))
                idk = (x['sid'], x['name'], x['ls'])
                if idk in seen or per[x['key']] >= 3: continue
                seen.add(idk); per[x['key']] += 1; got.append(dict(x, stratum=s_)); k += 1
                if k == n: break
        take(sorted(tg, key=lambda e: (e[0]['sid'], e[0]['ls'])), n_t, None)
        take(sorted(st, key=lambda e: (e['sid'], e['ls'])), n_s, 'D2_site_silent')
        take(sorted(uni, key=lambda e: (e['sid'], e['ls'])), n_u, 'D2_uniform')
        picks[c] = got
        print(c, 'targeted pool', len(tg), 'site pool', len(st), 'uniform pool', len(uni), '-> picked', dict(collections.Counter(x['stratum'] for x in got)), flush=True)
    # ---- QC (same sources as waves 1-2), shown with contract name + callers from the trainset file ----
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    qc = collections.defaultdict(list)
    srcs = {c: ['../agent_gold_v1_480'] for c in ('IntegerOU', 'TOD', 'Timestamp', 'UnusedReturn')}; srcs.update(BP2.QC_SRC)
    for c, ks in srcs.items():
        for s in ks:
            K = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(D, s, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
            A = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(D, s, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l} for i in (1, 2)]
            for it, k in sorted(K.items()):
                if k[2] == c and k[4] == 'dev' and A[0].get(it) == A[1].get(it) and A[0].get(it) in ('VULN', 'SAFE') and k[1] in raw and len(raw[k[1]].get('code') or '') <= 6000:
                    qc[c].append((k[1], A[0][it]))

    def qc_item(rid, lab):
        r = raw[rid]; src = T.get(R2F.get(rid), '') or ''; cn, callers = None, []
        if src and r.get('ls'):
            fs = C.BP.functions(src); f = next((g for g in fs if g.get('kind') == 'function' and g['ls'] == int(r['ls'])), None)
            if f: cn, callers = ctx_of(src, f, fs)
        m = re.search(r'pragma\s+solidity[^;]*;', src)
        return dict(key='qc', sid=rid, name='', ls=0, le=0, code=r['code'], contract=(cn[1] if cn else '(unknown)'), callers=callers,
                    pragma=m.group(0) if m else '(no pragma line in the file)', stratum='qc_' + lab, row=rid, family=r['family'], split='dev')
    # ---- batches ----
    shutil.rmtree(os.path.join(OUT, 'batches'), ignore_errors=True)
    keyrows, items_all, man, n_item = [], [], {}, 0
    for c in CLASSES:
        P = picks[c]; rng.shuffle(P); Q = qc.get(c, []); rng.shuffle(Q); qi = 0; per_b = 135 if Q else 150
        man[c] = dict(pool=len(P), strata=dict(collections.Counter(x['stratum'] for x in P)), qc_items=len(Q), gate='QC' if Q else 'AC1>=0.60', batches=0)
        for b in range(0, len(P), per_b):
            bn = b // per_b + 1; bid = '%s_%02d' % (c, bn); BD = os.path.join(OUT, 'batches', bid); os.makedirs(BD)
            its = [dict(x, row='d2:%s:%s:%d' % (x['sid'], x['name'], x['ls']), family='d2:' + x['key'], split='d2_label') for x in P[b:b + per_b]]
            for _ in range(15 if Q else 0):
                rid, lab = Q[qi % len(Q)]; qi += 1; its.append(qc_item(rid, lab))
            random.Random(SEED + 100 + bn + 1000 * CLASSES.index(c)).shuffle(its)
            for it in its: n_item += 1; it['item'] = 'Z%05d' % n_item; it['cls'] = c; it['batch'] = bid
            open(os.path.join(BD, 'DEFINITIONS.md'), 'w').write('\n'.join(['# Definitions (read before rating)', '',
                'For each item: decide whether THIS function contains a vulnerability of THE CLASS NAMED in its header. Judge from the code shown;',
                'callers are shown as context only. If the verdict depends on code that is not shown, answer UNSURE and say what is missing in the',
                'note. Do not look anything up in the project, the dataset or any tool output. Write VULN, SAFE or UNSURE, a confidence, and an',
                'optional short note.', '', '## ' + c, BK.DEF[c], '']))
            assert ('## %s\n' % c) in open(os.path.join(BD, 'DEFINITIONS.md')).read()

            def block(it):
                cal = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it['callers'])
                return '## %s · class under question: %s · contract: %s · file pragma: %s\n```solidity\n%s\n```\n%s\n' % (
                    it['item'], c, it['contract'], it['pragma'], V.hide(it['code']), ('Callers (context, not judged):' + cal) if cal else 'Callers: none in this source.')
            for rater, s in (('rater1', 1), ('rater2', 2)):
                order = sorted(its, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
                open(os.path.join(BD, 'items_%s.md' % rater), 'w').write('# Label batch %s — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % (bid, rater)
                                                                       + '\n'.join(block(it) for it in order))
                open(os.path.join(BD, 'answers_%s.tsv' % rater), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % it['item'] for it in order))
            for it in its:
                keyrows.append('\t'.join((it['item'], it['row'], c, it['stratum'], it['family'], it['split'], bid)))
                items_all.append({k: it[k] for k in ('item', 'row', 'cls', 'stratum', 'family', 'split', 'batch', 'code', 'pragma', 'contract', 'callers')})
            man[c]['batches'] += 1
    open(os.path.join(OUT, 'KEY_agent_labels_w3.tsv'), 'w').write('item\trow_id\tclass\tstratum\tfamily\tsplit\tbatch\n' + '\n'.join(keyrows) + '\n')
    with gzip.open(os.path.join(OUT, 'pool_items_w3.jsonl.gz'), 'wt') as fo:
        for it in items_all: fo.write(json.dumps(it) + '\n')
    json.dump(dict(seed=SEED, per_class=a.per_class, classes=man, enumeration=dict(why), label_part_functions=len(fns)), open(os.path.join(OUT, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    main()
