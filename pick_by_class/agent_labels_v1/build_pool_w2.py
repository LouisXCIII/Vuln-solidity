"""build_pool_w2.py (2026-12-15) - PREREG_agent_labels_v1 A9: wave-2 pools (Reentrancy, AccessControl, DoS incl. DoSGas, CallToUnknown).

Same recipe as build_pool.py (wave 1): A = family-disjoint trainset rows (class rows, v10-rule or sigmine-signature hits, 20% rule-
silent OtherLogic with a class site); B = smartscan fill to the target (v10 class-rule hits + 20% class-site rows without a hit).
QC: Reentrancy = agreed DEV items of human_gold_v4 + v5; AccessControl = agreed DEV items of human_gold_v5; DoS / CallToUnknown: none
(AC1 gate). DEFINITIONS from human_gold_v1/build_kit.DEF, asserted. Outputs under out/wave2/ (gitignored).
  python3 -I pick_by_class/agent_labels_v1/build_pool_w2.py [--target 800] [--max-files 8000] [--rule-workers 12]
"""
import os, sys, re, json, gzip, random, hashlib, argparse, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1'); sys.path.insert(0, HERE); sys.path.insert(0, D + '/pick_by_class/human_gold_v1')
import mutate_v1 as M
import mutate_v2 as M2
import train_eval_v1 as E
import validity_kit as V
import build_pool as BP

SEED = 20261215
CLASSES = ('Reentrancy', 'AccessControl', 'DoS', 'CallToUnknown')
NORM2 = {'DoSGas': 'DoS', 'UncheckedCall': 'UnusedReturn', 'IntegerUO': 'IntegerOU'}
SITE = {'Reentrancy': re.compile(r'\.\s*call\s*(?:\.value\s*\(|\{[^}]*value)|\.\s*safeTransfer(?:From)?\s*\(|\b_safeMint\s*\(|onERC\w*Received'),
        'AccessControl': re.compile(r'\b(?:owner|admin|role|minter|_?mint|_?burn|initialize|selfdestruct|suicide|upgradeTo\w*|withdraw\w*)\b', re.I),
        'DoS': re.compile(r'\b(?:for|while)\s*\([^)]*\)[\s\S]{0,400}?\.\s*(?:transfer|send|call)\b|(?:require|assert)\s*\([^;]*\.\s*(?:transfer|send|call)\b'),
        'CallToUnknown': re.compile(r'\.\s*(?:call|delegatecall|staticcall)\s*[({]')}
QC_SRC = {'Reentrancy': ['pick_by_class/human_gold_v4', 'pick_by_class/human_gold_v5'], 'AccessControl': ['pick_by_class/human_gold_v5']}
OUT = os.path.join(HERE, 'out', 'wave2')


def site(c, code): return bool(SITE[c].search(M.strip_comments(code)))
def ncls(x): return NORM2.get(x, x)


def main():
    import build_kit as BK
    ap = argparse.ArgumentParser(); ap.add_argument('--target', type=int, default=800); ap.add_argument('--max-files', type=int, default=8000)
    ap.add_argument('--rule-workers', type=int, default=12); a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    kits = set(gold)
    for d in os.listdir(os.path.join(D, 'pick_by_class/mutation_v1/out')):
        k = os.path.join(D, 'pick_by_class/mutation_v1/out', d, 'KEY_local_do_not_share.tsv')
        if os.path.exists(k): kits |= {l.split('\t')[1] for l in open(k).read().split('\n')[1:] if l}
    for k in ('pick_by_class/human_gold_v5/KEY_local_do_not_share.tsv', 'pick_by_class/human_gold_v6/KEY_local_do_not_share.tsv'):
        if os.path.exists(os.path.join(D, k)): kits |= {l.split('\t')[1] for l in open(os.path.join(D, k)).read().split('\n')[1:] if l}
    evalfam = {raw[r]['family'] for r in kits if r in raw}
    w1 = {l.split('\t')[1] for l in open(os.path.join(HERE, 'out', 'KEY_agent_labels_v1.tsv')).read().split('\n')[1:] if l}
    sig = collections.defaultdict(set)
    for l in open(os.path.join(D, 'pick_by_class/sigmine_v5/out/firing.tsv')).read().split('\n')[1:]:
        f = l.split('\t')
        if len(f) >= 3: sig[f[2]].add(f[0])
    # ---- QC ----
    qc = collections.defaultdict(list)
    for c, srcs in QC_SRC.items():
        for s in srcs:
            K = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(D, s, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
            A = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(D, s, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l} for i in (1, 2)]
            for it, k in sorted(K.items()):
                if k[2] == c and k[4] == 'dev' and A[0].get(it) == A[1].get(it) and A[0].get(it) in ('VULN', 'SAFE') and k[1] in raw and len(raw[k[1]].get('code') or '') <= 6000:
                    qc[c].append((k[1], A[0][it]))
    # ---- A ----
    rng = random.Random(SEED + 9); pool = collections.defaultdict(list)
    for c in CLASSES:
        ab, sil = [], []
        for rid, r in sorted(raw.items()):
            f = feats.get(rid)
            if rid in kits or rid in w1 or r['family'] in evalfam or not f or not f['ok'] or not r.get('code') or len(r['code']) > 6000: continue
            hit = any(ncls(cmap.get(x)) == c for x in f['feats']) or rid in sig.get(c, ())
            if ncls(M.FE.NORM.get(r['cls'], r['cls'])) == c: ab.append((rid, 'A_class_' + ('pos' if r['role'] == 'pos' else 'neg')))
            elif hit: ab.append((rid, 'A_rule_hit'))
            elif r['cls'] == 'OtherLogic' and site(c, r['code']): sil.append(rid)
        rng.shuffle(sil)
        for rid, s in ab + [(x, 'A_rule_silent') for x in sil[:round(len(ab) / 4)]]:
            pool[c].append(dict(row=rid, stratum=s, family=raw[rid]['family'], split=feats[rid]['split'], code=raw[rid]['code'], pragma=BP.pragma_of(T.get(R2F.get(rid), ''))))
    print('A', {c: dict(collections.Counter(x['stratum'] for x in pool[c])) for c in CLASSES}, flush=True)
    # ---- B: smartscan ----
    trainnorm = {M2.wsnorm(r['code']) for r in raw.values() if r.get('code')}
    E.EVAL_KITS.append('pick_by_class/human_gold_v4')
    gsh = [M2.shingles(raw[r]['code']) for c in CLASSES for r in E.gold_items(c)[0] if r in raw]
    sealed = set()
    for p in M2.SEALED:
        for l in open(p):
            f = l.rstrip('\n').split('\t')
            if len(f) >= 2 and not l.startswith('#'): sealed.add(f[1].lower())
    sys.path.insert(0, D); import build_sealed_test as BS
    used = w1 | kits
    files = sorted(os.listdir(M2.SS)); random.Random(SEED + 11).shuffle(files)
    cand = collections.defaultdict(list); seen, texts, why = set(), {}, collections.Counter()
    for fn in files[:a.max_files]:
        text = open(os.path.join(M2.SS, fn), errors='replace').read()
        if M2.INJECT.search(text): why['injected'] += 1; continue
        if BS.norm_hash(text).lower() in sealed or fn[:-4].lower() in sealed: why['sealed'] += 1; continue
        L = text.split('\n'); per = collections.Counter(); got = False
        for ls, le in M2.functions(text):
            code = '\n'.join(L[ls - 1:le]); host = 'ss:%s:%d' % (fn[:-4], ls)
            if len(code) > 6000 or host in used: continue
            nz = M2.wsnorm(code)
            if nz in seen or nz in trainnorm: why['dup_or_trainset'] += 1; continue
            cs = [c for c in CLASSES if per[c] < 3 and site(c, code)]
            if not cs: continue
            sh = M2.shingles(code)
            if any(len(sh & g) / max(1, len(sh | g)) >= 0.7 for g in gsh): why['near_gold'] += 1; continue
            seen.add(nz); got = True
            for c in cs:
                per[c] += 1; cand[c].append(dict(row=host, file='ss:' + fn, ls=ls, le=le, family='ss:' + fn[:-4], split='ext', code=code, pragma=BP.pragma_of(text)))
        if got: texts['ss:' + fn] = text
    print('B candidates', {c: len(v) for c, v in cand.items()}, dict(why), flush=True)
    cache = os.path.join(HERE, 'out', 'ss_rules.jsonl.gz'); RF = {}
    if os.path.exists(cache):
        for l in gzip.open(cache, 'rt'): o = json.loads(l); RF[o['sha']] = o
    need = sorted(f for f in texts if f not in RF)
    if need:
        import multiprocessing as mp
        sys.path.insert(0, D + '/pick_by_class/rules_v10'); import measure_rules as MR
        with mp.Pool(a.rule_workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(OUT, '_rwork')), maxtasksperchild=40) as pool_, gzip.open(cache, 'at') as fo:
            for o in pool_.imap_unordered(MR.job, [(f, texts[f], 0) for f in need], chunksize=2):
                RF[o['sha']] = o; fo.write(json.dumps(o) + '\n')
    for c in CLASSES:
        hits, sl = [], []
        for x in cand[c]:
            o = RF.get(x['file'])
            if not o or o['fail']: continue
            (hits if any(ncls(f['cls']) == c and x['ls'] <= f['line'] <= x['le'] for f in o['findings']) else sl).append(x)
        needb = max(0, a.target - len(pool[c])); nsil = round(0.2 * needb); rng.shuffle(hits); rng.shuffle(sl)
        hb = hits[:needb - nsil]; sb = sl[:nsil]
        pool[c] += [dict(x, stratum='B_rule_hit') for x in hb] + [dict(x, stratum='B_site_silent') for x in sb]
        print(c, 'B hits avail', len(hits), 'used', len(hb), '| silent avail', len(sl), 'used', len(sb), flush=True)
    # ---- batches ----
    shutil.rmtree(os.path.join(OUT, 'batches'), ignore_errors=True)
    keyrows, items_all, man, n_item = [], [], {}, 0
    for c in CLASSES:
        P = pool[c]; rng.shuffle(P); Q = qc.get(c, []); qi = 0; per_b = 135 if Q else 150
        man[c] = dict(pool=len(P), strata=dict(collections.Counter(x['stratum'] for x in P)), qc_items=len(Q), batches=0, gate='QC' if Q else 'AC1>=0.60')
        for b in range(0, len(P), per_b):
            bn = b // per_b + 1; bid = '%s_%02d' % (c, bn); BD = os.path.join(OUT, 'batches', bid); os.makedirs(BD)
            its = [dict(x) for x in P[b:b + per_b]]
            for _ in range(15 if Q else 0):
                rid, lab = Q[qi % len(Q)]; qi += 1
                its.append(dict(row=rid, stratum='qc_' + lab, family=raw[rid]['family'], split='dev', code=raw[rid]['code'], pragma=BP.pragma_of(T.get(R2F.get(rid), ''))))
            random.Random(SEED + 100 + bn).shuffle(its)
            for it in its: n_item += 1; it['item'] = 'W%05d' % n_item; it['cls'] = c; it['batch'] = bid
            open(os.path.join(BD, 'DEFINITIONS.md'), 'w').write('\n'.join(['# Definitions (read before rating)', '',
                'For each item: decide whether THIS function contains a vulnerability of THE CLASS NAMED in its header. Judge from the code shown;',
                'if the verdict depends on code that is not shown, answer UNSURE and say what is missing in the note. Do not look anything up in the',
                'project, the dataset or any tool output. Write VULN, SAFE or UNSURE, a confidence, and an optional short note.', '', '## ' + c, BK.DEF[c], '']))
            assert ('## %s\n' % c) in open(os.path.join(BD, 'DEFINITIONS.md')).read()
            block = lambda it: '## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (it['item'], c, it['pragma'], V.hide(it['code']))
            for rater, s in (('rater1', 1), ('rater2', 2)):
                order = sorted(its, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
                open(os.path.join(BD, 'items_%s.md' % rater), 'w').write('# Label batch %s — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % (bid, rater)
                                                                       + '\n'.join(block(it) for it in order))
                open(os.path.join(BD, 'answers_%s.tsv' % rater), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % it['item'] for it in order))
            for it in its:
                keyrows.append('\t'.join((it['item'], it['row'], c, it['stratum'], it['family'], it['split'], bid)))
                items_all.append({k: it[k] for k in ('item', 'row', 'cls', 'stratum', 'family', 'split', 'batch', 'code', 'pragma')})
            man[c]['batches'] += 1
    open(os.path.join(OUT, 'KEY_agent_labels_w2.tsv'), 'w').write('item\trow_id\tclass\tstratum\tfamily\tsplit\tbatch\n' + '\n'.join(keyrows) + '\n')
    with gzip.open(os.path.join(OUT, 'pool_items_w2.jsonl.gz'), 'wt') as fo:
        for it in items_all: fo.write(json.dumps(it) + '\n')
    json.dump(dict(seed=SEED, target=a.target, classes=man, smartscan_skips=dict(why), eval_families=len(evalfam)), open(os.path.join(OUT, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    main()
