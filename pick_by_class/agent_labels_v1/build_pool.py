"""build_pool.py (2026-12-15) - PREREG_agent_labels_v1.md (frozen 17f4958 before sampling): wave-1 pools, QC, batches, KEY.

A = family-disjoint trainset rows (class rows, class-rule hits, 20% rule-silent OtherLogic); B = smartscan fill to the target
(class-rule hits + 20% class-site functions without a class rule), mutation v2/v3 exclusions. Batches of 135 pool + 15 QC items
(agent_gold_v1_480 dev agreed items of the class, cycled). Outputs under out/ (gitignored):
  out/batches/<cls>_<nn>/{DEFINITIONS.md, items_rater1.md, items_rater2.md, answers_rater1.tsv, answers_rater2.tsv}   (no KEY)
  out/KEY_agent_labels_v1.tsv   out/pool_items.jsonl.gz   out/ss_rules.jsonl.gz (analyzer cache)   out/MANIFEST.json
  python3 -I pick_by_class/agent_labels_v1/build_pool.py [--target 1000] [--max-files 8000] [--rule-workers 12]
"""
import os, sys, re, json, gzip, random, hashlib, argparse, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1')
import mutate_v1 as M
import mutate_v2 as M2
import train_eval_v1 as E
import validity_kit as V

SEED = 20261215
CLASSES = ('IntegerOU', 'TOD', 'Timestamp', 'UnusedReturn')
SITE = {'UnusedReturn': re.compile(r'\.\s*(?:transfer|transferFrom|send|call)\b'),
        'Timestamp': re.compile(r'\bnow\b|block\.timestamp'),
        'TOD': re.compile(r'\b\w*(?:swap|deposit|mint|redeem|approve|bid|claim|price)\w*\s*\(', re.I)}


def site(c, code):
    s = M.strip_comments(code)
    if c != 'IntegerOU': return bool(SITE[c].search(s))
    up = M.fn_facts(code)['uparams']
    return any(re.search(r'\.\s*(?:sub|add|mul)\s*\(\s*' + re.escape(p) + r'\b|[-+*]=?\s*' + re.escape(p) + r'\b|\b' + re.escape(p) + r'\s*[-+*]', s) for p in up)


def pragma_of(text):
    m = re.search(r'pragma\s+solidity[^;]*;', text or '')
    return m.group(0) if m else '(no pragma line in the file)'


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--target', type=int, default=1000); ap.add_argument('--max-files', type=int, default=8000)
    ap.add_argument('--rule-workers', type=int, default=12); a = ap.parse_args()
    OUT = os.path.join(HERE, 'out'); os.makedirs(OUT, exist_ok=True)
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15'); cmap = M.TL.rule_class_map('v10_pc15')
    kits = set(gold)
    mo = os.path.join(D, 'pick_by_class/mutation_v1/out')
    for d in os.listdir(mo):
        k = os.path.join(mo, d, 'KEY_local_do_not_share.tsv')
        if os.path.exists(k): kits |= {l.split('\t')[1] for l in open(k).read().split('\n')[1:] if l}
    evalfam = {raw[r]['family'] for r in kits if r in raw}
    # ---- QC: agent_gold_v1_480 dev agreed ----
    K480 = os.path.join(D, '../agent_gold_v1_480')
    key = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(K480, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    ans = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(K480, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l} for i in (1, 2)]
    qc = collections.defaultdict(list)
    for it, k in sorted(key.items()):
        if k[4] == 'dev' and ans[0].get(it) == ans[1].get(it) and ans[0].get(it) in ('VULN', 'SAFE') and k[1] in raw and len(raw[k[1]].get('code') or '') <= 6000:
            qc[k[2]].append((k[1], ans[0][it]))
    # ---- A: family-disjoint trainset ----
    rng = random.Random(SEED); pool = collections.defaultdict(list)
    for c in CLASSES:
        ab, sil = [], []
        for rid, r in sorted(raw.items()):
            f = feats.get(rid)
            if rid in kits or r['family'] in evalfam or not f or not f['ok'] or not r.get('code') or len(r['code']) > 6000: continue
            cl = M.FE.NORM.get(r['cls'], r['cls']); hit = any(cmap.get(x) == c for x in f['feats'])
            if cl == c: ab.append((rid, 'A_class_' + ('pos' if r['role'] == 'pos' else 'neg')))
            elif hit: ab.append((rid, 'A_rule_hit'))
            elif r['cls'] == 'OtherLogic': sil.append(rid)
        rng.shuffle(sil); ns = round(len(ab) / 4)                       # silent = 20% of A
        for rid, s in ab + [(x, 'A_rule_silent') for x in sil[:ns]]:
            pool[c].append(dict(row=rid, stratum=s, family=raw[rid]['family'], split=feats[rid]['split'], code=raw[rid]['code'],
                                pragma=pragma_of(T.get(R2F.get(rid), ''))))
    print('A', {c: dict(collections.Counter(x['stratum'] for x in pool[c])) for c in CLASSES}, flush=True)
    # ---- B: smartscan candidates ----
    trainnorm = {M2.wsnorm(r['code']) for r in raw.values() if r.get('code')}
    E.EVAL_KITS.append('pick_by_class/human_gold_v4')
    gsh = [M2.shingles(raw[r]['code']) for c in CLASSES for r in E.gold_items(c)[0] if r in raw]
    sealed = set()
    for p in M2.SEALED:
        for l in open(p):
            f = l.rstrip('\n').split('\t')
            if len(f) >= 2 and not l.startswith('#'): sealed.add(f[1].lower())
    sys.path.insert(0, D); import build_sealed_test as BS
    used_ss = {x for x in kits if x.startswith('ss:')}
    files = sorted(os.listdir(M2.SS)); random.Random(SEED + 7).shuffle(files)
    cand = collections.defaultdict(list); seen, texts, why = set(), {}, collections.Counter()
    for fn in files[:a.max_files]:
        text = open(os.path.join(M2.SS, fn), errors='replace').read()
        if M2.INJECT.search(text): why['injected'] += 1; continue
        if BS.norm_hash(text).lower() in sealed or fn[:-4].lower() in sealed: why['sealed'] += 1; continue
        L = text.split('\n'); per = collections.Counter(); got = False
        for ls, le in M2.functions(text):
            code = '\n'.join(L[ls - 1:le]); host = 'ss:%s:%d' % (fn[:-4], ls)
            if len(code) > 6000 or host in used_ss: continue
            nz = M2.wsnorm(code)
            if nz in seen or nz in trainnorm: why['dup_or_trainset'] += 1; continue
            cs = [c for c in CLASSES if per[c] < 3 and site(c, code)]
            if not cs: continue
            sh = M2.shingles(code)
            if any(len(sh & g) / max(1, len(sh | g)) >= 0.7 for g in gsh): why['near_gold'] += 1; continue
            seen.add(nz); got = True
            for c in cs:
                per[c] += 1; cand[c].append(dict(row=host, file='ss:' + fn, ls=ls, le=le, family='ss:' + fn[:-4], split='ext', code=code, pragma=pragma_of(text)))
        if got: texts['ss:' + fn] = text
    print('B candidates', {c: len(v) for c, v in cand.items()}, dict(why), flush=True)
    cache = os.path.join(OUT, 'ss_rules.jsonl.gz'); RF = {}
    if os.path.exists(cache):
        for l in gzip.open(cache, 'rt'): o = json.loads(l); RF[o['sha']] = o
    need = sorted(f for f in texts if f not in RF)
    if need:
        import multiprocessing as mp
        sys.path.insert(0, D + '/pick_by_class/rules_v10'); import measure_rules as MR
        with mp.Pool(a.rule_workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(OUT, '_rwork')), maxtasksperchild=40) as pool_, \
                gzip.open(cache, 'at') as fo:
            for o in pool_.imap_unordered(MR.job, [(f, texts[f], 0) for f in need], chunksize=2):
                RF[o['sha']] = o; fo.write(json.dumps(o) + '\n')
    for c in CLASSES:
        hits, sil = [], []
        for x in cand[c]:
            o = RF.get(x['file'])
            if not o or o['fail']: continue
            (hits if any(f['cls'] == c and x['ls'] <= f['line'] <= x['le'] for f in o['findings']) else sil).append(x)
        needb = max(0, a.target - len(pool[c])); nsil = round(0.2 * needb)
        rng.shuffle(hits); rng.shuffle(sil)
        hb = hits[:needb - nsil]
        sb = sil[:nsil]
        pool[c] += [dict(x, stratum='B_rule_hit') for x in hb] + [dict(x, stratum='B_site_silent') for x in sb]
        print(c, 'B hits avail', len(hits), 'used', len(hb), '| silent avail', len(sil), 'used', len(sb), flush=True)
    # ---- batches ----
    shutil.rmtree(os.path.join(OUT, 'batches'), ignore_errors=True)
    keyrows, items_all, man, n_item = [], [], {}, 0
    for c in CLASSES:
        P = pool[c]; rng.shuffle(P); Q = qc[c]; qi = 0
        src = next(q for q in ('pick_by_class/human_gold_v3', 'pick_by_class/human_gold_v1', 'pick_by_class/human_gold_v4')
                   if ('## %s\n' % c) in open(os.path.join(D, q, 'DEFINITIONS.md')).read())
        man[c] = dict(pool=len(P), strata=dict(collections.Counter(x['stratum'] for x in P)), qc_items=len(Q), batches=0)
        for b in range(0, len(P), 135):
            bn = b // 135 + 1; bid = '%s_%02d' % (c, bn); BD = os.path.join(OUT, 'batches', bid); os.makedirs(BD)
            its = [dict(x) for x in P[b:b + 135]]
            for _ in range(15):
                rid, lab = Q[qi % len(Q)]; qi += 1
                its.append(dict(row=rid, stratum='qc_' + lab, family=raw[rid]['family'], split='dev', code=raw[rid]['code'], pragma=pragma_of(T.get(R2F.get(rid), ''))))
            random.Random(SEED + bn).shuffle(its)
            for it in its:
                n_item += 1; it['item'] = 'L%05d' % n_item; it['cls'] = c; it['batch'] = bid
            shutil.copy(os.path.join(D, src, 'DEFINITIONS.md'), os.path.join(BD, 'DEFINITIONS.md'))
            assert ('## %s\n' % c) in open(os.path.join(BD, 'DEFINITIONS.md')).read()
            block = lambda it: '## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (it['item'], c, it['pragma'], V.hide(it['code']))
            for rater, s in (('rater1', 1), ('rater2', 2)):
                order = sorted(its, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
                open(os.path.join(BD, 'items_%s.md' % rater), 'w').write('# Label batch %s — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % (bid, rater)
                                                                       + '\n'.join(block(it) for it in order))
                with open(os.path.join(BD, 'answers_%s.tsv' % rater), 'w') as fo:
                    fo.write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n')
                    for it in order: fo.write('%s\t\t\t\n' % it['item'])
            for it in its:
                keyrows.append('\t'.join((it['item'], it['row'], c, it['stratum'], it['family'], it['split'], bid)))
                items_all.append({k: it[k] for k in ('item', 'row', 'cls', 'stratum', 'family', 'split', 'batch', 'code', 'pragma')})
            man[c]['batches'] += 1
    open(os.path.join(OUT, 'KEY_agent_labels_v1.tsv'), 'w').write('item\trow_id\tclass\tstratum\tfamily\tsplit\tbatch\n' + '\n'.join(keyrows) + '\n')
    with gzip.open(os.path.join(OUT, 'pool_items.jsonl.gz'), 'wt') as fo:
        for it in items_all: fo.write(json.dumps(it) + '\n')
    json.dump(dict(seed=SEED, target=a.target, classes=man, smartscan_skips=dict(why), eval_families=len(evalfam), kit_rows=len(kits)),
              open(os.path.join(OUT, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    main()
