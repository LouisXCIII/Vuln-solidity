"""build_kit_v7.py (2026-12-16) - PREREG_agent_labels_v1 A18 §3 + A19: the v7 modern-era evaluation kit from the D2 EVAL RESERVE.

Per decision class (UnusedReturn, TOD): population = reserve candidates (targeted / site / public non-view) or v10 class finding, minus
functions whose normalised code equals a training-label item of the class; S1 = union of each arm's top-20 (<= 3 per contract),
S2 = 40 uniform rule-hit, S3 = 60 uniform rest; IPW weights in the KEY; 15 QC items per class. Items show the contract name, callers
and same-contract helper bodies. Kit (local, D2 sources) in out/v7/kit/, KEY-free rater copies in mutation_v1/out/ratekits/v7_rater{1,2}/.
  python3 -I pick_by_class/agent_labels_v1/build_kit_v7.py [--rule-workers 12]
"""
import os, sys, re, json, gzip, glob, random, hashlib, argparse, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/mutation_v1', HERE, D + '/pick_by_class/human_gold_v1', D + '/pick_by_class/formal_check_mutation_v2'): sys.path.insert(0, p)
_argv = sys.argv; sys.argv = [sys.argv[0]]
import check_external_pool as C
sys.argv = _argv
import mutate_v1 as M
import validity_kit as V
import build_pool_w3 as W3
import retrain_v7 as R7

SEED = 20261217
CLASSES = ('UnusedReturn', 'TOD')
ARMS = ('S', 'S+D', 'D')
V7 = os.path.join(HERE, 'out', 'v7'); KIT = os.path.join(V7, 'kit'); RK = os.path.join(D, 'pick_by_class/mutation_v1/out/ratekits')
A11 = {'UnusedReturn': ' Also VULNERABLE (A11): the dropped bool of a raw ERC20 transfer/transferFrom even when the token is fixed by the '
                       'protocol or the path is admin-only; an unchecked send/call even when it is the last statement of the function.'}
NORMWS = lambda s: hashlib.md5(re.sub(r'\s+', '', M.strip_comments(s)).encode()).hexdigest()


def reserve_rules(sids, workers):
    cache = os.path.join(V7, 'd2_rules_reserve.jsonl.gz'); RF = {}
    if os.path.exists(cache):
        try:
            for l in gzip.open(cache, 'rt'): o = json.loads(l); RF[o['sha']] = o
        except EOFError: pass
    need = sorted(s for s in sids if s not in RF)
    if need:
        src = {}
        for p in sorted(glob.glob(W3.ROOT + '/**/*', recursive=True)):
            if not (os.path.isfile(p) and (p.endswith('.sol') or p.endswith('contract.json'))): continue
            key = os.path.relpath(os.path.dirname(p), W3.ROOT)
            for si, s in enumerate(C.sources_of(p)):
                sid = key + '|' + os.path.basename(p) + '#%d' % si
                if sid in sids and sid not in RF: src[sid] = s
        import multiprocessing as mp
        sys.path.insert(0, D + '/pick_by_class/rules_v10'); import measure_rules as MR
        with mp.Pool(workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, os.path.join(V7, '_rwork')), maxtasksperchild=40) as pool_, gzip.open(cache, 'at') as fo:
            for n, o in enumerate(pool_.imap_unordered(MR.job, [(s, src[s], 0) for s in need if s in src], chunksize=2)):
                RF[o['sha']] = o; fo.write(json.dumps(o) + '\n')
                if n % 500 == 0: print('rules', n, '/', len(need), flush=True)
    return RF


def train_hashes(c):
    O = os.path.join(HERE, 'out'); L = R7.labels(os.path.join(O, 'labels_agent_v1.jsonl.gz'), os.path.join(O, 'pool_items.jsonl.gz'))
    for w, pf in (('wave2', 'pool_items_w2.jsonl.gz'), ('wave3', 'pool_items_w3.jsonl.gz')):
        L += R7.labels(os.path.join(O, w, 'labels_agent_v1.jsonl.gz'), os.path.join(O, w, pf))
    return {NORMWS(x['code']) for x in L if x['cls'] == c}


def qc_items(c, raw, R2F, T):
    K4 = os.path.join(D, '../agent_gold_v1_480')
    K = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(K4, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    A = [{l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(os.path.join(K4, 'answers_rater%d.tsv' % i)).read().split('\n')[1:] if l} for i in (1, 2)]
    out = []
    for it, k in sorted(K.items()):
        if not (k[2] == c and k[4] == 'dev' and A[0].get(it) == A[1].get(it) and A[0].get(it) in ('VULN', 'SAFE') and k[1] in raw and len(raw[k[1]].get('code') or '') <= 6000): continue
        r = raw[k[1]]; src = T.get(R2F.get(k[1]), '') or ''; cn, callers, hl = None, [], []
        if src and r.get('ls'):
            fs = C.BP.functions(src); f = next((g for g in fs if g.get('kind') == 'function' and g['ls'] == int(r['ls'])), None)
            if f: cn, callers = W3.ctx_of(src, f, fs); hl = R7.helpers(src, f, fs)
        m = re.search(r'pragma\s+solidity[^;]*;', src)
        out.append(dict(row=k[1], family=r['family'], code=r['code'], contract=cn[1] if cn else '(unknown)', callers=callers, helpers=hl,
                        pragma=m.group(0) if m else '(no pragma line in the file)', stratum='qc_' + A[0][it], weight=0.0))
    return out


def main():
    import build_kit as BK
    ap = argparse.ArgumentParser(); ap.add_argument('--rule-workers', type=int, default=12); a = ap.parse_args()
    res = [json.loads(l) for l in gzip.open(os.path.join(V7, 'reserve_fns.jsonl.gz'), 'rt')]
    RF = reserve_rules({x['sid'] for x in res}, a.rule_workers)
    fails = sum(1 for o in RF.values() if o['fail']); print('reserve sources', len(RF), 'analyzer failures', fails, flush=True)
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    rng = random.Random(SEED); items, man = [], {}
    for c in CLASSES:
        AR = json.load(gzip.open(os.path.join(V7, 'arms_%s.json.gz' % c), 'rt'))['arms']
        th = train_hashes(c); pop, hit, dropped = [], set(), 0
        for i, x in enumerate(res):
            o = RF.get(x['sid']); fnd = [f for f in (o['findings'] if o and not o['fail'] else []) if W3.NORM.get(f['cls'], f['cls']) == c and x['ls'] <= f['line'] <= x['le']]
            s = M.strip_comments(x['code']); cand = bool(fnd) or bool(W3.TARGET[c].search(s)) or bool(W3.site(c, x['code'])) or x['pub']
            if not cand: continue
            if NORMWS(x['code']) in th: dropped += 1; continue
            pop.append(i); x['_pids'] = sorted({f['pid'] for f in fnd})
            if fnd: hit.add(i)
        popset = set(pop); s1 = []
        for arm in ARMS:
            sc = AR[arm]['reserve_scores']; per = collections.Counter(res[i]['key'] for i in s1); k = 0
            for i in sorted(pop, key=lambda i: (-sc[i], i)):
                if per[res[i]['key']] >= 3: continue
                per[res[i]['key']] += 1; k += 1
                if i not in s1: s1.append(i)
                if k == 20: break

        def take(pool, n):
            pool = sorted(pool); rng.shuffle(pool); per, got = collections.Counter(), []
            for i in pool:
                if per[res[i]['key']] >= 3: continue
                per[res[i]['key']] += 1; got.append(i)
                if len(got) == n: break
            return got
        p2 = hit - set(s1); s2 = take(p2, 40); p3 = popset - set(s1) - hit; s3 = take(p3, 60)
        w = {'S1_union_top20': 1.0, 'S2_rule_hit': len(p2) / max(1, len(s2)), 'S3_random': len(p3) / max(1, len(s3))}
        for st, L in (('S1_union_top20', s1), ('S2_rule_hit', s2), ('S3_random', s3)):
            for i in L:
                x = res[i]; items.append(dict(row='d2r:%s:%s:%d' % (x['sid'], x['name'], x['ls']), ridx=i, cls=c, stratum=st, weight=w[st], family='d2:' + x['key'],
                                              code=x['code'], contract=x['contract'], callers=x['callers'], helpers=x['helpers'], pragma=x['pragma'],
                                              pids=','.join(x['_pids']), arms={arm: round(AR[arm]['reserve_scores'][i], 5) for arm in ARMS}))
        q = qc_items(c, raw, R2F, T); rng.shuffle(q); items += [dict(it, cls=c, ridx=-1, pids='', arms={}) for it in q[:15]]
        man[c] = dict(population=len(pop), dropped_train_identical=dropped, rule_hit=len(hit), S1=len(s1), S2=len(s2), S2_pool=len(p2),
                      S3=len(s3), S3_pool=len(p3), qc=min(15, len(q)), weights=w)
    rng.shuffle(items)
    for n, it in enumerate(items, 1): it['item'] = 'V%04d' % n
    shutil.rmtree(KIT, ignore_errors=True); os.makedirs(KIT)
    open(os.path.join(KIT, 'DEFINITIONS.md'), 'w').write('\n'.join(['# Definitions (read before rating)', '',
        'For each item: decide whether THIS function contains a vulnerability of THE CLASS NAMED in its header. Judge from the code shown;',
        'callers and helper functions are shown as context only. If the verdict depends on code that is not shown, answer UNSURE and say',
        'what is missing in the note. Do not look anything up in the project, the dataset or any tool output. Write VULN, SAFE or UNSURE, a',
        'confidence, and an optional short note.', ''] + sum((['## ' + c, BK.DEF[c] + A11.get(c, ''), ''] for c in CLASSES), [])))
    for c in CLASSES: assert ('## %s\n' % c) in open(os.path.join(KIT, 'DEFINITIONS.md')).read()

    def block(it):
        cal = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it['callers']); hl = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it['helpers'])
        return '## %s · class under question: %s · contract: %s · file pragma: %s\n```solidity\n%s\n```\n%s\n%s\n' % (
            it['item'], it['cls'], it['contract'], it['pragma'], V.hide(it['code']),
            ('Callers (context, not judged):' + cal) if cal else 'Callers: none in this source.',
            ('Helpers it calls (context, not judged):' + hl) if hl else 'Helpers: none in this source.')
    for rater, s in (('rater1', 1), ('rater2', 2)):
        order = sorted(items, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
        open(os.path.join(KIT, 'items_%s.md' % rater), 'w').write('# Evaluation kit v7 — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % rater
                                                                + '\n'.join(block(it) for it in order))
        open(os.path.join(KIT, 'answers_%s.tsv' % rater), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % it['item'] for it in order))
        TD = os.path.join(RK, 'v7_' + rater); shutil.rmtree(TD, ignore_errors=True); os.makedirs(TD)
        for f in ('DEFINITIONS.md', 'items_%s.md' % rater, 'answers_%s.tsv' % rater): shutil.copy(os.path.join(KIT, f), os.path.join(TD, f.replace('_' + rater, '')))
    with open(os.path.join(KIT, 'KEY_local_do_not_share.tsv'), 'w') as fo:
        fo.write('item\trow_id\tclass\tstratum\tfamily\tweight\tpids\t' + '\t'.join('arm_' + a_ for a_ in ARMS) + '\n')
        for it in items: fo.write('%s\t%s\t%s\t%s\t%s\t%.4f\t%s\t%s\n' % (it['item'], it['row'], it['cls'], it['stratum'], it['family'], it['weight'], it['pids'],
                                                                       '\t'.join(str(it['arms'].get(a_, '')) for a_ in ARMS)))
    json.dump(dict(seed=SEED, n=len(items), classes=man, reserve_functions=len(res), analyzer_failures=fails), open(os.path.join(KIT, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    main()
