"""build_kit_v8.py (2026-12-16) - PREREG_v8 §3: the fresh v8 evaluation kit from the D2 EVAL RESERVE (v7 items removed).

Per class (UnusedReturn, TOD): population = reserve candidates or a v10 / v12 class hit, minus functions whose normalised code equals a
training-label item of the class (waves 1-4), minus every v7 item. S1 = union of each model arm's top-20 (UR: S+D; TOD: S+D, S+D+W4),
S2 = 40 uniform from (v10 ∪ v12 hit) - S1, S3 = 60 uniform rest; <= 3 per contract per stratum; IPW weights; 15 QC per class; template
flag (v12 hit or 4-gram Jaccard >= 0.5 to a training item of the class). Kit in out/v8/kit/, rater copies ratekits/v8_rater{1,2}/.
  python3 -I pick_by_class/agent_labels_v1/build_kit_v8.py
"""
import os, sys, re, json, gzip, random, hashlib, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/mutation_v1', HERE, D + '/pick_by_class/human_gold_v1', D + '/pick_by_class/rules_v12'): sys.path.insert(0, p)
import build_kit_v7 as K7
import build_pool_w4 as W4
import retrain_v7 as R7
import template_rules as TR
import mutate_v1 as M
import validity_kit as V
W3 = K7.W3

SEED = 20261219
CLASSES = ('UnusedReturn', 'TOD')
V8 = os.path.join(HERE, 'out', 'v8'); KIT = os.path.join(V8, 'kit')


def labels_all(c):
    L = W4.train_labels(c)
    if c == 'TOD' and os.path.exists(os.path.join(W4.OUT, 'labels_agent_v1.jsonl.gz')):
        L += [x for x in R7.labels(os.path.join(W4.OUT, 'labels_agent_v1.jsonl.gz'), os.path.join(W4.OUT, 'pool_items_w4.jsonl.gz')) if x['cls'] == 'TOD']
    return L


def main():
    import build_kit as BK
    res = [json.loads(l) for l in gzip.open(os.path.join(K7.V7, 'reserve_fns.jsonl.gz'), 'rt')]
    RF = K7.reserve_rules({x['sid'] for x in res}, 12)
    v7rows = {l.split('\t')[1] for l in open(os.path.join(K7.KIT, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    rng = random.Random(SEED); items, man = [], {}
    for c in CLASSES:
        arms = {'S+D': json.load(gzip.open(os.path.join(K7.V7, 'arms_%s.json.gz' % c), 'rt'))['arms']['S+D']['reserve_scores']}
        if c == 'TOD': arms['S+D+W4'] = json.load(gzip.open(os.path.join(V8, 'arms_TOD_w4.json.gz'), 'rt'))['reserve_scores']
        L = labels_all(c); th = {K7.NORMWS(x['code']) for x in L}; nn = W4.NN([x['code'] for x in L])
        pop, hit, drop = [], set(), collections.Counter()
        for i, x in enumerate(res):
            row = 'd2r:%s:%s:%d' % (x['sid'], x['name'], x['ls'])
            if row in v7rows: drop['v7_item'] += 1; continue
            o = RF.get(x['sid']); f10 = sorted({f['pid'] for f in (o['findings'] if o and not o['fail'] else [])
                                                if W3.NORM.get(f['cls'], f['cls']) == c and x['ls'] <= f['line'] <= x['le']})
            f12 = [p for p in TR.detect(x['code']) if TR.CLASS[p] == c]
            s = M.strip_comments(x['code'])
            if not (f10 or f12 or W3.TARGET[c].search(s) or W3.site(c, x['code']) or x['pub']): continue
            if K7.NORMWS(x['code']) in th: drop['train_identical'] += 1; continue
            x['_row'], x['_p10'], x['_p12'] = row, f10, f12; pop.append(i)
            if f10 or f12: hit.add(i)
        s1 = []
        for arm, sc in arms.items():
            per = collections.Counter(res[i]['key'] for i in s1); k = 0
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
        p2 = hit - set(s1); s2 = take(p2, 40); p3 = set(pop) - set(s1) - hit; s3 = take(p3, 60)
        w = {'S1_union_top20': 1.0, 'S2_rule_hit': len(p2) / max(1, len(s2)), 'S3_random': len(p3) / max(1, len(s3))}
        for st, LL in (('S1_union_top20', s1), ('S2_rule_hit', s2), ('S3_random', s3)):
            for i in LL:
                x = res[i]; tpl = bool(x['_p12']) or nn.max_j(x['code']) >= 0.5
                items.append(dict(row=x['_row'], cls=c, stratum=st, weight=w[st], family='d2:' + x['key'], code=x['code'], contract=x['contract'],
                                  callers=x['callers'], helpers=x['helpers'], pragma=x['pragma'], p10=','.join(x['_p10']), p12=','.join(x['_p12']),
                                  template=int(tpl), arms={a: round(sc[i], 5) for a, sc in arms.items()}))
        q = K7.qc_items(c, raw, R2F, T); rng.shuffle(q); items += [dict(it, cls=c, p10='', p12='', template='', arms={}) for it in q[:15]]
        man[c] = dict(population=len(pop), dropped=dict(drop), rule_hit=len(hit), S1=len(s1), S2=len(s2), S2_pool=len(p2), S3=len(s3), S3_pool=len(p3),
                      weights=w, template_items=sum(1 for it in items if it['cls'] == c and it['template'] == 1))
    rng.shuffle(items)
    for n, it in enumerate(items, 1): it['item'] = 'W%04d' % n
    shutil.rmtree(KIT, ignore_errors=True); os.makedirs(KIT)
    open(os.path.join(KIT, 'DEFINITIONS.md'), 'w').write(open(os.path.join(K7.KIT, 'DEFINITIONS.md')).read())    # same text as v7
    for c in CLASSES: assert ('## %s\n' % c) in open(os.path.join(KIT, 'DEFINITIONS.md')).read()

    def block(it):
        cal = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it['callers']); hl = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it['helpers'])
        return '## %s · class under question: %s · contract: %s · file pragma: %s\n```solidity\n%s\n```\n%s\n%s\n' % (
            it['item'], it['cls'], it['contract'], it['pragma'], V.hide(it['code']),
            ('Callers (context, not judged):' + cal) if cal else 'Callers: none in this source.',
            ('Helpers it calls (context, not judged):' + hl) if hl else 'Helpers: none in this source.')
    for rater, s in (('rater1', 1), ('rater2', 2)):
        order = sorted(items, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
        open(os.path.join(KIT, 'items_%s.md' % rater), 'w').write('# Evaluation kit v8 — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % rater
                                                                + '\n'.join(block(it) for it in order))
        open(os.path.join(KIT, 'answers_%s.tsv' % rater), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % it['item'] for it in order))
        TD = os.path.join(K7.RK, 'v8_' + rater); shutil.rmtree(TD, ignore_errors=True); os.makedirs(TD)
        for f in ('DEFINITIONS.md', 'items_%s.md' % rater, 'answers_%s.tsv' % rater): shutil.copy(os.path.join(KIT, f), os.path.join(TD, f.replace('_' + rater, '')))
    AR = ('S+D', 'S+D+W4')
    with open(os.path.join(KIT, 'KEY_local_do_not_share.tsv'), 'w') as fo:
        fo.write('item\trow_id\tclass\tstratum\tfamily\tweight\tpids10\tpids12\ttemplate\t' + '\t'.join('arm_' + a for a in AR) + '\n')
        for it in items: fo.write('%s\t%s\t%s\t%s\t%s\t%.4f\t%s\t%s\t%s\t%s\n' % (it['item'], it['row'], it['cls'], it['stratum'], it['family'], it['weight'], it['p10'], it['p12'],
                                                                                 it['template'], '\t'.join(str(it['arms'].get(a, '')) for a in AR)))
    json.dump(dict(seed=SEED, n=len(items), classes=man), open(os.path.join(KIT, 'MANIFEST.json'), 'w'), indent=1)
    print(json.dumps(man, indent=1))


if __name__ == '__main__':
    main()
