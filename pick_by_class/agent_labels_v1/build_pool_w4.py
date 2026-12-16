"""build_pool_w4.py (2026-12-16) - PREREG_v8 §1: wave 4, non-template TOD labels from the D2 LABEL part.

--enumerate  label-part functions not in wave 3 (protected-set functions dropped, in a `contract`), TOD candidates (TARGET / site /
             v10 TOD finding) with no rules-v12 TOD hit and 4-gram Jaccard < 0.5 to every waves 1-3 TOD training item
             -> out/wave4/cands.jsonl.gz
--score      arm S+D for TOD (A18 recipe, 4 seeds) scores the candidates -> out/wave4/sd_scores.json
--build      150 top S+D + 75 uniform v10-rule-hit + 75 uniform rest (<= 3 per contract), 15 QC per batch, two-rater batches
             -> out/wave4/{batches, KEY_agent_labels_w4.tsv, pool_items_w4.jsonl.gz, MANIFEST.json}
  python3 -I pick_by_class/agent_labels_v1/build_pool_w4.py --enumerate | --score | --build
"""
import os, sys, re, json, gzip, glob, random, hashlib, argparse, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/mutation_v1', HERE, D + '/pick_by_class/human_gold_v1', D + '/pick_by_class/formal_check_mutation_v2', D + '/pick_by_class/rules_v12'):
    sys.path.insert(0, p)
_argv = sys.argv; sys.argv = [sys.argv[0]]
import check_external_pool as C
sys.argv = _argv
import mutate_v1 as M
import validity_kit as V
import build_pool_w3 as W3
import retrain_v7 as R7
import template_rules as TR

SEED = 20261218
OUT = os.path.join(HERE, 'out', 'wave4')
SH = lambda s: {tuple(t[j:j + 4]) for t in [re.findall(r'\w+|[^\s\w]', M.strip_comments(s))] for j in range(max(1, len(t) - 3))}


def train_labels(c):
    O = os.path.join(HERE, 'out'); L = R7.labels(os.path.join(O, 'labels_agent_v1.jsonl.gz'), os.path.join(O, 'pool_items.jsonl.gz'))
    for w, pf in (('wave2', 'pool_items_w2.jsonl.gz'), ('wave3', 'pool_items_w3.jsonl.gz')):
        L += R7.labels(os.path.join(O, w, 'labels_agent_v1.jsonl.gz'), os.path.join(O, w, pf))
    ok = {c, 'TOD_APPROVE'} if c == 'TOD' else {c}
    return [x for x in L if x['cls'] == c and x['sublabel'] in ok]


class NN:
    """max 4-gram Jaccard of a code to a fixed reference set (inverted index)."""
    def __init__(self, codes):
        self.S = [SH(x) for x in codes]; self.ix = collections.defaultdict(list)
        for k, s in enumerate(self.S):
            for g in s: self.ix[g].append(k)

    def max_j(self, code):
        a = SH(code); cnt = collections.Counter(k for g in a for k in self.ix.get(g, ()))
        return max((n / (len(a) + len(self.S[k]) - n) for k, n in cnt.items()), default=0.0)


def enumerate_cands():
    os.makedirs(OUT, exist_ok=True)
    prot = collections.defaultdict(set)
    for l in open(W3.HITS).read().split('\n')[1:]:
        f = l.split('\t')
        if len(f) >= 5 and set(f[4].split(',')) & W3.PROTECTED: prot[(f[0], f[1])].add(f[2])
    seen = set()
    for o in map(json.loads, gzip.open(os.path.join(HERE, 'out', 'wave3', 'pool_items_w3.jsonl.gz'), 'rt')):
        if o['row'].startswith('d2:'): sid, name, ls = o['row'][3:].rsplit(':', 2); seen.add((sid, name, int(ls)))
    RF = {}
    for l in gzip.open(os.path.join(HERE, 'out', 'wave3', 'd2_rules.jsonl.gz'), 'rt'):
        try: o = json.loads(l); RF[o['sha']] = o
        except ValueError: pass
    nn = NN([x['code'] for x in train_labels('TOD')]); why = collections.Counter(); n = 0
    with gzip.open(os.path.join(OUT, 'cands.jsonl.gz'), 'wt') as fo:
        for p in sorted(glob.glob(W3.ROOT + '/**/*', recursive=True)):
            if not (os.path.isfile(p) and (p.endswith('.sol') or p.endswith('contract.json'))): continue
            key = os.path.relpath(os.path.dirname(p), W3.ROOT)
            if key == W3.SEAL_KEY or int(hashlib.sha256((key + str(W3.SEED)).encode()).hexdigest(), 16) % 10 >= 6: continue
            for si, src in enumerate(C.sources_of(p)):
                fid = os.path.basename(p) + '#%d' % si; sid = key + '|' + fid; fs = C.BP.functions(src)
                m = re.search(r'pragma\s+solidity[^;]*;', src); prag = m.group(0) if m else '(no pragma line in the file)'
                o = RF.get(sid)
                for f in fs:
                    if f.get('kind') != 'function' or f['name'] in prot.get((key, fid), ()): continue
                    if (sid, f['name'], f['ls']) in seen: why['in_wave3'] += 1; continue
                    code = C.BP.func_text(src, f)
                    if '{' not in code or len(code) > 6000: continue
                    s = M.strip_comments(code)
                    hit = bool(o and not o['fail'] and any(W3.NORM.get(g['cls'], g['cls']) == 'TOD' and f['ls'] <= g['line'] <= f['le'] for g in o['findings']))
                    if not (hit or W3.TARGET['TOD'].search(s) or W3.site('TOD', code)): continue
                    cn, callers = W3.ctx_of(src, f, fs)
                    if not cn or cn[0] != 'contract': continue
                    if any(TR.CLASS[q] == 'TOD' for q in TR.detect(code)): why['v12_template'] += 1; continue
                    j = nn.max_j(code)
                    if j >= 0.5: why['near_training'] += 1; continue
                    fo.write(json.dumps(dict(key=key, sid=sid, name=f['name'], ls=f['ls'], le=f['le'], code=code, contract=cn[1], callers=callers,
                                             helpers=R7.helpers(src, f, fs), pragma=prag, v10hit=hit, nnj=round(j, 3))) + '\n'); n += 1
    print('non-template TOD candidates', n, dict(why))


def score():
    import numpy as np
    import train_eval_v2 as E2
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    evalrows = set()
    for k in R7.EVAL_KITS:
        p = os.path.join(D, k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): evalrows |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    efam = {raw[r]['family'] for r in evalrows if r in raw}
    rr = [(x['code'], int(x['label'] == 'VULN'), x['family']) for x in train_labels('TOD')
          if x['family'] not in efam and x['row'] not in evalrows and not x['stratum'].startswith('qc_')]          # arm S+D of A18
    cands = [json.loads(l) for l in gzip.open(os.path.join(OUT, 'cands.jsonl.gz'), 'rt')]
    print('S+D TOD rows', len(rr), 'pos', sum(t[1] for t in rr), 'candidates', len(cands), flush=True)
    sc = [E2.unixcoder(rr, [x['code'] for x in cands], [], seed=sd) for sd in R7.SEEDS]
    json.dump(dict(rows=[x['sid'] + ':' + x['name'] + ':%d' % x['ls'] for x in cands], mean=list(map(float, np.mean(sc, axis=0)))),
              open(os.path.join(OUT, 'sd_scores.json'), 'w'))


def build():
    import build_kit as BK
    cands = [json.loads(l) for l in gzip.open(os.path.join(OUT, 'cands.jsonl.gz'), 'rt')]
    S = json.load(open(os.path.join(OUT, 'sd_scores.json'))); sc = dict(zip(S['rows'], S['mean']))
    for x in cands: x['sd'] = sc[x['sid'] + ':' + x['name'] + ':%d' % x['ls']]
    rng = random.Random(SEED); per = collections.Counter(); got, seen = [], set()

    def take(L, n, lab, shuffle=True):
        L = list(L)
        if shuffle: rng.shuffle(L)
        k = 0
        for x in L:
            idk = (x['sid'], x['name'], x['ls'])
            if idk in seen or per[x['key']] >= 3: continue
            seen.add(idk); per[x['key']] += 1; got.append(dict(x, stratum=lab)); k += 1
            if k == n: break
    take(sorted(cands, key=lambda x: (-x['sd'], x['sid'], x['ls'])), 150, 'W4_model_top', shuffle=False)
    take(sorted((x for x in cands if x['v10hit']), key=lambda x: (x['sid'], x['ls'])), 75, 'W4_rule_hit')
    take(sorted((x for x in cands if not x['v10hit']), key=lambda x: (x['sid'], x['ls'])), 75, 'W4_uniform')
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    import build_kit_v7 as K7
    Q = K7.qc_items('TOD', raw, R2F, T); rng.shuffle(Q)
    shutil.rmtree(os.path.join(OUT, 'batches'), ignore_errors=True); rng.shuffle(got)
    keyrows, items_all, n_item, qi = [], [], 0, 0
    for b in range(0, len(got), 135):
        bn = b // 135 + 1; bid = 'TOD_%02d' % bn; BD = os.path.join(OUT, 'batches', bid); os.makedirs(BD)
        its = [dict(x, row='d2:%s:%s:%d' % (x['sid'], x['name'], x['ls']), family='d2:' + x['key'], split='d2_label') for x in got[b:b + 135]]
        for _ in range(15):
            q = Q[qi % len(Q)]; qi += 1; its.append(dict(q, split='dev'))
        random.Random(SEED + 100 + bn).shuffle(its)
        for it in its: n_item += 1; it['item'] = 'Y%05d' % n_item; it['cls'] = 'TOD'; it['batch'] = bid
        open(os.path.join(BD, 'DEFINITIONS.md'), 'w').write('\n'.join(['# Definitions (read before rating)', '',
            'For each item: decide whether THIS function contains a vulnerability of THE CLASS NAMED in its header. Judge from the code shown;',
            'callers and helper functions are shown as context only. If the verdict depends on code that is not shown, answer UNSURE and say',
            'what is missing in the note. Do not look anything up in the project, the dataset or any tool output. Write VULN, SAFE or UNSURE, a',
            'confidence, and an optional short note.', '', '## TOD', BK.DEF['TOD'], '']))

        def block(it):
            cal = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it['callers']); hl = ''.join('\n```solidity\n%s\n```' % V.hide(t) for t in it.get('helpers', []))
            return '## %s · class under question: TOD · contract: %s · file pragma: %s\n```solidity\n%s\n```\n%s\n%s\n' % (
                it['item'], it['contract'], it['pragma'], V.hide(it['code']),
                ('Callers (context, not judged):' + cal) if cal else 'Callers: none in this source.',
                ('Helpers it calls (context, not judged):' + hl) if hl else 'Helpers: none in this source.')
        for rater, s in (('rater1', 1), ('rater2', 2)):
            order = sorted(its, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
            open(os.path.join(BD, 'items_%s.md' % rater), 'w').write('# Label batch %s — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % (bid, rater)
                                                                   + '\n'.join(block(it) for it in order))
            open(os.path.join(BD, 'answers_%s.tsv' % rater), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % it['item'] for it in order))
        for it in its:
            keyrows.append('\t'.join((it['item'], it['row'], 'TOD', it['stratum'], it['family'], it['split'], bid)))
            items_all.append({k: it.get(k) for k in ('item', 'row', 'cls', 'stratum', 'family', 'split', 'batch', 'code', 'pragma', 'contract', 'callers', 'helpers')})
    open(os.path.join(OUT, 'KEY_agent_labels_w4.tsv'), 'w').write('item\trow_id\tclass\tstratum\tfamily\tsplit\tbatch\n' + '\n'.join(keyrows) + '\n')
    with gzip.open(os.path.join(OUT, 'pool_items_w4.jsonl.gz'), 'wt') as fo:
        for it in items_all: fo.write(json.dumps(it) + '\n')
    man = dict(seed=SEED, candidates=len(cands), candidates_v10hit=sum(x['v10hit'] for x in cands), picked=dict(collections.Counter(x['stratum'] for x in got)),
               top150_min_score=round(min(x['sd'] for x in got if x['stratum'] == 'W4_model_top'), 4), items=n_item)
    json.dump(man, open(os.path.join(OUT, 'MANIFEST.json'), 'w'), indent=1); print(json.dumps(man, indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--enumerate', action='store_true'); g.add_argument('--score', action='store_true'); g.add_argument('--build', action='store_true')
    a = ap.parse_args()
    enumerate_cands() if a.enumerate else score() if a.score else build()
