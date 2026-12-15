"""sonnet_qc.py (2026-12-15) - PREREG_agent_labels_v1 A5: QC kit for the third rater (Sonnet 5.5) and its score.

Build: every distinct QC item of each wave-1 class (the 480-dev agreed items seeded into the batches), KEY-free, into
pick_by_class/mutation_v1/out/ratekits/sonnet_qc_<cls>/ (same item format and DEFINITIONS as the batches); KEY in out/sonnet_qc_KEY.tsv.
Score: Sonnet QC agreement per class (UNSURE = wrong); >= 0.85 -> its tie-break votes count for that class (A5).
  python3 -I pick_by_class/agent_labels_v1/sonnet_qc.py            # build
  python3 -I pick_by_class/agent_labels_v1/sonnet_qc.py --score    # score + write out/sonnet_qc.json
"""
import os, sys, json, gzip, hashlib, shutil, argparse, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/mutation_v1')
import validity_kit as V

OUT = os.path.join(HERE, 'out'); RK = os.path.join(D, 'pick_by_class/mutation_v1/out/ratekits')
KEYF, POOLF = 'KEY_agent_labels_v1.tsv', 'pool_items.jsonl.gz'


def build():
    key = [l.split('\t') for l in open(os.path.join(OUT, KEYF)).read().split('\n')[1:] if l]
    code = {o['item']: o for o in map(json.loads, gzip.open(os.path.join(OUT, POOLF), 'rt'))}
    seen, items = set(), collections.defaultdict(list)
    for k in key:
        if k[3].startswith('qc_') and (k[1], k[2]) not in seen:
            seen.add((k[1], k[2])); items[k[2]].append(dict(row=k[1], gold=k[3][3:], batch=k[6], code=code[k[0]]['code'], pragma=code[k[0]]['pragma']))
    rows = []
    for c, its in items.items():
        for n, it in enumerate(sorted(its, key=lambda x: x['row']), 1): it['item'] = 'Q%s%03d' % (c[:2].upper(), n)
        TD = os.path.join(RK, 'sonnet_qc_' + c); shutil.rmtree(TD, ignore_errors=True); os.makedirs(TD)
        shutil.copy(os.path.join(OUT, 'batches', its[0]['batch'], 'DEFINITIONS.md'), os.path.join(TD, 'DEFINITIONS.md'))
        assert ('## %s\n' % c) in open(os.path.join(TD, 'DEFINITIONS.md')).read()
        order = sorted(its, key=lambda x: hashlib.md5(('q' + x['item']).encode()).hexdigest())
        open(os.path.join(TD, 'items.md'), 'w').write('# QC kit — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % c +
                                                     '\n'.join('## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (x['item'], c, x['pragma'], V.hide(x['code'])) for x in order))
        open(os.path.join(TD, 'answers.tsv'), 'w').write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n' + ''.join('%s\t\t\t\n' % x['item'] for x in order))
        rows += ['%s\t%s\t%s\t%s' % (x['item'], x['row'], c, x['gold']) for x in its]
        print(c, len(its), 'items ->', TD)
    open(os.path.join(OUT, 'sonnet_qc_KEY.tsv'), 'w').write('item\trow_id\tclass\tgold\n' + '\n'.join(rows) + '\n')


def score():
    key = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(OUT, 'sonnet_qc_KEY.tsv')).read().split('\n')[1:] if l}
    R = {}
    for c in sorted({k[2] for k in key.values()}):
        p = os.path.join(RK, 'sonnet_qc_' + c, 'answers.tsv')
        A = {l.split('\t')[0]: (l.split('\t') + [''])[1].strip().upper() for l in open(p).read().split('\n')[1:] if l}
        its = [i for i, k in key.items() if k[2] == c]
        if not all(A.get(i) for i in its): R[c] = 'incomplete'; continue
        ok = sum(A[i] == key[i][3] for i in its)
        R[c] = dict(n=len(its), agree=ok, rate=round(ok / len(its), 3), pass_=ok / len(its) >= 0.85,
                    on_gold_vuln='%d/%d' % (sum(A[i] == 'VULN' for i in its if key[i][3] == 'VULN'), sum(key[i][3] == 'VULN' for i in its)),
                    on_gold_safe='%d/%d' % (sum(A[i] == 'SAFE' for i in its if key[i][3] == 'SAFE'), sum(key[i][3] == 'SAFE' for i in its)))
    json.dump(R, open(os.path.join(OUT, 'sonnet_qc.json'), 'w'), indent=1); print(json.dumps(R, indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--score', action='store_true'); ap.add_argument('--wave', default='1'); a = ap.parse_args()
    if a.wave == '2': OUT = os.path.join(HERE, 'out', 'wave2'); KEYF, POOLF = 'KEY_agent_labels_w2.tsv', 'pool_items_w2.jsonl.gz'
    score() if a.score else build()
