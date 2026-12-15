"""validity_kit.py (2026-12-15) - PREREG_mutation_v1 §4.3 label-validity kit and its scorer.

Kit per class: 40 mutants (uniform, seed 20261215) + 40 decoys: 20 hosts of OTHER kept mutants shown unmutated (a rater never sees both
sides of one pair) and 20 natural non-gold rows of the class (10 positives, 10 neg_fix). Shuffled; raters see the same header for
every item (class, file pragma, code with hint comments blanked, as build_kit.py). Local only (gitignored): KEY, items, answers.
  python3 -I pick_by_class/mutation_v1/validity_kit.py --cls UnusedReturn            # build out/validity_<cls>/
  python3 -I pick_by_class/mutation_v1/validity_kit.py --cls UnusedReturn --score    # gate: mutants agreed VULN >= 0.90 and LCB >= 0.80
"""
import os, sys, re, json, gzip, random, hashlib, argparse, shutil, collections
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mutate_v1 as M

SEED = 20261215


def wilson_lcb(k, n, z=1.645):
    if n == 0: return 0.0
    p = k / n; d = 1 + z * z / n
    return (p + z * z / (2 * n) - z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5) / d


def ac1(pairs):
    cats = ['VULN', 'SAFE']; n = len(pairs)
    if not n: return None
    po = sum(a == b for a, b in pairs) / n
    pi = {c: (sum(a == c for a, _ in pairs) + sum(b == c for _, b in pairs)) / (2 * n) for c in cats}
    pe = sum(p * (1 - p) for p in pi.values()) / (len(cats) - 1)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def hide(code):
    code = re.sub(r'//[^\n]*(?:vuln|bug|attack|exploit|fix|@audit|overflow|underflow|reentr|front.?run|gameable|hack|unchecked|return value)[^\n]*', '//', code, flags=re.I)
    code = re.sub(r'/\*.*?\*/', '/* */', code, flags=re.S)
    return re.sub(r'\n[ \t]+\n', '\n\n', code)


def build(c, H, ver='v1'):
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    nm, nh, nn = (40, 20, 10) if ver == 'v1' else (60, 30, 15)       # v2/v3: PREREG_mutation_v2 §2 / v3 §3
    mf = {'v1': 'mutants.jsonl.gz', 'v2': 'mutants_v2.jsonl.gz', 'v3': 'mutants_v3.jsonl.gz'}[ver]
    mut = [x for x in map(json.loads, gzip.open(os.path.join(HERE, 'out', mf), 'rt')) if x['cls'] == c]
    rng = random.Random(SEED); mut.sort(key=lambda x: x['id']); rng.shuffle(mut)
    sample = mut[:nm]; rest = mut[nm:]; seen_hosts = {x['host'] for x in sample}
    hosts = [x for x in rest if x['host'] not in seen_hosts][:nh]
    if ver != 'v1':                                                   # earlier kit rows are spent
        for d in os.listdir(os.path.join(HERE, 'out')):
            if d == os.path.basename(H): continue                    # a rebuild must not exclude its own rows
            k1 = os.path.join(HERE, 'out', d, 'KEY_local_do_not_share.tsv')
            if os.path.exists(k1): gold = gold | {l.split('\t')[1] for l in open(k1).read().split('\n')[1:] if l}
    if ver == 'v3' and len(hosts) < nh:                               # v3 A1: fill the host shortfall with rule-silent OtherLogic
        cmap = M.TL.rule_class_map('v10_pc15'); used = {x['host'] for x in mut}
        ol = sorted(r for r, x in raw.items() if x['cls'] == 'OtherLogic' and r not in gold and r not in used and x.get('code') and len(x['code']) <= 6000
                    and feats.get(r) and feats[r]['ok'] and not any(cmap.get(q) == c for q in feats[r]['feats']))
        rng.shuffle(ol); fill = ol[:nh - len(hosts)]
    else:
        fill = []
    nat = collections.defaultdict(list)
    for rid, r in sorted(raw.items()):
        f = feats.get(rid)
        if rid in gold or not f or not f['ok'] or not r.get('code') or M.FE.NORM.get(r['cls'], r['cls']) != c: continue
        if ver != 'v1' and len(r['code']) > 6000: continue                  # v2: never truncate an item
        nat['natural_pos' if r['role'] == 'pos' else 'natural_negfix' if r['role'] in ('neg_after_fix', 'neg_verified') else 'x'].append(rid)
    for k in nat: rng.shuffle(nat[k])

    def pragma(fsha):
        txt = T.get(fsha, '') or (open(os.path.join(M.D, 'external_benchmarks/smartscan/full/SmartScan-Dataset-main/evaluation-dataset', fsha[3:]), errors='replace').read() if fsha and fsha.startswith('ss:') else '')
        m = re.search(r'pragma\s+solidity[^;]*;', txt)
        return m.group(0) if m else '(no pragma line in the file)'
    items = [dict(src=x['id'], row=x['host'], stratum='mutant:' + x['op'], split=x['split'], code=x['code'], pragma=pragma(x['file'])) for x in sample]
    items += [dict(src=x['host'], row=x['host'], stratum='decoy_host', split=x['split'], code=x.get('host_code') or raw[x['host']]['code'], pragma=pragma(x['file'])) for x in hosts]
    items += [dict(src=r, row=r, stratum='decoy_otherlogic', split=feats[r]['split'], code=raw[r]['code'], pragma=pragma(R2F.get(r))) for r in fill]
    for k in ('natural_pos', 'natural_negfix'):
        items += [dict(src=rid, row=rid, stratum='decoy_' + k, split=feats[rid]['split'], code=raw[rid]['code'], pragma=pragma(R2F.get(rid))) for rid in nat[k][:nn]]
    rng.shuffle(items)
    for i, it in enumerate(items, 1): it['item'] = 'V%04d' % i
    os.makedirs(H, exist_ok=True)
    # 2026-12-15 (v3 A2): the definitions file must contain the kit's class (v3 TOD kit shipped without it)
    src = next((q for q in ('pick_by_class/human_gold_v3', 'pick_by_class/human_gold_v1', 'pick_by_class/human_gold_v4')
                if ('## %s\n' % c) in open(os.path.join(M.D, q, 'DEFINITIONS.md')).read()), None)
    assert src, 'no DEFINITIONS.md with a section for ' + c
    shutil.copy(os.path.join(M.D, src, 'DEFINITIONS.md'), os.path.join(H, 'DEFINITIONS.md'))
    assert ('## %s\n' % c) in open(os.path.join(H, 'DEFINITIONS.md')).read()
    block = lambda it: '## %s · class under question: %s · file pragma: %s\n```solidity\n%s\n```\n' % (it['item'], c, it['pragma'], hide(it['code'])[:6000])
    for rater, s in (('rater1', 1), ('rater2', 2)):
        order = sorted(items, key=lambda it: hashlib.md5(('%d%s' % (s, it['item'])).encode()).hexdigest())
        open(os.path.join(H, 'items_%s.md' % rater), 'w').write('# Gold kit — %s\nRead DEFINITIONS.md first. Judge each function only for the class named in its header.\n\n' % rater
                                                              + '\n'.join(block(it) for it in order))
        with open(os.path.join(H, 'answers_%s.tsv' % rater), 'w') as fo:
            fo.write('item\tverdict(VULN/SAFE/UNSURE)\tconfidence(high/medium/low)\tnote\n')
            for it in order: fo.write('%s\t\t\t\n' % it['item'])
    with open(os.path.join(H, 'KEY_local_do_not_share.tsv'), 'w') as fo:
        fo.write('item\trow_id\tclass\tstratum\tsplit\tsrc\n')
        for it in items: fo.write('%s\t%s\t%s\t%s\t%s\t%s\n' % (it['item'], it['row'], c, it['stratum'], it['split'], it['src']))
    json.dump(dict(cls=c, seed=SEED, n=len(items), strata=collections.Counter(it['stratum'].split(':')[0] for it in items),
                   ops=collections.Counter(it['stratum'] for it in items if it['stratum'].startswith('mutant'))), open(os.path.join(H, 'MANIFEST.json'), 'w'), indent=1)
    print(len(items), 'items ->', H)


def score(c, H):
    key = {l.split('\t')[0]: l.split('\t') for l in open(os.path.join(H, 'KEY_local_do_not_share.tsv')).read().split('\n')[1:] if l}
    ans = []
    for r in ('rater1', 'rater2'):
        ans.append({l.split('\t')[0]: (l.split('\t') + ['', ''])[1].strip().upper() for l in open(os.path.join(H, 'answers_%s.tsv' % r)).read().split('\n')[1:] if l})
    pairs = [(ans[0].get(i, ''), ans[1].get(i, '')) for i in key]
    both = [(a, b) for a, b in pairs if a in ('VULN', 'SAFE') and b in ('VULN', 'SAFE')]
    R = dict(n=len(key), answered=sum(1 for a, b in pairs if a and b), ac1=round(ac1(both), 3) if both else None,
             agreement=round(sum(a == b for a, b in both) / len(both), 3) if both else None)
    st = collections.defaultdict(collections.Counter)
    for i, k in key.items():
        a, b = ans[0].get(i, ''), ans[1].get(i, ''); s = k[3].split(':')[0]
        g = a if a == b and a in ('VULN', 'SAFE') else 'NOAGREE'
        st[s][g] += 1
        if s == 'mutant': st[k[3]][g] += 1
    for s, k in st.items():
        n = sum(k.values()); R[s] = dict(k, n=n, vuln_rate=round(k['VULN'] / n, 3) if n else None)
    m = st['mutant']; n = sum(m.values())
    dec = sum(st[s]['VULN'] for s in st if s.startswith('decoy')); dn = sum(sum(st[s].values()) for s in st if s.startswith('decoy'))
    R['gate'] = dict(mutant_vuln=m['VULN'], mutant_n=n, point=round(m['VULN'] / n, 3) if n else None, lcb=round(wilson_lcb(m['VULN'], n), 3),
                     decoy_vuln_rate=round(dec / dn, 3) if dn else None)
    R['gate']['PASS'] = bool(n and m['VULN'] / n >= 0.90 and wilson_lcb(m['VULN'], n) >= 0.80 and (R['ac1'] or 0) >= 0.4
                             and dn and dec / dn < m['VULN'] / n)
    json.dump(R, open(os.path.join(H, 'score.json'), 'w'), indent=1); print(json.dumps(R, indent=1))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--cls', default='UnusedReturn'); ap.add_argument('--score', action='store_true')
    ap.add_argument('--ver', default='v1'); a = ap.parse_args()
    H = os.path.join(HERE, 'out', 'validity_%s' % a.cls + ('' if a.ver == 'v1' else '_' + a.ver))
    score(a.cls, H) if a.score else build(a.cls, H, a.ver)
