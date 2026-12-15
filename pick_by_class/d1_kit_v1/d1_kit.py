import json, os, re, random, collections, math
S = '/home/user/datasets_ext/fiesta_sample/'; OUT = '/home/user/datasets_ext/d1_pilot/'
pool = json.load(open(OUT + 'pool.json'))
src_cache = {}
def src_of(p):
    k = (p['bytecode_hash'], p['path'])
    if k not in src_cache:
        d = S + p['bytecode_hash'] + '/'
        if os.path.exists(d + 'contract.json'):
            src_cache[k] = json.load(open(d + 'contract.json'))['sources'][p['path']].get('content') or ''
        else:
            src_cache[k] = open(d + 'main.sol', encoding='utf-8', errors='replace').read()
    return src_cache[k]
ARITH = re.compile(r'([A-Za-z_]\w*)\s*(\+|-|\*)\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*(\+=|-=|\*=)')
for p in pool:
    code = '\n'.join(src_of(p).split('\n')[p['ls'] - 1:p['le']])
    pre08 = bool(re.match(r'v0\.[4-7]\.', p.get('compiler') or ''))
    unchecked = 'unchecked' in code
    params = set(re.findall(r'\b([A-Za-z_]\w*)\s*[,)]', code.split('{', 1)[0]))
    hit = any(set(g.groups()) & params for g in ARITH.finditer(code.split('{', 1)[-1]))
    if (pre08 or unchecked) and hit and 'IntegerOU' not in p['fired']:
        p['fired'].append('IntegerOU')
CLASSES = ['AccessControl', 'UnusedReturn', 'Reentrancy', 'Timestamp', 'TOD', 'CallToUnknown', 'IntegerOU']
NEED = 149
rng = random.Random(20261216)
firing = {c: [p for p in pool if c in p['fired']] for c in CLASSES}
silent = [p for p in pool if not p['fired']]; rng.shuffle(silent)
used = set(); full = []; avail = {}
for c in sorted(CLASSES, key=lambda c: len(firing[c])):            # scarce classes first, each family used once
    f = [p for p in firing[c] if p['abstract_hash'] not in used]; rng.shuffle(f); f = f[:NEED]
    for p in f: used.add(p['abstract_hash']); full.append(dict(p, question=c, stratum='firing'))
    dec = [p for p in silent if p['abstract_hash'] not in used][:NEED]
    for p in dec: used.add(p['abstract_hash']); full.append(dict(p, question=c, stratum='decoy'))
    avail[c] = (len(f), len(dec))
rng.shuffle(full)
pilot = []
by = collections.defaultdict(list)
for it in full: by[(it['question'], it['stratum'])].append(it)
for k, v in by.items(): pilot += v[:14]
rng.shuffle(pilot)
def write(items, name):
    os.makedirs(OUT + name, exist_ok=True)
    key = []
    with open(OUT + name + '/items.jsonl', 'w') as fo:
        for i, it in enumerate(items):
            code = '\n'.join(src_of(it).split('\n')[it['ls'] - 1:it['le']])
            fo.write(json.dumps(dict(item='%s-%04d' % (name, i), question='Is this function vulnerable to %s under DEFINITIONS.md?' % it['question'],
                                     cls=it['question'], solc=it.get('compiler'), function=code, contract_file=src_of(it))) + '\n')
            key.append(dict(item='%s-%04d' % (name, i), stratum=it['stratum'], cls=it['question'], fired=it['fired'], bytecode_hash=it['bytecode_hash'],
                            path=it['path'], fn=it['fn'], exact_hash=it['exact_hash'], abstract_hash=it['abstract_hash']))
    json.dump(key, open(OUT + name + '/KEY_do_not_give_to_raters.json', 'w'))
    return len(items)
print('full kit', write(full, 'full'), '| pilot kit', write(pilot, 'pilot'))
def cp_upper(x, n):
    if n == 0: return 1.0
    if x == 0: return 1 - 0.05 ** (1 / n)
    lo, hi = 0.0, 1.0                                   # one-sided 95% upper bound, x > 0, by bisection on the binomial tail
    for _ in range(60):
        m = (lo + hi) / 2
        tail = sum(math.comb(n, k) * m ** k * (1 - m) ** (n - k) for k in range(x + 1))
        lo, hi = (m, hi) if tail > 0.05 else (lo, m)
    return hi
for c in CLASSES:
    f, d = avail[c]
    print('%-13s firing %3d  decoy %3d | 0-disagreement CP upper: firing %.3f decoy %.3f | short of 149: firing %d' % (c, f, d, cp_upper(0, f), cp_upper(0, d), max(0, NEED - f)))
print('pilot per stratum 14 -> 0-disagreement upper %.3f' % cp_upper(0, 14))
