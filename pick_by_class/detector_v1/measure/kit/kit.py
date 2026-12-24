"""Blind grading kit for AI graders: builds the graders' folders, scores their answers. Standard library only.

  python3 -I kit.py build --alerts A.jsonl --decoys D.jsonl --out KIT_LOOK1 --graders opus,fable --seed 1
  python3 -I kit.py score KIT_LOOK1 [KIT_LOOK2 ...] [--refuted R.jsonl] [--human H.jsonl]
  python3 -I kit.py audit KIT_LOOK1 [KIT_LOOK2 ...] --n 100 --seed 2 --out AUDIT

A.jsonl: one frozen alert per cluster, IN THE PRE-REGISTERED ORDER: {"id", "class", "code", "context"}. One kit per look (alerts
  1-200, 201-313, 314-500), given to `score` in that order.
D.jsonl: decoys {"id", "class", "code", "context", "truth": "VULN"|"SAFE", "source"}; `source` = how the truth is known without an AI
  verdict (execution, compiler types, a real fix, a person).
R.jsonl: {"id"} of alerts that execution refutes. It can only count against an alert.
H.jsonl: {"id", "verdict"} from a person, for the ids drawn by `audit`.
Give a grader only its own KIT/graders/<name>/batch_NN folder. KIT/key must stay out of every grader's reach.
"""
import argparse, collections, csv, json, math, os, random, re, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
LOOKS = ((200, 0), (313, 1), (500, 3))
MIN_SAFE, MIN_VULN, MIN_SHARE, MAX_MISS = 61, 30, 0.30, 0.10


def read(path):
    with open(path, encoding='utf-8') as f:
        return [json.loads(l) for l in f if l.strip()]


def strip_comments(code):
    return re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m.group(0) if m.group(0)[0] in '"\'' else ' ', code)


def upper(k, n, alpha=0.05):
    """One-sided Clopper-Pearson upper bound for k events in n."""
    if k >= n:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(80):
        p = (lo + hi) / 2
        if sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1)) > alpha:
            lo = p
        else:
            hi = p
    return hi


def build(a):
    alerts, decoys = read(a.alerts), read(a.decoys)
    defs = open(os.path.join(HERE, 'DEFINITIONS.md'), encoding='utf-8').read()
    known = set(re.findall(r'^## (\w+)$', defs, re.M))
    ids = [x['id'] for x in alerts + decoys]
    n = collections.Counter(d.get('truth') for d in decoys)
    bad = [m for ok, m in (
        (len(ids) == len(set(ids)), 'ids are not unique'),
        (all(x['class'] in known for x in alerts + decoys), 'class without a definition: %s' % sorted({x['class'] for x in alerts + decoys} - known)),
        (set(n) <= {'VULN', 'SAFE'} and all(d.get('source') for d in decoys), 'every decoy needs truth and source'),
        (not {x['class'] for x in alerts} - {d['class'] for d in decoys}, 'a class has alerts but no decoys'),
        (len(set(a.graders.split(','))) >= 2, 'at least two graders'),
        (a.trial or n['SAFE'] >= MIN_SAFE and n['VULN'] >= MIN_VULN, 'need >= %d SAFE and >= %d VULN decoys' % (MIN_SAFE, MIN_VULN)),
        (a.trial or len(decoys) >= MIN_SHARE * len(ids), 'need >= 30% decoys')) if not ok]
    if bad:
        sys.exit('refused: ' + '; '.join(bad))
    os.makedirs(os.path.join(a.out, 'key'))
    rnd = random.Random(a.seed)
    key = [dict(id=x['id'], cls=x['class'], order=i if i < len(alerts) else None, truth=x.get('truth'), uid={}) for i, x in enumerate(alerts + decoys)]
    for g in a.graders.split(','):
        order = list(range(len(ids))); rnd.shuffle(order)
        names = rnd.sample(range(10000, 100000), len(ids))                  # other uids per grader, so notes cannot be matched
        for start in range(0, len(order), a.batch):
            d = os.path.join(a.out, 'graders', g, 'batch_%02d' % (start // a.batch + 1)); os.makedirs(d)
            for f in ('GRADER.md', 'DEFINITIONS.md'):
                shutil.copyfile(os.path.join(HERE, f), os.path.join(d, f))
            with open(os.path.join(d, 'items.md'), 'w', encoding='utf-8') as f:
                for pos in range(start, min(start + a.batch, len(order))):
                    i = order[pos]; x = (alerts + decoys)[i]; key[i]['uid'][g] = 'G%d' % names[pos]
                    ctx = '\nContext: %s\n' % x['context'] if x.get('context') else ''
                    f.write('## G%d - class %s\n%s\n```solidity\n%s\n```\n\n' % (names[pos], x['class'], ctx, strip_comments(x['code']).strip('\n')))
    with open(os.path.join(a.out, 'key', 'KEY.jsonl'), 'w', encoding='utf-8') as f:
        f.writelines(json.dumps(k) + '\n' for k in key)
    print('built', len(alerts), 'alerts,', len(decoys), 'decoys for', a.graders)


def load(kits):
    """-> items in order with their verdicts; refuses missing, duplicate, extra or malformed answers."""
    out = []
    for kit in kits:
        key = read(os.path.join(kit, 'key', 'KEY.jsonl')); base = os.path.join(kit, 'graders'); got = {}
        for g in key[0]['uid']:
            rows = []
            for b in sorted(os.listdir(os.path.join(base, g))):
                with open(os.path.join(base, g, b, 'answers.tsv'), encoding='utf-8', newline='') as f:
                    rows += [r for r in csv.reader(f, delimiter='\t', quoting=csv.QUOTE_NONE) if r and r[0] != 'uid']
            got[g] = {r[0]: r[1].strip() for r in rows}
            if len(rows) != len(got[g]) or set(got[g]) != {k['uid'][g] for k in key} or set(got[g].values()) - {'VULN', 'SAFE', 'UNSURE'}:
                sys.exit('refused: answers of %s in %s are incomplete, duplicated or malformed' % (g, kit))
        out += [dict(k, kit=kit, v={g: got[g][k['uid'][g]] for g in got}) for k in sorted(key, key=lambda k: (k['order'] is None, k['order'] or 0))]
    return out


def confirmed(items, refuted):
    return [x for x in items if x['order'] is not None and set(x['v'].values()) == {'VULN'} and x['id'] not in refuted]


def score(a):
    items = load(a.kits); refuted = {r['id'] for r in read(a.refuted)} if a.refuted else set()
    safe, vuln = ([x for x in items if x['truth'] == t] for t in ('SAFE', 'VULN'))
    void = False
    for g in items[0]['v']:
        fa, miss = sum(x['v'][g] == 'VULN' for x in safe), sum(x['v'][g] != 'VULN' for x in vuln)
        print('grader %-8s says VULN on %d/%d SAFE decoys, does not say VULN on %d/%d VULN decoys' % (g, fa, len(safe), miss, len(vuln)))
        void |= fa > MAX_MISS * len(safe) or miss > MAX_MISS * len(vuln)
    joint = sum(set(x['v'].values()) == {'VULN'} for x in safe); m = upper(joint, len(safe)) if safe else 1.0
    print('all graders wrongly say VULN on %d/%d SAFE decoys; upper bound of the shared miss rate %.3f' % (joint, len(safe), m))
    if void or m > MAX_MISS:
        print('GRADING NOT VALID: a miss rate is above %.2f. The alert verdicts are not shown.' % MAX_MISS)
        if not a.trial:
            return 2
    alerts = [x for x in items if x['order'] is not None]; good = {id(x) for x in confirmed(items, refuted)}
    print('graders agree on %d/%d alerts' % (sum(len(set(x['v'].values())) == 1 for x in alerts), len(alerts)))
    wrong, result = 0, 'NO DECISION YET'
    for i, x in enumerate(alerts, 1):
        wrong += id(x) not in good
        if wrong > LOOKS[-1][1]:
            result = 'FAIL at alert %d: %d not confirmed' % (i, wrong); break
        if (i, True) in [(n, wrong <= c) for n, c in LOOKS]:
            result = 'PASS at %d alerts with %d not confirmed (98%% BY AI GRADING)' % (i, wrong); break
        if i == LOOKS[-1][0]:
            result = 'FAIL'
    print('decision:', result)
    per = collections.defaultdict(lambda: [0, 0])
    for x in alerts:
        per[x['cls']][0] += 1; per[x['cls']][1] += id(x) not in good
    for c, (n, w) in sorted(per.items()):
        print('  %-14s %3d alerts (%.0f%%), %d not confirmed, lower bound %.3f' % (c, n, 100 * n / len(alerts), w, 1 - upper(w, n)))
    if a.floor:                                                             # blind sample of one class before it may alert (first 50, then 20)
        bad = [id(x) not in good for x in alerts]; dev, hold = sum(bad[:50]), sum(bad[50:70])
        ok = len(per) == 1 and len(alerts) == 70 and dev <= 1 and hold <= 3
        print('floor: %d alerts of %d class(es); first 50: %d not confirmed (max 1), next 20: %d (max 3) -> %s'
              % (len(alerts), len(per), dev, hold, 'PASS' if ok else 'NOT PASSED'))
    if a.human:
        h = {r['id']: r['verdict'] for r in read(a.human)}; c = confirmed(items, refuted)
        n, k = len(h), sum(v != 'VULN' for v in h.values())
        if set(h) - {x['id'] for x in c}:
            sys.exit('refused: the human file holds ids that were not confirmed alerts')
        u, w = upper(k, n, 0.025), upper(len(alerts) - len(c), len(alerts), 0.025)
        print('person: %d of %d confirmed alerts refuted; precision >= %.3f with no assumption about the AI graders' % (k, n, (1 - u) * (1 - w)))
    return 0


def audit(a):
    c = confirmed(load(a.kits), set()); pick = random.Random(a.seed).sample(c, min(a.n, len(c)))
    os.makedirs(a.out)
    with open(os.path.join(a.out, 'ids.jsonl'), 'w', encoding='utf-8') as f:
        f.writelines(json.dumps(dict(id=x['id'], cls=x['cls'], kit=x['kit'], uid=x['uid'])) + '\n' for x in pick)
    print('drew', len(pick), 'of', len(c), 'confirmed alerts')


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('build'); p.add_argument('--alerts', required=True); p.add_argument('--decoys', required=True); p.add_argument('--out', required=True)
    p.add_argument('--graders', default='opus,fable'); p.add_argument('--seed', type=int, required=True); p.add_argument('--batch', type=int, default=25); p.add_argument('--trial', action='store_true')
    p = sub.add_parser('score'); p.add_argument('kits', nargs='+'); p.add_argument('--refuted'); p.add_argument('--human'); p.add_argument('--floor', action='store_true'); p.add_argument('--trial', action='store_true')
    p = sub.add_parser('audit'); p.add_argument('kits', nargs='+'); p.add_argument('--n', type=int, default=100); p.add_argument('--seed', type=int, required=True); p.add_argument('--out', required=True)
    a = ap.parse_args()
    sys.exit(globals()[a.cmd](a))


if __name__ == '__main__':
    main()
