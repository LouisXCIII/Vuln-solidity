#!/usr/bin/env python3
"""Lower or switch off noisy weak positives of chosen classes in a final token-row training file (final_*/train.jsonl.gz).

  python3 -I weak_option.py --train TRAIN.jsonl.gz --option WEAK_OPTION.json --report REPORT.json [--addon addon_train.jsonl.gz] [--out NEW.jsonl.gz]

Without --out it only measures; that needs no approval and no rates. --out is refused until the option file has approved_by and date.
Validation, evaluation and sealed files are not read, and rates measured on them must not be put in the option file.

Per class in WEAK_OPTION.json
  mode   "off": w = 0 AND w_weak = 0. (With w = 0 alone the trainer falls back to y_weak at weak-lambda * w_weak, so the row would still teach.)
         "scale": w_weak = min(w_weak, right). Never raises a weight.   "keep": positives stay.
  right  share of the weak positives that are right, from the blind label check; n = number checked. Needed for "scale"; also used for the report.
  also_tiers  names in the row's `tier` list (confident slot, w > 0) to treat as weak positives too, e.g. rule-made labels. Empty by default.
Tiers whose name holds gold, judge or auditor are never changed, whatever the slot.
  rules  {"pattern_id": {"mode", "right" or "k" + "n", "fresh_sample"}}: another mode for the weak positives of one rule, e.g. FN_ENTRY or DOS_003.
         With k right out of n the rate is the one-sided 95 % lower bound. A rule kept because it looked clean was chosen after seeing its result,
         so --out wants "fresh_sample": true: k and n come from a new sample drawn after the choice.
negatives   "match": in each cell (src_kind, pragma era, ast_mode) that loses positive weight the weak negatives shrink by the same share, so that
            the cell does not turn into "this source is SAFE". Graded negatives stay, and cells without positives before stay. In a class with rules the pattern_id is part of the cell. "keep": untouched.
balance_pid classes in which weak rows are then balanced over the anchor's pattern_id, factors in [0.2, 1].
safe_manifest  {"weight": 0.87} with --safe-manifest FILE: rows (content_sha256, function, line) proved SAFE for IntegerOU. The weight here replaces the
            one in the file. Copies of one (contract, function) name share one weight, and per pragma era the rows may only raise SAFE : VULN to the
            lowest ratio among the eras, counted after the weak step, so that they do not teach "Solidity 0.8 means SAFE". An era without VULN gets 0.
graded     {"positive": 0.78, "negative": 0.5} with --graded FILE: {"row_id", "cls", "label": "1" or "0"} per line, the verdict of the blind graders on a weak
            positive drawn from this file. It replaces the weak label of exactly that row and class, on both sides, so that one source gets both labels.
            Rows on which the graders disagree must not be in the file; copies of a graded function are not labelled along with it.
--drop-rows FILE  row_ids, one per line, left out altogether: near clones (J >= 0.8) of evaluation functions, whatever their label.
Weights in the report are what the loss uses: w, or weak-lambda * w_weak (before CLEAN_V12, if that is on)."""
import argparse, collections, gzip, json, math, os, sys

CL10 = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
FIELDS = ('era', 'src_kind', 'ast_mode', 'pid')
MIN_SIDE = 20                                                   # functions per side below which the pid check says nothing


def rows_of(p):
    with gzip.open(p, 'rt', encoding='utf-8') as f:
        for l in f: yield json.loads(l)


def graded(name): return any(k in str(name or '').lower() for k in ('gold', 'judge', 'auditor'))


def cell(r, c, also, lam):
    """What class c of this row teaches, or None. soft = this option may change it."""
    conf = r['w'][c] > 0
    if not conf and not r['w_weak'][c] > 0: return None
    tier = ((r.get('tier') if conf else r.get('weak_tier')) or [''] * 10)[c]
    return dict(y=int(r['y' if conf else 'y_weak'][c]), raw=float(r['w' if conf else 'w_weak'][c]), lam=1.0 if conf else lam, conf=conf, tier=str(tier or '?'),
                soft=not graded(tier) and (not conf or tier in also), group=str(r.get('group_id')), era=str(r.get('pragma_era') or 'none'),
                src_kind=str(r.get('src_kind')), ast_mode=str(r.get('ast_mode')), pid=pid_of(r))


def pid_of(r):
    a = r.get('anchor') if isinstance(r.get('anchor'), dict) else {}
    return str(a.get('pattern_id') or ('FN_ENTRY' if a.get('vuln_type') == 'FunctionEntry' else a.get('vuln_type')) or 'none')


def rate(o):
    """right as given, else the one-sided 95 % Clopper-Pearson lower bound of k out of n, else None."""
    if o.get('right') is not None or not o.get('n') or o.get('k') is None: return o.get('right')
    k, n, lo, hi = o['k'], o['n'], 0.0, 1.0
    for _ in range(50):
        p = (lo + hi) / 2; tail = sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1)); lo, hi = (p, hi) if tail < 0.05 else (lo, p)
    return lo


def rule(x, o): return o.get('rules', {}).get(x['pid'], o)


def plan(xs, o, negatives, balance):
    """-> new raw weight of every cell in xs."""
    new = [x['raw'] for x in xs]; m = lambda i, w: w[i] * xs[i]['lam']; was = [x.get('was', x) for x in xs]
    for i, x in enumerate(xs):
        if not (x['y'] and x['soft']): continue
        q = rule(x, o); p = rate(q); new[i] = 0.0 if q['mode'] == 'off' else min(new[i], p) if q['mode'] == 'scale' and p is not None else new[i]
    if negatives == 'match':
        by = collections.defaultdict(list)
        for i, x in enumerate(xs): by[x['src_kind'], x['era'], x['ast_mode'], x['pid'] if o.get('rules') else ''].append(i)
        for ix in by.values():
            p0 = sum(was[i]['raw'] * was[i]['lam'] for i in ix if was[i]['y']); p1 = sum(m(i, new) for i in ix if xs[i]['y'])
            if p1 >= p0: continue
            soft = [i for i in ix if not xs[i]['y'] and xs[i]['soft']]; s = sum(m(i, new) for i in soft)
            hard = sum(m(i, new) for i in ix if not xs[i]['y']) - s; f = min(1.0, max(0.0, ((hard + s) * p1 / p0 - hard) / s)) if s else 1.0
            for i in soft: new[i] *= f
    if balance:
        tot = [sum(m(i, new) for i, x in enumerate(xs) if x['y'] == y) for y in (0, 1)]; by = collections.defaultdict(list)
        for i, x in enumerate(xs): by[x['pid']].append(i)
        for ix in by.values() if min(tot) else ():
            v = [sum(m(i, new) for i in ix if xs[i]['y'] == y) for y in (0, 1)]
            if not min(v): continue                             # one-sided pid: scaling cannot balance it
            big = int(v[1] / tot[1] > v[0] / tot[0]); goal = v[1 - big] * tot[big] / tot[1 - big]
            soft = [i for i in ix if xs[i]['y'] == big and xs[i]['soft']]; s = sum(m(i, new) for i in soft)
            for i in soft: new[i] *= min(1.0, max(0.2, (goal - (v[big] - s)) / s)) if s else 1.0
    return new


def auc(xs, w, key):
    """Weighted AUC of one field alone, values ordered by their own share of VULN (in sample, so a field with many values reads high)."""
    t = collections.defaultdict(lambda: [0.0, 0.0])
    for x, v in zip(xs, w): t[x[key]][x['y']] += v * x['lam']
    t = [v for v in t.values() if sum(v)]; n, p = (sum(v[y] for v in t) for y in (0, 1)); below = s = 0.0
    for a, b in sorted(t, key=lambda v: v[1] / sum(v)): s += b * (below + a / 2); below += a
    return round(s / (n * p), 3) if n and p else None


def cap_safe(xs, new, extra, weight):
    """extra: [(row, clone key, era)] -> {row: weight}, see safe_manifest above."""
    m = collections.defaultdict(lambda: [0.0, 0.0])
    for x, v in zip(xs, new): m[x['era']][x['y']] += v * x['lam']
    size = collections.Counter(k for _, k, _ in extra); full = {r: weight / size[k] for r, k, _ in extra}; add = collections.Counter()
    for r, _, e in extra: add[e] += full[r]
    ratio = min(((v[0] + add[e]) / v[1] for e, v in m.items() if v[1]), default=0)
    f = {e: min(1.0, max(0.0, ratio * m[e][1] - m[e][0]) / s) if e in m else 0.0 for e, s in add.items() if s}
    return {r: full[r] * f[e] for r, _, e in extra if f[e] > 0}, dict(add), f


def describe(xs, w, o):
    live = [(x, v * x['lam']) for x, v in zip(xs, w) if v > 0]; part = lambda y, soft: [(x, v) for x, v in live if x['y'] == y and x['soft'] == soft]
    d = {}
    for name, y, soft in (('graded_or_confident_positive', 1, False), ('weak_positive', 1, True), ('other_negative', 0, False), ('weak_negative', 0, True)):
        q = part(y, soft); d[name] = dict(rows=len(q), groups=len({x['group'] for x, _ in q}), weight=round(sum(v for _, v in q), 1))
    p = sum(v for x, v in live if x['y']); n = sum(v for x, v in live if not x['y'])
    d['positive_weight'], d['negative_weight'] = round(p, 1), round(n, 1); d['positive_groups'] = len({x['group'] for x, _ in live if x['y']})
    tiers = collections.Counter()
    for x, v in live:
        if x['y']: tiers[('w:' if x['conf'] else 'w_weak:') + x['tier']] += v
    d['positive_weight_by_tier'] = {k: round(v, 1) for k, v in tiers.most_common()}
    rules = collections.defaultdict(lambda: [0, 0.0])
    for x, v in part(1, True): rules[x['pid']][0] += 1; rules[x['pid']][1] += v
    d['weak_positive_by_rule'] = {k: dict(rows=v[0], weight=round(v[1], 1)) for k, v in sorted(rules.items(), key=lambda t: -t[1][1])}
    known = [(v, rate(rule(x, o))) for x, v in part(1, True)]      # takes every other positive as right; None while a rate is missing
    d['wrong_share_of_positive_weight'] = None if not p or any(q is None for _, q in known) else round(sum(v * (1 - q) for v, q in known) / p, 3)
    one = collections.defaultdict(lambda: [0.0, 0.0])
    for x, v in live: one[x['src_kind'], x['era'], x['ast_mode']][x['y']] += v
    d['weight_in_one_sided_cells'] = dict(only_negative=round(sum(v[0] for v in one.values() if not v[1]), 1), only_positive=round(sum(v[1] for v in one.values() if not v[0]), 1))
    d['auc'] = {k: auc(xs, w, k) for k in FIELDS}
    return d


def pid_check(fn):
    """Per era: does 'a rule of this class fired somewhere in the function' separate graded labels as it separates weak ones?"""
    out = {}
    for era in sorted({k[1] for k in fn}):
        for kind in ('graded', 'weak'):
            t = [[0, 0], [0, 0]]
            for (_, e), f in fn.items():
                ys = f['graded'] if kind == 'graded' else f['weak'] if not f['graded'] else ()
                if e == era and len(ys) == 1: t[min(ys)][f['fired']] += 1
            n, p = sum(t[0]), sum(t[1])
            out['%s/%s' % (era, kind)] = dict(safe=n, vuln=p, fired_safe=t[0][1], fired_vuln=t[1][1],
                                              auc=round(0.5 + (t[1][1] / p - t[0][1] / n) / 2, 3) if min(n, p) >= MIN_SIDE else 'too few')
    return out


def load_option(path):
    o = json.load(open(path)); unknown = set(o['classes']) - set(CL10) or set(o.get('balance_pid', [])) - set(o['classes'])
    if unknown: sys.exit('refused: unknown class, or balance_pid class without an entry: %s' % sorted(unknown))
    if o.get('negatives') not in ('match', 'keep'): sys.exit('refused: negatives must be match or keep')
    for c, x in o['classes'].items():
        r = x.get('right')
        for k, q in x.get('rules', {}).items():
            if q.get('mode') not in ('off', 'scale', 'keep') or rate(q) is not None and not 0 <= rate(q) <= 1 or not 0 <= (q.get('k') or 0) <= (q.get('n') or 0): sys.exit('refused: rule %s of %s' % (k, c))
        if x.get('mode') not in ('off', 'scale', 'keep'): sys.exit('refused: mode of %s' % c)
        if r is not None and not (isinstance(r, (int, float)) and 0 <= r <= 1): sys.exit('refused: right of %s must be in [0, 1]' % c)
        if x['mode'] == 'scale' and r is None: sys.exit('refused: %s is set to scale but its rate is not filled in' % c)
        if [t for t in x.get('also_tiers', []) if graded(t)]: sys.exit('refused: a graded tier of %s cannot be treated as weak' % c)
    g = o.get('graded')
    if g is not None and not all(0 < g.get(k, 0) <= 1 for k in ('positive', 'negative')): sys.exit('refused: graded needs positive and negative weights in (0, 1]')
    m = o.get('safe_manifest')
    if m is not None and not 0 <= m.get('weight', -1) <= 1: sys.exit('refused: safe_manifest needs a weight in [0, 1]')
    return o


def not_ready(o):
    """Rule settings that may be measured but not written."""
    return ['%s/%s' % (c, k) for c, x in o['classes'].items() for k, q in x.get('rules', {}).items()
            if q['mode'] != 'off' and not (q.get('fresh_sample') is True and q.get('n') and q.get('k') is not None)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--train', required=True); ap.add_argument('--option', required=True); ap.add_argument('--report', required=True)
    ap.add_argument('--addon'); ap.add_argument('--safe-manifest'); ap.add_argument('--graded'); ap.add_argument('--drop-rows'); ap.add_argument('--out'); ap.add_argument('--weak-lambda', type=float, default=0.3); a = ap.parse_args()
    o = load_option(a.option); cls = {CL10.index(c): x for c, x in o['classes'].items()}
    if a.out and not (o.get('approved_by') and o.get('date')): sys.exit('refused: --out needs approved_by and date in the option file')
    if a.out and not_ready(o): sys.exit('refused: no rate from a fresh sample for %s' % not_ready(o))
    if bool(a.safe_manifest) != bool(o.get('safe_manifest')): sys.exit('refused: safe_manifest in the option file and --safe-manifest go together')
    if a.safe_manifest and 'IntegerOU' not in o['classes']: sys.exit('refused: safe_manifest needs an IntegerOU entry')
    if a.graded and not o.get('graded'): sys.exit('refused: --graded needs the graded weights in the option file')
    verdict, dropped = {}, set(); gone = set(open(a.drop_rows).read().split()) if a.drop_rows else set()
    for l in open(a.graded, encoding='utf-8') if a.graded else ():
        t = json.loads(l); key = t['row_id'], t['cls']
        if t['cls'] not in o['classes'] or str(t['label']) not in '01' or verdict.setdefault(key, int(t['label'])) != int(t['label']): sys.exit('refused: bad or contradictory graded line %s' % (key,))
    man = {}
    for l in open(a.safe_manifest, encoding='utf-8') if a.safe_manifest else ():
        t = json.loads(l)
        if t.get('anchor_class') != 'IntegerOU' or t.get('verdict') != 'SAFE': sys.exit('refused: the manifest holds more than IntegerOU SAFE')
        man[t['content_sha256'], int(t['line'])] = t
    extra, seen, clash = [], set(), 0; iou = CL10.index('IntegerOU')
    if a.out and os.path.exists(a.out): sys.exit('refused: %s exists' % a.out)
    gone_seen, used = set(), set(); xs = {c: [] for c in cls}; fns = {c: {} for c in cls}; no_fn = 0
    for k, r in enumerate(rows_of(a.train)):
        if r.get('row_id') in gone: dropped.add(k); gone_seen.add(r['row_id']); continue
        fn = r.get('fn'); an = r.get('anchor') if isinstance(r.get('anchor'), dict) else {}; no_fn += not fn
        t = man.get((r.get('content_sha256'), int(an.get('line') or 0))) if man and an.get('cls') == 'IntegerOU' and an.get('vuln_type') != 'FunctionEntry' else None
        if t and (not fn or fn[0] == t['function']): seen.add((t['content_sha256'], t['line'])); extra.append((k, (t['contract'], t['function']), str(r.get('pragma_era') or 'none')))
        for c, x in cls.items():
            e = cell(r, c, x.get('also_tiers', []), a.weak_lambda)
            y = verdict.get((r.get('row_id'), CL10[c]))
            if y is not None:
                if not e or not e['soft'] or not e['y']: sys.exit('refused: %s is not a weak positive of %s in this file' % (r['row_id'], CL10[c]))
                used.add((r['row_id'], CL10[c])); e = dict(e, was=e, y=y, raw=float(o['graded']['positive' if y else 'negative']), lam=1.0, conf=True, soft=False, tier='judge_v24')
            if e: e['row'] = k; xs[c].append(e)
            if fn:
                f = fns[c].setdefault((json.dumps([r.get('content_sha256'), fn]), str(r.get('pragma_era') or 'none')), dict(fired=0, graded=set(), weak=set()))
                f['fired'] |= int(an.get('cls') == CL10[c] and an.get('vuln_type') != 'FunctionEntry')
                if e: f['graded' if graded(e['tier']) else 'weak'].add(e['y'])
    if set(verdict) - used or gone - gone_seen: sys.exit('refused: not found in the training file: %d graded rows, %d rows to drop' % (len(set(verdict) - used), len(gone - gone_seen)))
    if man and not extra: sys.exit('refused: no row of the training file matches the manifest')
    add = collections.defaultdict(lambda: [0.0, 0.0])
    for r in rows_of(a.addon) if a.addon else (): add[r['cls']][int(r['label'])] += float(r['weight'])
    rep = dict(train=os.path.abspath(a.train), option=o, weak_lambda=a.weak_lambda, rows_without_fn=no_fn, rows_dropped=len(dropped), graded_rows=len(used), classes={}); change, safe = {}, {}
    for c, x in cls.items():
        name = CL10[c]; new = plan(xs[c], x, o['negatives'], name in o.get('balance_pid', [])); old = [e.get('was', e)['raw'] for e in xs[c]]
        d = rep['classes'][name] = dict(before=describe([e.get('was', e) for e in xs[c]], old, x), after=describe(xs[c], new, x), rule_fired_in_function=pid_check(fns[c]))
        if a.addon: d['addon_weight'] = dict(negative=round(add[name][0], 1), positive=round(add[name][1], 1))
        if c == iou and extra:
            live = {e['row']: e['y'] for e, v in zip(xs[c], new) if v > 0}; free = [t for t in extra if t[0] not in live]; clash = sum(live.get(t[0], 0) for t in extra)
            safe, full, f = cap_safe(xs[c], new, free, o['safe_manifest']['weight'])
            d['safe_manifest'] = dict(manifest_sites=len(man), sites_found=len(seen), rows=len(extra), rows_still_vulnerable_left_alone=clash, rows_already_safe=len(extra) - len(free) - clash,
                                      weight_wanted_per_era={k: round(v, 1) for k, v in full.items()}, share_allowed_per_era={k: round(v, 4) for k, v in f.items()}, weight_added=round(sum(safe.values()), 1))
            print('            SAFE manifest', json.dumps(d['safe_manifest']))
        for e, v in zip(xs[c], new):
            if 'was' in e or v != e['raw']: change[e['row'], c] = (v, e)
        b, f = d['before'], d['after']
        print('%-11s positive weight %s -> %s%s | positive groups %d -> %d | negative weight %s -> %s | wrong share %s -> %s' % (name, b['positive_weight'], f['positive_weight'],
              ' + %s add-on' % d['addon_weight']['positive'] if a.addon else '', b['positive_groups'], f['positive_groups'], b['negative_weight'], f['negative_weight'],
              b['wrong_share_of_positive_weight'], f['wrong_share_of_positive_weight']))
        if f['positive_groups'] < 30: print('            WARNING: under 30 positive groups left; without the add-on this class has almost nothing to learn from')
        print('            AUC of one field alone', '  '.join('%s %s -> %s' % (k, b['auc'][k], f['auc'][k]) for k in FIELDS))
    rep['changed_cells'] = len(change); json.dump(rep, open(a.report, 'w'), indent=1, ensure_ascii=False)
    if not a.out: print('measured only, no training file written'); return
    with open(a.out + '.part', 'wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0) as z:
        for k, r in enumerate(rows_of(a.train)):
            if k in dropped: continue
            for c in cls:
                if (k, c) not in change: continue
                v, e = change[k, c]
                if 'was' in e: r['y'][c], r['w'][c], r['w_weak'][c] = e['y'], v, 0.0; continue
                if v == 0: r['w'][c] = 0.0; r['w_weak'][c] = 0.0       # both, see the docstring
                else: r['w' if r['w'][c] > 0 else 'w_weak'][c] = v
            if k in safe: r['y'][iou], r['w'][iou] = 0, round(safe[k], 6)
            z.write((json.dumps(r, ensure_ascii=False) + '\n').encode('utf-8', 'surrogatepass'))
    os.rename(a.out + '.part', a.out); print('wrote', a.out)


if __name__ == '__main__': main()
