"""bench_recall.py - recall of the frozen v10 rules on SmartBugs-curated and SolidiFI (line-labelled), after test-side dedup (2026-12-11).

CAVEAT (stated in every output): both benchmarks were used for ANCHOR development in 2026-11 (external_benchmarks/*/anchor_eval_after_*),
so these are development numbers, weaker than VeriSmart-clean. Nothing is tuned here.
Unit = the function containing a labelled line. A function whose normalised text (comments and whitespace removed) equals a trainset row's
code is dropped (test-side dedup). Recall of (a) the label-tier rules of the class (unified_v1.train_label_model.TIER_RX) and (b) any v10
rule of the class. SolidiFI injects the same snippets many times, so recall is also given over DISTINCT normalised functions.
  python3 -I pick_by_class/unified_v1/bench_recall.py
"""
import os, re, csv, sys, json, gzip, glob, hashlib, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D); sys.path.insert(0, H); sys.path.insert(0, D + '/pick_by_class/rules_v10')
import train_label_model as TL
SB = {'arithmetic': 'IntegerOU', 'time_manipulation': 'Timestamp', 'bad_randomness': 'BadRandomness', 'unchecked_low_level_calls': 'UnusedReturn',
      'front_running': 'TOD', 'reentrancy': 'Reentrancy', 'access_control': 'AccessControl', 'denial_of_service': 'DoS'}
SF = {'Overflow-Underflow': 'IntegerOU', 'Timestamp-Dependency': 'Timestamp', 'Unchecked-Send': 'UnusedReturn', 'Unhandled-Exceptions': 'UnusedReturn',
      'TOD': 'TOD', 'Re-entrancy': 'Reentrancy', 'tx.origin': 'AccessControl'}


def norm(code):
    code = re.sub(r'//[^\n]*|/\*.*?\*/', '', code, flags=re.S)
    return hashlib.sha1(re.sub(r'\s+', '', code).encode('utf-8', 'surrogateescape')).hexdigest()


def spans(text):
    import dos_v2 as DV
    try: ctx = DV.Ctx(text)
    except Exception: return []
    out = []
    for f in ctx.funcs:
        if f['kind'] in ('function', 'fallback', 'receive', 'constructor', 'modifier'):
            s = f['line0'] + 1; e = s + f['header'].count('\n') + f['body'].count('\n') + 1; out.append((s, e))
    return out


def units():
    """(bench, cls, file, text, ls, le) for every function containing a labelled line."""
    out = []
    for cat, c in SB.items():
        for p in glob.glob(D + '/external_benchmarks/smartbugs-curated/dataset/%s/*.sol' % cat):
            t = open(p, errors='surrogateescape').read(); L = t.split('\n')
            vl = {i + 2 for i, l in enumerate(L) if re.search(r'<yes>\s*<report>', l)}
            m = re.search(r'@vulnerable_at_lines:\s*([\d,\s]+)', t)
            if m: vl |= {int(x) for x in re.findall(r'\d+', m.group(1))}
            for s, e in spans(t):
                if any(s <= v <= e for v in vl): out.append(('smartbugs', c, p, t, s, e))
    for cat, c in SF.items():
        for p in glob.glob(D + '/external_benchmarks/solidifi/buggy_contracts/%s/buggy_*.sol' % cat):
            n = re.search(r'buggy_(\d+)\.sol', p).group(1); lg = os.path.join(os.path.dirname(p), 'BugLog_%s.csv' % n)
            if not os.path.exists(lg): continue
            t = open(p, errors='surrogateescape').read()
            vl = set()
            for r in csv.DictReader(open(lg)):
                try: vl |= set(range(int(r['loc']), int(r['loc']) + max(1, int(r['length']))))
                except (KeyError, ValueError): pass
            for s, e in spans(t):
                if any(s <= v <= e for v in vl): out.append(('solidifi', c, p, t, s, e))
    return out


def main():
    os.chdir(D)
    train = set()
    for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')):
        if r.get('code'): train.add(norm(r['code']))
    U = units(); print('labelled functions', collections.Counter((u[0], u[1]) for u in U), flush=True)
    files = {u[2]: u[3] for u in U}
    sha = {p: hashlib.sha1(t.encode('utf-8', 'surrogateescape')).hexdigest() for p, t in files.items()}
    import measure_rules as MR
    W = H + '/out/_bench_work'; os.makedirs(W, exist_ok=True)
    with mp.Pool(4, initializer=MR._init, initargs=({'RULES_V10': '1'}, W), maxtasksperchild=40) as pool:
        F = {o['sha']: o for o in pool.imap_unordered(MR.job, [(sha[p], t) for p, t in files.items()], chunksize=2)}
    cmap = TL.rule_class_map('v10_pc11')
    res = collections.defaultdict(collections.Counter); distinct = collections.defaultdict(dict)
    for b, c, p, t, s, e in U:
        code = '\n'.join(t.split('\n')[s - 1:e]); h = norm(code); k = (b, c)
        if h in train: res[k]['dropped_dup_of_train'] += 1; continue
        o = F.get(sha[p])
        if not o or o['fail']: res[k]['analyzer_fail'] += 1; continue
        fe = {'R:' + str(x['pid']).split('@')[0] for x in o['findings'] if s <= x['line'] <= e}
        fe |= {'RK:' + '.'.join(str(x['pid']).split('@')[1].split('.')[:2]) for x in o['findings'] if s <= x['line'] <= e and '@' in str(x['pid'])}
        tier = TL.TIER_RX.get(c, '^$') != '^$' and any(re.match(TL.TIER_RX[c], f) for f in fe)
        anyr = any(cmap.get(f) == c for f in fe)
        res[k]['n'] += 1; res[k]['tier'] += tier; res[k]['any'] += anyr
        distinct[k][h] = (tier, anyr)
    out = {}
    print('%-10s %-14s %5s %6s %6s %8s %8s | distinct %5s %8s %8s' % ('bench', 'class', 'n', 'dedup', 'fail', 'R tier', 'R any', 'n', 'R tier', 'R any'))
    for k in sorted(res):
        v = res[k]; dv = distinct[k]; n = v['n']; dn = len(dv)
        o = out['%s/%s' % k] = dict(n=n, dropped_dup_of_train=v['dropped_dup_of_train'], analyzer_fail=v['analyzer_fail'],
                                    recall_tier=round(v['tier'] / n, 3) if n else None, recall_any=round(v['any'] / n, 3) if n else None,
                                    distinct_n=dn, distinct_recall_tier=round(sum(a for a, _ in dv.values()) / dn, 3) if dn else None,
                                    distinct_recall_any=round(sum(b for _, b in dv.values()) / dn, 3) if dn else None)
        print('%-10s %-14s %5d %6d %6d %8s %8s | %13d %8s %8s' % (k[0], k[1], n, o['dropped_dup_of_train'], o['analyzer_fail'], o['recall_tier'], o['recall_any'],
              dn, o['distinct_recall_tier'], o['distinct_recall_any']))
    out['_caveat'] = 'SmartBugs-curated and SolidiFI were used for anchor development in 2026-11: development numbers, not independent evidence'
    json.dump(out, open(H + '/out/bench_recall.json', 'w'), indent=1)


if __name__ == '__main__':
    main()
