"""fix_diff_v10_rules.py - per-RULE fix differential for the v10 analyzer (no human, no LLM) on U1 pairs_v3, TRAIN split only.
(val / test / sealed pairs are skipped before anything is read from them.)

For each train pair: run the analyzer (RULES_V10=1, same worker as rules_v10/measure_rules.py) on before_file and after_file.
For each function the fix changed (changed_fns) and each rule R that fired in it BEFORE the fix:
  (a) removed      R does not fire in the same function after the fix
  (b) guarded      R still fires, but the after body adds a guard on the function: more require/assert/if-revert, a new
                   nonReentrant / only* / auth modifier, SafeMath / checked math added, or an `unchecked` block removed
The fix's class is build_pick_v1.map_title(issue_title) (unchanged mapping). Per rule: rate_match = (a+b)/n over fixes whose class is
the rule's class; rate_other = same over fixes of any other class; ratio with Wilson 95% CIs. Removal alone is a lower bound.
A rule with high rate_match and low rate_other tracks the fixed defect; its precision proxy does not depend on negative labels.
  python3 -I pick_by_class/fix_differential_v1/fix_diff_v10_rules.py [--workers 4]
Output: fix_diff_v10_rules.json (+ _work/findings.jsonl.gz cache).
"""
import os, re, sys, json, gzip, math, argparse, hashlib, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D); sys.path.insert(0, D + '/pick_by_class'); sys.path.insert(0, D + '/pick_by_class/rules_v10')
NORM = {'UncheckedCall': 'UnusedReturn', 'IntegerUO': 'IntegerOU'}


def wil(k, n, z=1.96):
    if not n: return [None, None]
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0, c - h), 3), round(min(1, c + h), 3)]


def bodies(text):
    """function name -> list of (start_line, end_line, header, body) using dos_v2.Ctx (same parser as the rules)."""
    import dos_v2 as DV
    out = collections.defaultdict(list)
    try:
        ctx = DV.Ctx(text)
    except Exception:
        return out
    for f in ctx.funcs:
        if f['kind'] != 'function' or not f['name']: continue
        s = f['line0'] + 1; e = s + f['header'].count('\n') + f['body'].count('\n') + 1
        out[f['name']].append((s, e, f['header'], f['body']))
    return out


GUARD = [r'(?:^|[^.\w])(?:require|assert)\s*\(', r'\bif\s*\([^)]*\)\s*(?:\{\s*)?revert\b|\brevert\s+\w+\s*\(',
         r'\.(?:add|sub|mul|div)\s*\(|\bSafeMath\b|\bSafeCast\b|\.toUint\d+\s*\(']
MOD = r'\b(?:nonReentrant|only\w+|auth|requiresAuth|whenNotPaused|lock)\b'


def guard_added(hb, bb, ha, ba):
    tail = lambda h: h.split(')', 1)[-1] if ')' in h else h
    if len(re.findall(MOD, tail(ha))) > len(re.findall(MOD, tail(hb))):
        return True
    if any(len(re.findall(rx, ba)) > len(re.findall(rx, bb)) for rx in GUARD):
        return True
    return 'unchecked' in bb and 'unchecked' not in ba


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--workers', type=int, default=4); a = ap.parse_args()
    import build_pick_v1 as BP
    pairs = []
    for l in gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt'):
        if '"split": "train"' not in l: continue                     # protected splits are never parsed
        r = json.loads(l)
        if r.get('split') != 'train' or not r.get('before_file') or not r.get('after_file'): continue
        c = BP.map_title(r.get('issue_title', '')) or 'OtherLogic'; c = 'UnusedReturn' if c == 'UncheckedCall' else NORM.get(c, c)
        try: ch = json.loads(r['changed_fns'].replace("'", '"')) if isinstance(r['changed_fns'], str) else list(r['changed_fns'] or [])
        except Exception: ch = []
        pairs.append(dict(id=r['file_pair_id'], cls=c, family=r.get('family'), changed=ch, before=r['before_file'], after=r['after_file']))
    print('train pairs', len(pairs), collections.Counter(p['cls'] for p in pairs).most_common(), flush=True)
    W = os.path.join(H, '_work'); os.makedirs(W, exist_ok=True); cache = os.path.join(W, 'findings.jsonl.gz')
    items = {}
    for p in pairs:
        for side in ('before', 'after'):
            t = p[side]; sha = hashlib.sha1(t.encode('utf-8', 'surrogateescape')).hexdigest(); items[sha] = t; p[side + '_sha'] = sha
    F = {}
    if os.path.exists(cache):
        for l in gzip.open(cache, 'rt'):
            o = json.loads(l); F[o['sha']] = o
    todo = [(s, t) for s, t in items.items() if s not in F]
    print('files', len(items), 'to analyze', len(todo), flush=True)
    if todo:
        import measure_rules as MR
        with mp.Pool(a.workers, initializer=MR._init, initargs=({'RULES_V10': '1'}, W + '/tmp'), maxtasksperchild=40) as pool, \
                gzip.open(cache, 'at') as fo:
            for n, o in enumerate(pool.imap_unordered(MR.job, todo, chunksize=2), 1):
                fo.write(json.dumps(o) + '\n'); F[o['sha']] = o
                if n % 200 == 0: print(n, flush=True)
    S = collections.defaultdict(collections.Counter); rule_cls = {}
    for p in pairs:
        fb, fa = F.get(p['before_sha']), F.get(p['after_sha'])
        if not fb or not fa or fb['fail'] or fa['fail'] or not p['changed']: continue
        Bb, Ba = bodies(p['before']), bodies(p['after'])
        for fn in p['changed']:
            if fn not in Bb or fn not in Ba: continue
            (sb, eb, hb, bb), (sa, ea, ha, ba) = Bb[fn][0], Ba[fn][0]
            rb = {str(x['pid']).split('@')[0]: x['cls'] for x in fb['findings'] if sb <= x['line'] <= eb and x.get('cls')}
            ra = {str(x['pid']).split('@')[0] for x in fa['findings'] if sa <= x['line'] <= ea}
            g = guard_added(hb, bb, ha, ba)
            for rid, rc in rb.items():
                rc = NORM.get(rc, rc); rule_cls[rid] = rc
                grp = 'match' if p['cls'] == rc else 'other'
                S[rid][grp + '_n'] += 1
                rm = rid not in ra
                S[rid][grp + '_a'] += rm; S[rid][grp + '_ab'] += rm or g
    out = {}
    for rid, v in S.items():
        mn, on = v['match_n'], v['other_n']
        rm = v['match_ab'] / mn if mn else None; ro = v['other_ab'] / on if on else None
        out[rid] = dict(cls=rule_cls[rid], match_n=mn, match_a=v['match_a'], match_ab=v['match_ab'], rate_match=None if rm is None else round(rm, 3),
                        ci_match=wil(v['match_ab'], mn), other_n=on, other_a=v['other_a'], other_ab=v['other_ab'], rate_other=None if ro is None else round(ro, 3),
                        ci_other=wil(v['other_ab'], on), ratio=None if not rm or not ro else round(rm / ro, 2),
                        disjoint=bool(mn and on and wil(v['match_ab'], mn)[0] > wil(v['other_ab'], on)[1]))
    meta = dict(pairs=len(pairs), split='train only', script_sha256=hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
    json.dump(dict(meta=meta, rules=out), open(os.path.join(H, 'fix_diff_v10_rules.json'), 'w'), indent=1)
    print('%-26s %-13s %6s %5s %5s %6s %-13s %6s %5s %6s %-13s %6s %s' % ('rule', 'class', 'm_n', 'm_a', 'm_ab', 'rate', 'CI', 'o_n', 'o_ab', 'rate', 'CI', 'ratio', 'disjoint'))
    for rid, v in sorted(out.items(), key=lambda kv: (-(kv[1]['match_n'] or 0))):
        if v['match_n'] + v['other_n'] < 5: continue
        print('%-26s %-13s %6d %5d %5d %6s %-13s %6d %5d %6s %-13s %6s %s' % (rid, v['cls'], v['match_n'], v['match_a'], v['match_ab'], v['rate_match'], v['ci_match'],
              v['other_n'], v['other_ab'], v['rate_other'], v['ci_other'], v['ratio'], v['disjoint']))


if __name__ == '__main__':
    main()
