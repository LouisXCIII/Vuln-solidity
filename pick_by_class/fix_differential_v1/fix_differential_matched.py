"""Class-matched fix differential (train split only). For anchor class c: removal rate of c-anchors on functions changed by fixes whose
issue title maps to c (build_pick_v1.map_title, unchanged) vs. by fixes of any other class. Ratio = specificity of the rule to the
defect actually fixed. No labels are created; no protected split is read (pairs_v3 val/test/sealed skipped)."""
import gzip, json, math, collections, sys, os, hashlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
A2C = {'IntegerUO': 'IntegerOU', 'Timestamp': 'Timestamp', 'CallToUnknown': 'CallToUnknown', 'GasException': 'DoSGas', 'UnusedReturn': 'UnusedReturn',
       'DenialOfService': 'DoS', 'Reentrancy': 'Reentrancy', 'MishandledException': 'UnusedReturn', 'WeakAccessMod': 'AccessControl', 'TransactionOrderDependence': 'TOD'}
def wil(k, n, z=1.96):
    if not n: return [None, None]
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d; return [round(c - h, 3), round(c + h, 3)]
pcls = {}
for l in gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt'):
    if '"split": "train"' not in l: continue
    r = json.loads(l)
    if r.get('split') != 'train': continue
    c = BP.map_title(r.get('issue_title', '')) or 'OtherLogic'; c = 'UnusedReturn' if c == 'UncheckedCall' else c
    pcls[r['file_pair_id']] = c
anch = collections.defaultdict(set); changed = set(); keys = set()
for l in gzip.open(D + '/u1/slice_pairs_v2/slices.jsonl.gz', 'rt'):
    r = json.loads(l)
    if r.get('split') != 'train': continue
    k = (r['pair_key'], r['fn']); keys.add(r['pair_key'])
    try: nd = int(r.get('n_diff_lines_inside_strict') or r.get('n_diff_lines_inside') or 0)
    except ValueError: nd = 0
    if r.get('anchor_mode') == 'fn_entry' and nd > 0: changed.add(k)
    if r.get('anchor_mode') == 'analyzer' and r.get('anchor_type') in A2C: anch[(r['pair_key'], r['side'], r['fn'])].add(A2C[r['anchor_type']])
def fp_of(pk):
    if pk in pcls: return pcls[pk]
    base = pk.split('#')[0]
    return pcls.get(base)
miss = sum(fp_of(p) is None for p in keys)
S = collections.defaultdict(collections.Counter)
for (p, f) in changed:
    ic = fp_of(p)
    if ic is None: continue
    b = anch.get((p, 'before', f), set()); a = anch.get((p, 'after', f), set())
    for c in b:
        g = 'match' if ic == c else 'other'; S[c][g + '_n'] += 1; S[c][g + '_rm'] += c not in a
out = {}
print('pairs', len(keys), 'issue class unresolved', miss, '| issue classes', collections.Counter(fp_of(p) for p in keys).most_common(8))
print('%-14s %16s %22s %16s %22s %6s' % ('class', 'matched fixes n', 'removed [CI]', 'other fixes n', 'removed [CI]', 'ratio'))
for c, v in sorted(S.items(), key=lambda x: -x[1]['match_n']):
    rm = v['match_rm'] / v['match_n'] if v['match_n'] else None; ro = v['other_rm'] / v['other_n'] if v['other_n'] else None
    out[c] = dict(match_n=v['match_n'], match_removed=v['match_rm'], rate_match=rm, ci_match=wil(v['match_rm'], v['match_n']),
                  other_n=v['other_n'], other_removed=v['other_rm'], rate_other=ro, ci_other=wil(v['other_rm'], v['other_n']),
                  ratio=None if not rm or not ro else round(rm / ro, 2))
    print('%-14s %16d %6d %.3f %-12s %16d %6d %.3f %-12s %6s' % (c, v['match_n'], v['match_rm'], rm or 0, wil(v['match_rm'], v['match_n']), v['other_n'], v['other_rm'], ro or 0, wil(v['other_rm'], v['other_n']), out[c]['ratio']))
json.dump(dict(meta=dict(split='train only', pairs=len(keys), unresolved=miss, script_sha256=hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16]), classes=out),
          open(H + '/fix_differential_matched_v1.json', 'w'), indent=1)
