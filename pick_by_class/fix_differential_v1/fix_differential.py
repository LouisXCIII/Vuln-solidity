"""Fix-differential evidence for analyzer anchors (no human, no LLM): on U1 fix pairs (TRAIN split only; val/test/sealed are protected and
never read), for each analyzer anchor class: among functions CHANGED by the fix, how often does an anchor present before the fix disappear
after it ("removed"), versus functions NOT changed (control). A rule that tracks the fixed defect is removed far more often on changed
functions than on unchanged ones. Reports removal rates with Wilson CI and the differential lift = removal_changed / removal_unchanged.
Input u1/slice_pairs_v2/slices.jsonl.gz (analyzer units; v9 analyzer flags, as built). Output fix_differential_v1.json."""
import gzip, json, math, collections, hashlib, os
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
def wil(k, n, z=1.96):
    if not n: return [None, None]
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d; return [round(c - h, 3), round(c + h, 3)]
anch = collections.defaultdict(set)      # (pair, side, fn) -> anchor classes
changed = set()                          # (pair, fn) changed by the fix (diff lines inside a unit of that fn on either side)
fam = {}
for l in gzip.open(D + '/u1/slice_pairs_v2/slices.jsonl.gz', 'rt'):
    r = json.loads(l)
    if r.get('split') != 'train': continue
    k = (r['pair_key'], r['fn']); fam[r['pair_key']] = r.get('family')
    try: nd = int(r.get('n_diff_lines_inside_strict') or r.get('n_diff_lines_inside') or 0)
    except ValueError: nd = 0
    if r.get('anchor_mode') == 'fn_entry' and nd > 0: changed.add(k)
    if r.get('anchor_mode') == 'analyzer' and r.get('anchor_type') not in (None, 'None', 'DeclarationWindow'):
        anch[(r['pair_key'], r['side'], r['fn'])].add(r['anchor_type'])
S = collections.defaultdict(collections.Counter)
fns = {(p, f) for (p, s, f) in anch}
for (p, f) in fns:
    b = anch.get((p, 'before', f), set()); a = anch.get((p, 'after', f), set()); grp = 'changed' if (p, f) in changed else 'unchanged'
    for c in b:
        S[c][grp + '_before'] += 1; S[c][grp + '_removed'] += c not in a
    for c in a - b: S[c][grp + '_added'] += 1
out = {}
for c, v in sorted(S.items(), key=lambda x: -x[1]['changed_before']):
    rc = v['changed_removed'] / v['changed_before'] if v['changed_before'] else None
    ru = v['unchanged_removed'] / v['unchanged_before'] if v['unchanged_before'] else None
    out[c] = dict(changed_before=v['changed_before'], changed_removed=v['changed_removed'], removal_changed=None if rc is None else round(rc, 3),
                  ci_changed=wil(v['changed_removed'], v['changed_before']), unchanged_before=v['unchanged_before'], unchanged_removed=v['unchanged_removed'],
                  removal_unchanged=None if ru is None else round(ru, 4), lift=None if not rc or not ru else round(rc / ru, 1),
                  added_on_changed=v['changed_added'])
meta = dict(pairs=len({p for p, _ in fns}), families=len(set(fam.values())), changed_fns=len(changed), split='train only',
            script_sha256=hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16])
json.dump(dict(meta=meta, classes=out), open(H + '/fix_differential_v1.json', 'w'), indent=1)
print(meta)
print('%-26s %8s %8s %16s %9s %9s %6s' % ('anchor class', 'chg_bef', 'removed', 'rate [CI]', 'unchg_bef', 'unchg_rm', 'lift'))
for c, v in out.items():
    print('%-26s %8d %8d %6s %-10s %9d %9d %6s' % (c, v['changed_before'], v['changed_removed'], v['removal_changed'], v['ci_changed'], v['unchanged_before'], v['unchanged_removed'], v['lift']))
