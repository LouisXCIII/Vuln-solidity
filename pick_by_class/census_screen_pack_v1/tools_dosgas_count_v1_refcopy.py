"""dosgas_count_v1.py (2026-12-24) - authoritative union-gate cluster count + leak screen for the 292
DOSGAS_SWC128_TIGHT candidates (fnentry_pool/dosgas_tight_candidates.json). COUNT-ONLY: no pick, no carve,
no labels, no weights; train/val untouched. Same two-layer standard as ts_carve_v1: hash-level (sealed file
sha / norm sha1 / function_key, held addresses) AND code-level union-gate (exact|abstract hash | 4-gram
J>=0.5 MinHash/LSH) against CGT holdout, val (functions re-extracted from solvuln sources) and the rated
DoS eval-gold slice (dos_clean_flags). Output: dhl_lab/dosgas_tight_count_v1.json (counts + ids only).
  nice -n 19 /home/lvnhuong/anaconda3/bin/python3 dosgas_count_v1.py
"""
import os, re, sys, json, gzip, collections

D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
os.chdir(D)
sys.path.insert(0, os.path.join(D, 'pick_by_class/release_weak_v1')); sys.path.insert(0, D)
import cgt_closed_removal as X
import build_sealed_test as B

LAB = '/home/deployer/Desktop/dhl_lab/'
SRC = '/home/deployer/Desktop/solvuln_pack/sources/'

def code_of(txt, fn):
    if not fn: return None
    pat = re.compile(r'\bfunction\s+%s\s*\(' % re.escape(fn)) if fn != 'constructor' else re.compile(r'\bconstructor\s*\(')
    return next((b for b in X.fns(txt) if pat.search(b)), None)

def jac(a, b): return len(a & b) / max(1, len(a | b))

# ---- candidates
cands = json.load(open(LAB + 'fnentry_pool/dosgas_tight_candidates.json'))
drop = collections.Counter(); items = []
for c in cands:
    if not c.get('fn'): drop['null_fn'] += 1; continue
    p = SRC + c['sha'] + '.sol'
    txt = open(p, encoding='utf-8', errors='ignore').read() if os.path.exists(p) else ''
    code = code_of(txt, c['fn']) if txt else None
    if not code: drop['no_code'] += 1; continue
    t = X.toks(code)
    if len(t) < 4: drop['too_short'] += 1; continue
    items.append(dict(sha=c['sha'], fn=c['fn'], sh=X.sh(t), filetxt=txt))
print('candidates %d -> with code %d %s' % (len(cands), len(items), dict(drop)), flush=True)

# ---- self union-gate clustering
idx = collections.defaultdict(list)
for j, c in enumerate(items):
    m = X.mh(c['sh'])
    for b in range(X.B): idx[(b, m[b * X.RW:(b + 1) * X.RW].tobytes())].append(j)
parent = list(range(len(items)))
def find(a):
    while parent[a] != a: parent[a] = parent[parent[a]]; a = parent[a]
    return a
for key, js in idx.items():
    for j in js[1:]:
        a, b2 = find(js[0]), find(j)
        if a != b2 and jac(items[js[0]]['sh'], items[j]['sh']) >= 0.5: parent[b2] = a
clusters = collections.defaultdict(list)
for j in range(len(items)): clusters[find(j)].append(j)
print('union-gate clusters:', len(clusters), '(peer abstract-distinct claim: 145)', flush=True)

# ---- exclusion pools
sealed = collections.defaultdict(set)
for l in open('external_benchmarks/sealed_test_v1/sealed_hashes.txt'):
    if l.startswith('#') or not l.strip(): continue
    p = l.rstrip('\n').split('\t'); sealed[p[0]].add(p[1])
held = [a.strip().lower() for a in open(LAB + 'held_addresses.txt') if a.strip().startswith('0x')]

def keepset(p):
    v = json.load(open(p, encoding='utf-8'))
    return {t for t in v.get('TOKEN', v) if re.fullmatch(r'[A-Za-z_$][\w$]*', t) and not re.fullmatch(r'(?:VAR|FUNC)_\d+', t)}
KS = [keepset(os.path.join(D, 'external_benchmarks/handlabel_slices_deployer/vocab_run.json')),
      keepset(os.path.join(D, 'external_benchmarks/_runs/regen_eval_gold2/vocab_run.json'))]

cgt_sh = []
for a in map(json.loads, open(X.ANCH)):
    p = X.CGT + a['fp_sol'] + '.sol'
    if not os.path.exists(p): continue
    try: srct = X.CP.rd(p)
    except Exception: continue
    for code in X.fns(srct):
        t = X.toks(code)
        if len(t) < X.MINTOK: continue
        cgt_sh.append(X.sh(t))
print('cgt fns:', len(cgt_sh), flush=True)

vkeys = collections.defaultdict(set)
for l in gzip.open('pick_by_class/release_weak_v2/v23/val.jsonl.gz', 'rt'):
    r = json.loads(l); vkeys[r['content_sha256']].add((r.get('fn') or [None])[0])
val_sh = []
for sha, fns in vkeys.items():
    p = SRC + sha + '.sol'
    if not os.path.exists(p): continue
    txt = open(p, encoding='utf-8', errors='ignore').read()
    for fn in fns:
        if not fn: continue
        code = code_of(txt, fn)
        if not code: continue
        t = X.toks(code)
        if len(t) >= 4: val_sh.append(X.sh(t))
print('val fns extracted:', len(val_sh), flush=True)

# rated DoS eval-gold slice: dos_clean_flags (code from out_v24_clean addon rows, else sources)
addon_codes = {}
for l in gzip.open('out_v24_clean/addon_checked.jsonl.gz', 'rt'):
    r = json.loads(l)
    if r['cls'] == 'DoS': addon_codes[(r['sha'], r['func'])] = r['code']
dos_sh = []; dos_miss = 0
for x in json.load(open(LAB + 'fnentry_pool/dos_clean_flags.json')):
    sha, fn = x['sha'], x.get('fn') or x.get('func')
    code = addon_codes.get((sha, fn))
    if code is None:
        p = SRC + sha + '.sol'
        code = code_of(open(p, encoding='utf-8', errors='ignore').read(), fn) if os.path.exists(p) else None
    if not code: dos_miss += 1; continue
    t = X.toks(code)
    if len(t) >= 4: dos_sh.append(X.sh(t))
print('dos eval-gold fns:', len(dos_sh), 'missing:', dos_miss, flush=True)

def mkidx(pool):
    g = collections.defaultdict(list)
    for j, s in enumerate(pool):
        m = X.mh(s)
        for b in range(X.B): g[(b, m[b * X.RW:(b + 1) * X.RW].tobytes())].append(j)
    return g
cgt_idx, vidx, didx = mkidx(cgt_sh), mkidx(val_sh), mkidx(dos_sh)

def gate_hit(s, gidx, pool):
    m = X.mh(s); cand = set()
    for b in range(X.B): cand.update(gidx.get((b, m[b * X.RW:(b + 1) * X.RW].tobytes()), ()))
    return any(jac(s, pool[j]) >= 0.5 for j in cand)

clean = []
for root, js in clusters.items():
    rep = items[js[0]]; reasons = []
    if gate_hit(rep['sh'], cgt_idx, cgt_sh): reasons.append('holdout')
    if gate_hit(rep['sh'], vidx, val_sh): reasons.append('val')
    if gate_hit(rep['sh'], didx, dos_sh): reasons.append('dos_evalgold')
    txt = rep.get('filetxt', '')
    if txt:
        if rep['sha'] in sealed['file_sha256'] or rep['sha'] in sealed['file_sha256_original']: reasons.append('sealed_sha')
        nh = B.norm_hash(txt)
        if nh in sealed['file_norm_sha1'] or nh in sealed['context_file_norm_sha1']: reasons.append('sealed_norm')
        try:
            for keep in KS:
                _, _, fns_meta = B.analyse_text(txt, keep)
                if any(f.get('name') == rep['fn'] and f.get('key') in sealed['function_key'] for f in fns_meta):
                    reasons.append('sealed_fnkey'); break
        except Exception: pass
        low = txt.lower()
        if any(a in low for a in held): reasons.append('held_addr')
    if reasons: drop['excl:' + '+'.join(sorted(set(reasons)))] += 1
    else: clean.append(js)
print('clean clusters:', len(clean), dict(drop), flush=True)

out = dict(rule='DOSGAS_SWC128_TIGHT', candidates=len(cands), with_code=len(items),
           clusters_total=len(clusters), clusters_clean=len(clean), drops=dict(drop),
           clean_reps=[dict(sha=items[js[0]]['sha'], fn=items[js[0]]['fn'], members=len(js)) for js in clean],
           note='COUNT-ONLY, no carve/labels/weights; union-gate exact|abstract|4gram J>=0.5; screened vs '
                'CGT holdout + v23 val + rated DoS eval-gold slice + sealed hashes + held addresses')
json.dump(out, open(LAB + 'dosgas_tight_count_v1.json', 'w'), indent=1)
print('clusters_total %d | clusters_clean %d -> %s' % (len(clusters), len(clean), LAB + 'dosgas_tight_count_v1.json'))
