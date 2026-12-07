"""GĐ4 pair sets v3 = pairs_v2 / pair_contract + Code4rena mitigation top-up (formal session, u1/c4_mitigation, 2026-12-06).
Rules: mitigation rows enter only if usable (verdict != unmitigated) and not duplicated against pairs_v2 / pair_contract / g1 corpus;
family split: existing families keep the pairs_v2 split, new families keep the split written by the formal session (test / sealed, date rule);
one split per family asserted across both files. Leak audit: train rows whose before/after text (whitespace-normalised) equals any eval
text are dropped (count); new eval families must not appear in train (assert); same-repo train/eval overlap reported.
Output u1/pairs_v3/{pair_contract_v3,pairs_v3}.jsonl.gz + META.json. pair_rows_v2 / H3 untouched (old split, test look pre-registered)."""
import os, re, gzip, json, hashlib, collections
D = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); os.chdir(D); OUT = 'u1/pairs_v3'
rows = lambda p: [json.loads(l) for l in gzip.open(p, 'rt')]
RANK = {'train': 0, 'val': 1, 'test': 2, 'sealed': 3}; st = collections.Counter(); TOK = re.compile(r'[A-Za-z_]\w*|\d+|[^\s\w]')   # same token regex as build_pairs_v2 dlen_rel
PC, V2 = rows('u1/pairs_v2/pair_contract.jsonl.gz'), rows('u1/pairs_v2/pairs_v2.jsonl.gz')
MC, MF = rows('u1/c4_mitigation/c4mit_contract.jsonl.gz'), rows('u1/c4_mitigation/c4mit_fn_pairs.jsonl.gz')
fsplit = {}
for r in PC + V2: fsplit.setdefault(r['family'], r['split']); assert fsplit[r['family']] == r['split'], r['family']
CONTRACT = re.compile(r'^\s*(?:abstract\s+)?(contract|library|interface)\s+([A-Za-z_]\w*)', re.M)
for r in PC: r.setdefault('verdict', None); r.setdefault('usable', True); r['source_set'] = 'v2'
for r in V2: r.setdefault('verdict', None); r.setdefault('usable', True); r['source_set'] = 'v2'
# ---- file level
fn_by_file = collections.defaultdict(list)
for r in MF: fn_by_file[(r['event'], r['before_file_sha256'])].append(r)
newC = []
for r in MC:
    if not r['usable']: st['mit_contract_unusable'] += 1; continue
    if any(r['dup'].values()): st['mit_contract_dup'] += 1; continue
    fam = r['family']; sp = fsplit.get(fam, r['split'])
    if fam in fsplit and fsplit[fam] != r['split']: st['mit_family_split_overridden_by_v2'] += 1
    fsplit.setdefault(fam, sp); fns = fn_by_file.get((r['event'], r['before_file_sha256']), [])
    newC.append(dict(file_pair_id=hashlib.sha1(('%s|%s|%s' % (r['event'], ','.join(r['finding_ids']), r['before_path'])).encode()).hexdigest()[:16],
                     source='c4_mitigation', source_set='c4mit', contest=r['event'], parent_contest=r['parent_contest'], repo=r['repo'], family=fam, date=r['date'], split=sp,
                     before_path=r['before_path'], before_ref=r['base_sha'], after_ref=r['head_sha'], before_file_sha256=r['before_file_sha256'],
                     issue_title=' '.join(r['finding_ids'])[:200], kinds=sorted({f['kind'] for f in fns}) or ['file_only'], changed_fns=sorted({f['fn'] for f in fns}),
                     fix_complete_in_file=r['fix_complete_in_file'], trivial_change=r['trivial_change'], n_contracts=len(CONTRACT.findall(r['before_file'])),
                     target_contract=next((f['contract_name'] for f in fns if f.get('contract_name')), None), before_file=r['before_file'], after_file=r['after_file'],
                     ntok_before=r['ntok_before'], dlen_rel=r['dlen_rel'], dlen_stratum=r['dlen_stratum'], diff_lines=r['diff_lines'], verdict=r['verdict'], usable=True))
for r in newC: r['split'] = fsplit[r['family']]
# ---- function level
h = lambda t: hashlib.md5(re.sub(r'\s+', ' ', t).encode()).hexdigest()
v2_text = {h(r[k]) for r in V2 for k in ('before_fn', 'after_fn')}; v2_key = {(r['before_file_sha256'], r['fn']) for r in V2}
newF = []
for r in MF:
    if not r['usable']: st['mit_fn_unusable'] += 1; continue
    if (r['before_file_sha256'], r['fn']) in v2_key or h(r['before_fn']) in v2_text and h(r['after_fn']) in v2_text: st['mit_fn_dup_vs_v2'] += 1; continue
    r = dict(r); r['source_set'] = 'c4mit'; r['split'] = fsplit.setdefault(r['family'], r['split']); r.setdefault('date', r['contest'][:7])
    nb, na = len(TOK.findall(r['before_fn'])), len(TOK.findall(r['after_fn'])); r['dlen_rel_chars_delivered'] = r['dlen_rel']; r['dlen_rel'] = (na - nb) / max(1, nb); r['ntok_before'] = nb; newF.append(r)
C_all, F_all = PC + newC, V2 + newF
# ---- leak audit (both files): train text equal to any eval text -> drop train row
def audit(R, keys, name):
    ev = {h(r[k]) for r in R if r['split'] != 'train' for k in keys}
    keep = [r for r in R if not (r['split'] == 'train' and any(h(r[k]) in ev for k in keys))]
    st[name + '_train_dropped_text_identical_to_eval'] = len(R) - len(keep)
    ev_fam = {r['family'] for r in keep if r['split'] != 'train'}; assert not any(r['family'] in ev_fam for r in keep if r['split'] == 'train')
    ev_repo = {r['repo'] for r in keep if r['split'] != 'train' and r['repo']}
    st[name + '_same_repo_train_vs_eval'] = len({r['repo'] for r in keep if r['split'] == 'train' and r['repo'] in ev_repo})
    return keep
C_all = audit(C_all, ('before_file', 'after_file'), 'contract'); F_all = audit(F_all, ('before_fn', 'after_fn'), 'fn')
for p, R in (('pair_contract_v3.jsonl.gz', C_all), ('pairs_v3.jsonl.gz', F_all)):
    with gzip.open('%s/%s' % (OUT, p), 'wt') as f:
        for r in R: f.write(json.dumps(r) + '\n')
prim = [r for r in C_all if r['fix_complete_in_file'] and not r['trivial_change']]
strat = lambda r: 'le10' if abs(r['dlen_rel']) <= .1 else ('fix_longer' if r['dlen_rel'] > 0 else 'fix_shorter')
meta = dict(stats=dict(st), contract=dict(n=len(C_all), n_new=len([r for r in C_all if r['source_set'] == 'c4mit']), per_split=dict(collections.Counter(r['split'] for r in C_all)),
            primary_per_split=dict(collections.Counter(r['split'] for r in prim)), primary_le10_per_split=dict(collections.Counter(r['split'] for r in prim if r['dlen_stratum'] == 'le10')),
            primary_le10_test_by_set=dict(collections.Counter(r['source_set'] for r in prim if r['dlen_stratum'] == 'le10' and r['split'] == 'test'))),
            fn=dict(n=len(F_all), n_new=len([r for r in F_all if r['source_set'] == 'c4mit']), per_split=dict(collections.Counter(r['split'] for r in F_all)),
            gold_single_le10_per_split=dict(collections.Counter(r['split'] for r in F_all if r['kind'] != 'multi' and strat(r) == 'le10')),
            test_gold_single_le10_by_set=dict(collections.Counter(r['source_set'] for r in F_all if r['kind'] != 'multi' and strat(r) == 'le10' and r['split'] == 'test'))),
            families={sp: len({r['family'] for r in C_all + F_all if r['split'] == sp}) for sp in RANK},
            new_families={sp: sorted({r['family'] for r in newC + newF if r['split'] == sp} - {r['family'] for r in PC + V2}) for sp in ('test', 'sealed', 'train')},
            inputs={p: hashlib.sha256(open(p, 'rb').read()).hexdigest() for p in ('u1/pairs_v2/pair_contract.jsonl.gz', 'u1/pairs_v2/pairs_v2.jsonl.gz', 'u1/c4_mitigation/c4mit_contract.jsonl.gz', 'u1/c4_mitigation/c4mit_fn_pairs.jsonl.gz')},
            dlen_definition='dlen_rel = (ntok_after - ntok_before) / ntok_before with the pairs_v2 token regex for ALL function rows (c4mit rows recomputed; delivered char-based value kept as dlen_rel_chars_delivered); file rows as delivered by their builders (token regex)',
            formal_verification='2026-12-06 ml-dsa-performance-measurement: first merge (shas 9b3d944f / 0c95251e) recounted identical; 0 families with >1 split; 0 train text identical to eval; 0 of 1,252 eval functions as substrings of any train file; re-verification of this dlen-fixed build pending',
            sha256={p: hashlib.sha256(open('%s/%s' % (OUT, p), 'rb').read()).hexdigest() for p in ('pair_contract_v3.jsonl.gz', 'pairs_v3.jsonl.gz')})
json.dump(meta, open(OUT + '/META.json', 'w'), indent=1); print(json.dumps(meta, indent=1))
