"""Pair set v2 (plan KE_HOACH_DOT_PHA GĐ1, unreviewed by the formal session; schema fields requested by it) from the existing
function-pair extractions (Sherlock L2 + C4/GiANT L2).
- kind: gold (changed fn is the fn the finding cites in labels.json, title-join as build_pair_slices), single (the fix changed exactly
  one fn, uncited), multi (several changed, uncited; TRAIN-only).
- text: before_fn / after_fn with comments stripped on BOTH sides (headline rule, u1_common.strip_comments), names + constants kept.
- before-file coordinates: fn_start_line/fn_end_line from the extractor's vuln_lines; diff_lines = [[s,e],...] ranges of changed /
  deleted before-lines (unified diff of the stripped function, offset to the file); contract_name = nearest enclosing
  `contract|library|abstract contract|interface X` above fn_start_line in the before file; before_file_sha256 over the before text.
- split: the unified qaqcf family split (sealed > test > val > train) so unit-level and pair-level tests share families; families
  unseen in qaqcf: sealed if contest date >= 2025-01 else train. Near-dup union-find: pairs whose before_fn token-3gram Jaccard >= 0.7
  across different families merge those families to the most protected split (count reported).
- leak audit: train rows token-identical (before or after) to any eval row are dropped (count); same repo across train/eval reported.
Output u1/pairs_v2/pairs_v2.jsonl.gz + META.json. Run: python3 u1/build_pairs_v2.py"""
import os, sys, re, gzip, json, glob, hashlib, collections, difflib
D = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); os.chdir(D); sys.path.insert(0, D + '/cloud_train/kaggle_headline/dataset')
from u1_common import strip_comments, has_comment
OUT = 'u1/pairs_v2'; os.makedirs(OUT, exist_ok=True)
nt = lambda s: re.sub(r'[^a-z0-9]+', ' ', re.sub(r'^#\s*issue\s+[hm]-\d+:\s*', '', (s or '').lower())).strip()
TOK = re.compile(r'[A-Za-z_]\w*|\d+|[^\s\w]')
fam_of = lambda c: re.sub(r'-(judging|v\d+|\d+)$', '', re.sub(r'^\d{4}-\d{2}(-\d{2})?-', '', c.lower()))
def date_of(c): m = re.match(r'(\d{4}-\d{2})', c); return m.group(1) if m else None
CONTRACT = re.compile(r'^\s*(?:abstract\s+)?(contract|library|interface)\s+([A-Za-z_]\w*)')
cited = collections.defaultdict(set)
for src in ('sherlock', 'code4rena'):
    for d in glob.glob('external_benchmarks/raw_downloads/audit_contests/%s/*@*' % src):
        c = d.split('/')[-1].split('@')[0]
        for x in json.load(open(d + '/labels.json')):
            if x.get('function') and str(x['function']) != 'None': cited[(c, nt(x.get('title'))[:80])].add((os.path.basename(x.get('file') or ''), x['function']))
# before/after FILE texts: (contest, title[:200], filename) -> (before, after, before_ref, after_ref)
full = {}
for fp in glob.glob('pairs_full/*.json') + glob.glob('u1/pairs_c4/full/*.json'):
    j = json.load(open(fp))
    for x in j.get('files', []):
        if x.get('before') and x.get('after'): full[(j['contest'], (j.get('title') or '')[:200], x['filename'])] = x
def ldjson(p, default_src):
    out = []
    for l in open(p):
        r = json.loads(l); r.setdefault('source', default_src); out.append(r)
    return out
P = ldjson('u1/L2_pairs.jsonl', 'sherlock') + ldjson('u1/L2_pairs_c4giant.jsonl', 'c4')
iss = collections.defaultdict(list)
for p in P: iss[(p['contest'], p['title'])].append(p)
rows = []; st = collections.Counter()
for (c0, t), v in iss.items():
    c = c0.replace('-judging', ''); fs = cited.get((c, nt(t)[:80]), set()); changed = {(p['file'], p['fn']) for p in v}
    for p in v:
        b, a = strip_comments(p['vuln']), strip_comments(p['fixed']); assert not has_comment(b) and not has_comment(a)
        if re.sub(r'\s+', '', b) == re.sub(r'\s+', '', a): st['dropped_identical_after_strip'] += 1; continue
        nb, na = len(TOK.findall(b)), len(TOK.findall(a))
        kind = 'gold' if (os.path.basename(p['file']), p['fn']) in fs else ('single' if len(changed) == 1 else 'multi')
        vl = p.get('vuln_lines'); vl = json.loads(vl) if isinstance(vl, str) else vl; s_line = int(vl[0]) if vl else None; e_line = int(vl[1]) if vl and len(vl) > 1 else None
        # diff ranges on before-file coordinates (stripped text keeps line count: strip_comments preserves newlines of removed comments)
        bl, al = b.split('\n'), a.split('\n'); rng = []; cur = None
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, bl, al, autojunk=False).get_opcodes():
            if tag == 'equal': continue
            lo = (s_line or 1) + i1; hi = (s_line or 1) + max(i1, i2 - 1)
            if cur and lo <= cur[1] + 1: cur[1] = max(cur[1], hi)
            else: cur = [lo, hi]; rng.append(cur)
        fx = full.get((c0, (t or '')[:200], p['file'])) or {}
        bf = fx.get('before'); contract = None
        if bf and s_line:
            for ln in reversed(bf.split('\n')[:s_line]):
                m = CONTRACT.match(ln)
                if m: contract = m.group(2); break
        rows.append(dict(pid=p['pid'], file_pair_id=hashlib.sha1(('%s|%s|%s' % (c0, t, p['file'])).encode()).hexdigest()[:16], source=p['source'], contest=c0,
                         repo=p.get('repo'), family=fam_of(c), date=date_of(c), issue_title=(t or '').strip()[:200], kind=kind,
                         before_path=p['file'], after_path=p['file'], before_ref=p.get('before_ref') or fx.get('before_ref'), after_ref=p.get('after_ref') or fx.get('after_ref'),
                         before_file_sha256=hashlib.sha256(bf.encode()).hexdigest() if bf else None, contract_name=contract, fn=p['fn'],
                         fn_start_line=s_line, fn_end_line=e_line, before_fn=b, after_fn=a, diff_lines=rng, dlen_rel=(na - nb) / max(1, nb), ntok_before=nb))
        st['has_before_file'] += bool(bf); st['has_contract_name'] += bool(contract)
# ---- unified family split from qaqcf
RANK = {'train': 0, 'val': 1, 'test': 2, 'sealed': 3}; fsplit = {}
for sp in RANK:
    for l in gzip.open('u1/qaqcf/%s.jsonl.gz' % sp, 'rt'):
        f = json.loads(l)['family']
        if f not in fsplit or RANK[sp] > RANK[fsplit[f]]: fsplit[f] = sp
unseen = collections.Counter()
for r in rows:
    if r['family'] not in fsplit: fsplit[r['family']] = 'sealed' if (r['date'] or '') >= '2025-01' else 'train'; unseen[fsplit[r['family']]] += 1
# ---- near-dup union-find across families (before_fn token 3-gram Jaccard >= 0.7)
def sh(t): toks = TOK.findall(t); return {tuple(toks[i:i + 3]) for i in range(len(toks) - 2)}
S = [sh(r['before_fn']) for r in rows]; fams = sorted({r['family'] for r in rows}); parent = {f: f for f in fams}
def find(x):
    while parent[x] != x: parent[x] = parent[parent[x]]; x = parent[x]
    return x
merged = 0; order = sorted(range(len(rows)), key=lambda i: len(S[i]))
for ii, i in enumerate(order):
    if not S[i]: continue
    for j in order[ii + 1:]:
        if len(S[j]) > len(S[i]) / 0.7: break
        if rows[i]['family'] == rows[j]['family']: continue
        if len(S[i] & S[j]) / len(S[i] | S[j]) >= 0.7 and find(rows[i]['family']) != find(rows[j]['family']):
            parent[find(rows[i]['family'])] = find(rows[j]['family']); merged += 1
repo_fams = collections.defaultdict(set)   # same repo across families (fork / update contests) -> one group
for r in rows:
    if r['repo']: repo_fams[r['repo']].add(r['family'])
repo_merges = 0
for fs_ in repo_fams.values():
    fs_ = sorted(fs_)
    for f in fs_[1:]:
        if find(f) != find(fs_[0]): parent[find(f)] = find(fs_[0]); repo_merges += 1
groups = collections.defaultdict(set)
for f in fams: groups[find(f)].add(f)
for g in groups.values():
    top = max((fsplit[f] for f in g), key=lambda s: RANK[s])
    for f in g: fsplit[f] = top
for r in rows: r['split'] = fsplit[r['family']]
# ---- leak audit
h = lambda t: hashlib.md5(re.sub(r'\s+', ' ', t).encode()).hexdigest()
ev_text = {h(r[k]) for r in rows if r['split'] != 'train' for k in ('before_fn', 'after_fn')}
ev_repo = {r['repo'] for r in rows if r['split'] != 'train' and r['repo']}
leak = {r['pid'] for r in rows if r['split'] == 'train' and (h(r['before_fn']) in ev_text or h(r['after_fn']) in ev_text)}
leak_repo = sorted({r['repo'] for r in rows if r['split'] == 'train' and r['repo'] in ev_repo})
rows = [r for r in rows if r['pid'] not in leak]; st['train_dropped_text_identical_to_eval'] = len(leak)
with gzip.open(OUT + '/pairs_v2.jsonl.gz', 'wt') as f:
    for r in rows: f.write(json.dumps(r) + '\n')
strat = lambda r: 'le10' if abs(r['dlen_rel']) <= .1 else ('fix_longer' if r['dlen_rel'] > 0 else 'fix_shorter')
tab = collections.Counter((r['split'], r['kind'], strat(r)) for r in rows)
meta = dict(n=len(rows), stats=dict(st), unseen_families_assigned=dict(unseen), neardup_family_merges=merged, same_repo_family_merges=repo_merges, same_repo_train_vs_eval_after=leak_repo,
            families={sp: len({r['family'] for r in rows if r['split'] == sp}) for sp in RANK},
            test_gold_single_le10=sum(1 for r in rows if r['split'] == 'test' and r['kind'] != 'multi' and strat(r) == 'le10'),
            table={'%s|%s|%s' % k: v for k, v in sorted(tab.items())},
            sha256=hashlib.sha256(open(OUT + '/pairs_v2.jsonl.gz', 'rb').read()).hexdigest())
json.dump(meta, open(OUT + '/META.json', 'w'), indent=1); print(json.dumps(meta, indent=1))
