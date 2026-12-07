"""pair_contract (plan §8c, formal rules 1-4): contract/file-level fix pairs from the fetched file pairs (pairs_full Sherlock +
u1/pairs_c4/full C4). Unit = whole before-file vs after-file of one audited fix (one row per (issue, file)); comments stripped both
sides, names + constants kept. Split / family / kinds from pairs_v2 (same unified family split; kinds = kinds of the function pairs
living in this file for this issue; none -> 'file_only').
Rule 1: identical-after-strip pairs dropped; `trivial_change` = every changed line is import / pragma / SPDX (kept, flagged).
Rule 2: `fix_complete_in_file` (the fix touched only this file) vs multi-file; primary metric uses fix_complete_in_file only.
Rule 3: `n_contracts` (contract|library|interface decls in the before file) and `target_contract` (contract holding a cited/changed fn).
Rule 4: |dlen| strata (<=10% / fix_longer / fix_shorter); ntok p50/p90/p99 and share <= 4k/6k/8k; truncation (if any) must cut the
        file TAIL on both sides identically, never around the diff (reported as n_needing_truncation per budget).
diff_lines = changed/deleted before-file line ranges. Output u1/pairs_v2/pair_contract.jsonl.gz + pair_contract_META.json."""
import os, sys, re, gzip, json, glob, hashlib, collections, difflib
import numpy as np
D = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); os.chdir(D); sys.path.insert(0, D + '/cloud_train/kaggle_headline/dataset')
from u1_common import strip_comments, has_comment
OUT = 'u1/pairs_v2'; TOK = re.compile(r'[A-Za-z_]\w*|\d+|[^\s\w]')
CONTRACT = re.compile(r'^\s*(?:abstract\s+)?(contract|library|interface)\s+([A-Za-z_]\w*)')
TRIVIAL = re.compile(r'^\s*(import\b|pragma\b|//\s*SPDX|$)')
fam_of = lambda c: re.sub(r'-(judging|v\d+|\d+)$', '', re.sub(r'^\d{4}-\d{2}(-\d{2})?-', '', c.replace('-judging', '').lower()))
def date_of(c): m = re.match(r'(\d{4}-\d{2})', c); return m.group(1) if m else None
V2 = [json.loads(l) for l in gzip.open(OUT + '/pairs_v2.jsonl.gz', 'rt')]
fsplit = {r['family']: r['split'] for r in V2}
by_fp = collections.defaultdict(list)
for r in V2: by_fp[r['file_pair_id']].append(r)
rows = []; st = collections.Counter()
for src, pat in (('sherlock', 'pairs_full/*.json'), ('c4', 'u1/pairs_c4/full/*.json')):
    for fp in glob.glob(pat):
        j = json.load(open(fp)); files = [x for x in j.get('files', []) if x.get('before') and x.get('after')]
        for x in files:
            b, a = strip_comments(x['before']), strip_comments(x['after']); assert not has_comment(b) and not has_comment(a)
            if re.sub(r'\s+', '', b) == re.sub(r'\s+', '', a): st['dropped_identical_after_strip'] += 1; continue
            fid = hashlib.sha1(('%s|%s|%s' % (j['contest'], j.get('title') or '', x['filename'])).encode()).hexdigest()[:16]
            fns = by_fp.get(fid, []); fam = fam_of(j['contest'])
            if fam not in fsplit: fsplit[fam] = 'sealed' if (date_of(j['contest']) or '') >= '2025-01' else 'train'; st['unseen_family->' + fsplit[fam]] += 1
            bl, al = b.split('\n'), a.split('\n'); rng = []; cur = None; changed = []
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, bl, al, autojunk=False).get_opcodes():
                if tag == 'equal': continue
                changed += bl[i1:i2] + al[j1:j2]
                lo, hi = i1 + 1, max(i1, i2 - 1) + 1
                if cur and lo <= cur[1] + 1: cur[1] = max(cur[1], hi)
                else: cur = [lo, hi]; rng.append(cur)
            trivial = all(TRIVIAL.match(l) for l in changed)
            decls = [m.group(2) for ln in bl for m in [CONTRACT.match(ln)] if m]
            target = next((r['contract_name'] for r in fns if r.get('contract_name')), None)
            nb, na = len(TOK.findall(b)), len(TOK.findall(a)); dl = (na - nb) / max(1, nb)
            rows.append(dict(file_pair_id=fid, source=src, contest=j['contest'], repo=x.get('repo') or (fns[0]['repo'] if fns else None), family=fam,
                             date=date_of(j['contest']), split=fsplit[fam], before_path=x['filename'], before_ref=x.get('before_ref'), after_ref=x.get('after_ref'),
                             before_file_sha256=hashlib.sha256(x['before'].encode()).hexdigest(), issue_title=(j.get('title') or '').strip()[:200],
                             kinds=sorted({r['kind'] for r in fns}) or ['file_only'], changed_fns=sorted({r['fn'] for r in fns}),
                             fix_complete_in_file=len(files) == 1, trivial_change=trivial, n_contracts=len(decls), target_contract=target,
                             before_file=b, after_file=a, ntok_before=nb, dlen_rel=dl,
                             dlen_stratum='le10' if abs(dl) <= .1 else ('fix_longer' if dl > 0 else 'fix_shorter'), diff_lines=rng))
# leak audit: train files text-identical (before or after) to any eval file -> dropped
h = lambda t: hashlib.md5(re.sub(r'\s+', ' ', t).encode()).hexdigest()
ev = {h(r[k]) for r in rows if r['split'] != 'train' for k in ('before_file', 'after_file')}
keep = [r for r in rows if not (r['split'] == 'train' and (h(r['before_file']) in ev or h(r['after_file']) in ev))]
st['train_dropped_text_identical_to_eval'] = len(rows) - len(keep); rows = keep
with gzip.open(OUT + '/pair_contract.jsonl.gz', 'wt') as f:
    for r in rows: f.write(json.dumps(r) + '\n')
nt = np.array([max(r['ntok_before'], len(TOK.findall(r['after_file']))) for r in rows])
prim = [r for r in rows if r['fix_complete_in_file'] and not r['trivial_change']]
meta = dict(n=len(rows), n_primary_fix_complete_nontrivial=len(prim), stats=dict(st),
            trivial_change=sum(r['trivial_change'] for r in rows), fix_complete_in_file=sum(r['fix_complete_in_file'] for r in rows),
            per_split=dict(collections.Counter(r['split'] for r in rows)), per_split_primary=dict(collections.Counter(r['split'] for r in prim)),
            per_split_primary_le10=dict(collections.Counter(r['split'] for r in prim if r['dlen_stratum'] == 'le10')),
            kinds=dict(collections.Counter('+'.join(r['kinds']) for r in rows)), multi_contract_files=sum(r['n_contracts'] > 1 for r in rows),
            target_contract_known=sum(bool(r['target_contract']) for r in rows),
            families={sp: len({r['family'] for r in rows if r['split'] == sp}) for sp in ('train', 'val', 'test', 'sealed')},
            ntok_max_side=dict(p50=float(np.percentile(nt, 50)), p90=float(np.percentile(nt, 90)), p99=float(np.percentile(nt, 99)),
                               share_le_4k=float((nt <= 4000).mean()), share_le_6k=float((nt <= 6000).mean()), share_le_8k=float((nt <= 8000).mean()),
                               n_needing_truncation_6k=int((nt > 6000).sum()), n_needing_truncation_8k=int((nt > 8000).sum())),
            sha256=hashlib.sha256(open(OUT + '/pair_contract.jsonl.gz', 'rb').read()).hexdigest())
json.dump(meta, open(OUT + '/pair_contract_META.json', 'w'), indent=1); print(json.dumps(meta, indent=1))
