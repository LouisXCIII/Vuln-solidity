"""Headline pair set = pilot pairs (frozen splits, unchanged) + C4/GiANT pairs (u1/L2_pairs_c4giant.jsonl).
Tier: pair_gold if (contest, finding_id, fn) is a U1 human-judged unit (l0_ids 'code4rena:<contest>:<id>' with unit name == fn);
pair_single if the finding produced exactly one changed function; else dropped.
Family: U1 family of the contest dir if known, else the Sherlock-style stripped contest name.
Split (pilot rule + frozen plan): U1-sealed family -> EXCLUDED; gold in a U1-val family -> test; family NEW (not in U1, not in pilot
pairs) -> gold to test, single excluded; else md5(family)%5==0 -> val, else train. Pilot pairs keep their split.
Pre-fix context (both sides) = the BEFORE file's skeleton (same context() as the E3-(b) inputs)."""
import gzip, json, re, hashlib, collections, ast, os, glob
def strip(t): return re.sub(r'//[^\n]*|/\*.*?\*/', ' ', t, flags=re.S)
def context(file_text, fn):
    t = strip(file_text); lines = [l.strip() for l in t.split('\n') if l.strip()]
    keep = [l for l in lines if re.match(r'(contract|abstract contract|library|interface)\s+\w+', l) or re.match(r'(mapping|uint|int|address|bool|bytes|string|I[A-Z]\w*|struct)\b[^;(]*;', l) or (re.match(r'function\s+\w+', l) and not re.match(r'function\s+' + re.escape(fn) + r'\b', l))]
    return '\n'.join(keep)[:6000]
def nb(t): return hashlib.sha1(re.sub(r'\s+', '', strip(t)).encode('utf-8', 'ignore')).hexdigest()
U = [json.loads(l) for l in gzip.open('u1/U1_MANIFEST.jsonl.gz', 'rt')]
famsplit = collections.defaultdict(collections.Counter); cfam = {}; judged = set()
for u in U:
    famsplit[u['family']][u['split']] += 1; cfam[u['cdir'].split('/')[-1]] = u['family']
    ids = ast.literal_eval(u['l0_ids']) if isinstance(u.get('l0_ids'), str) else (u.get('l0_ids') or [])
    for i in ids: judged.add((i, u['name']))
fsplit = {f: c.most_common(1)[0][0] for f, c in famsplit.items()}
pilot = [json.loads(l) for l in gzip.open('cloud_train/bundle_pairllm/pairs.jsonl.gz', 'rt')]
pilot_fams = {p['family'] for p in pilot}; pilot_bodies = {nb(p['vuln']) for p in pilot}
full = {}
for fp in glob.glob('u1/pairs_c4/full/*.json'):
    j = json.load(open(fp))
    for x in j['files']:
        if x.get('before') and x.get('after'): full[(j['contest'], j['finding_id'], j['source'], x['filename'])] = x['before']
P = [json.loads(l) for l in open('u1/L2_pairs_c4giant.jsonl')]
byf = collections.defaultdict(list)
for p in P: byf[(p['source'], p['contest'], p['finding_id'])].append(p)
st = collections.Counter(); out = []; seen = set()
for (src, c, fid), ps in byf.items():
    for p in ps:
        gold = ('code4rena:%s:%s' % (c, fid), p['fn']) in judged
        if not gold and len(ps) != 1: st['drop: multi-fn non-cited'] += 1; continue
        tier = 'pair_gold' if gold else 'pair_single'
        fam = cfam.get(c) or re.sub(r'-(judging|findings|v\d+|\d+)$', '', re.sub(r'^\d{4}-\d{2}(-\d{2})?-', '', c.lower()))
        h = nb(p['vuln'])
        if h in pilot_bodies or h in seen: st['drop: duplicate vuln body'] += 1; continue
        seen.add(h)
        fs = fsplit.get(fam)
        if fs == 'sealed': st['excluded: U1-sealed family'] += 1; continue
        if fs is None and fam not in pilot_fams:
            if tier != 'pair_gold': st['excluded: new-family single'] += 1; continue
            split = 'test'
        elif fs == 'val' and tier == 'pair_gold': split = 'test'
        else: split = 'val' if int(hashlib.md5(fam.encode()).hexdigest(), 16) % 5 == 0 else 'train'
        before = full.get((c, fid, src, p['file']))
        if before is None: st['drop: no before file'] += 1; continue
        cx = context(before, p['fn'])
        out.append(dict(pid=p['pid'], tier=tier, family=fam, split=split, vuln=p['vuln'], fixed=p['fixed'], ctx_v=cx, ctx_f=cx,
                        source=src, contest=c, finding_id=fid, fn=p['fn'], len_delta=p['len_delta']))
        st['KEEP %s %s' % (split, tier)] += 1
for k in sorted(st): print(k, st[k])
allp = [dict(p, source=p.get('source', 'sherlock_pilot')) for p in pilot] + out
with gzip.open('u1/pairs_headline.jsonl.gz', 'wt') as f:
    for p in allp: f.write(json.dumps(p) + '\n')
c = collections.Counter((p['split'], p['tier']) for p in allp); print('HEADLINE totals', dict(sorted(c.items())))
