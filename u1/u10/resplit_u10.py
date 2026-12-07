"""U10 re-split (dataset_audit_v1 finding 1): union-find over contracts sharing a normalized non-trivial function body (>= 200 chars, comments and
whitespace removed); every connected component goes to ONE split (val iff sha1(min group of the component) % 7 == 0; pairs_v3 rows keep train/val, and a
component containing a pairs val row goes to val, else train). Nothing is dropped. Rewrites u10.jsonl.gz after keeping u10_v1.jsonl.gz."""
import os, re, json, gzip, hashlib, collections, shutil
H = os.path.dirname(os.path.abspath(__file__))
FN = re.compile(r'\b(function\s+[A-Za-z_]\w*|constructor|fallback|receive|modifier\s+[A-Za-z_]\w*)\b[^;{]*\{'); STRIP = lambda s: re.sub(r'//[^\n]*|/\*.*?\*/', ' ', s, flags=re.S)
def bodies(t):
    t = STRIP(t); out = set()
    for m in FN.finditer(t):
        i = m.end() - 1; d = 0; j = i
        while j < len(t):
            if t[j] == '{': d += 1
            elif t[j] == '}':
                d -= 1
                if d == 0: break
            j += 1
        b = re.sub(r'\s+', '', t[m.start():j + 1])
        if len(b) >= 200: out.add(hashlib.sha1(b.encode()).hexdigest())
    return out
R = [json.loads(l) for l in gzip.open(H + '/u10_raw.jsonl.gz', 'rt')]; par = list(range(len(R)))
def f(x):
    while par[x] != x: par[x] = par[par[x]]; x = par[x]
    return x
owner = {}
for i, r in enumerate(R):
    for b in bodies(open('%s/src/%s.sol' % (H, r['uid']), encoding='utf-8', errors='ignore').read()):
        if b in owner: par[f(i)] = f(owner[b])
        else: owner[b] = i
comp = collections.defaultdict(list)
for i in range(len(R)): comp[f(i)].append(i)
before = collections.Counter(r['split'] for r in R); moved = 0
for c, ids in comp.items():
    srcs = [R[i] for i in ids]
    if any('huanggai' in r['srcs'] for r in srcs): sp = 'train'   # injected rows never in val (their whole component goes to train)
    elif any(r['srcs'] == ['pairs'] and r['split'] == 'val' for r in srcs): sp = 'val'
    elif any(r['srcs'] == ['pairs'] for r in srcs): sp = 'train'
    else: sp = 'val' if int(hashlib.sha1(min(r['group'] for r in srcs).encode()).hexdigest(), 16) % 7 == 0 else 'train'
    for r in srcs:
        moved += r['split'] != sp; r['split'] = sp; r['component'] = c
with gzip.open(H + '/u10.jsonl.gz', 'wt') as fo:
    for r in R: fo.write(json.dumps(r) + '\n')
sizes = sorted((len(v) for v in comp.values()), reverse=True)
# verify: no non-trivial body shared across splits
sp_of = collections.defaultdict(set)
for i, r in enumerate(R):
    for b in bodies(open('%s/src/%s.sol' % (H, r['uid']), encoding='utf-8', errors='ignore').read()): sp_of[b].add(r['split'])
CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
pos = {s: [sum(r['y'][k] for r in R if r['split'] == s) for k in range(10)] for s in ('train', 'val')}
rep = dict(n=len(R), components=len(comp), largest_components=sizes[:5], split_before=dict(before), split_after=dict(collections.Counter(r['split'] for r in R)), moved=moved,
           bodies_shared_across_splits=sum(1 for v in sp_of.values() if len(v) > 1), positives_train=dict(zip(CL, pos['train'])), positives_val=dict(zip(CL, pos['val'])),
           sha256=hashlib.sha256(open(H + '/u10.jsonl.gz', 'rb').read()).hexdigest())
json.dump(rep, open(H + '/u10_resplit_report.json', 'w'), indent=1); print(json.dumps(rep, indent=1))
