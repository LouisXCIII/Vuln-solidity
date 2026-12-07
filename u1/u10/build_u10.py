"""U10: 10-class contract dataset for the user's taxonomy (IntegerOU, DoS, Reentrancy, CallToUnknown, DoSGas, UncheckedCall, TOD, Timestamp,
UnusedReturn, AccessControl), human-labelled sources only, with a per-class KNOWN mask (a class is negative only where the source checked it).
Tiers: manual_swc (CGT verified properties; DAppSCAN audit SWC) > audit_map (FORGE-Curated M/H/C findings and pairs_v3 contest findings mapped by
fixed CWE/title rules below). Exclusion: every evaluation set used so far (as u2_contract/build_u2.py: exact/normalized/whitespace-free sha and
5-gram Jaccard >= 0.70) AND any DAppSCAN project that has a file in INDEP72/top-up/GATE98-calib. Split: group (project) hash, val iff %7==0;
pairs_v3 keep train/val, never test/sealed. Output u10.jsonl.gz: uid, src, tier, group, split, y[10], known[10], locs[], evidence[]."""
import os, re, json, gzip, glob, csv, hashlib, collections, numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = D + '/u1/u10'; EV = '/home/deployer/paper_backups/submit_paper2/evidence'; os.chdir(D)
CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']; IX = {c: i for i, c in enumerate(CL)}
SWC = {'101': 'IntegerOU', '107': 'Reentrancy', '104': 'UncheckedCall', '113': 'DoS', '128': 'DoSGas', '126': 'DoSGas', '114': 'TOD', '116': 'Timestamp', '120': 'Timestamp',
       '105': 'AccessControl', '106': 'AccessControl', '115': 'AccessControl', '100': 'AccessControl', '112': 'CallToUnknown'}
CGTP = {'int_overflow': 'IntegerOU', 'overflow-underflow': 'IntegerOU', 'integer overflow': 'IntegerOU', 'arithmetic': 'IntegerOU',
        'reentrancy': 'Reentrancy', 're-entrancy': 'Reentrancy', 'tx_order_dep': 'TOD', 'tod': 'TOD', 'eo onchain': 'TOD', 'eo offchain': 'TOD',
        'timedependency': 'Timestamp', 'timestamp-dependency': 'Timestamp', 'blk_state_dep': 'Timestamp', 'numberdependency': 'Timestamp', 'block info dependency': 'Timestamp',
        'unchkd_send': 'UncheckedCall', 'lowlevelcall_result': 'UncheckedCall', 'unchecked-send': 'UncheckedCall', 'unhandled-exceptions': 'UncheckedCall',
        'unchecked_low_level_calls': 'UncheckedCall', 'exception_disorder': 'UncheckedCall', 'unchecked external call': 'UncheckedCall',
        'failed_send': 'DoS', 'unexpectedrevert_result': 'DoS', 'tx.origin': 'AccessControl', 'tx_result': 'AccessControl', 'delegatecall_dangerous': 'CallToUnknown'}
def title_map(title, cwes):
    t = (title or '').lower(); c = set(cwes or []); out = set()
    if c & {'CWE-190', 'CWE-191'} or re.search(r'\b(overflow|underflow)\b', t): out.add('IntegerOU')
    if 'CWE-1265' in c or re.search(r'reentran|re-entran', t): out.add('Reentrancy')
    if re.search(r'front.?run|sandwich|transaction order|race condition|mev\b', t) or 'CWE-362' in c: out.add('TOD')
    if re.search(r'block\.timestamp|timestamp|block\.number|randomness|\bprng\b', t): out.add('Timestamp')
    if re.search(r'unchecked (low.level )?call|return value of .*\b(call|send)\b|\.call\b.*(not checked|unchecked)|\bsend\(\)', t): out.add('UncheckedCall')
    elif 'CWE-252' in c or re.search(r'return values? (of \S+ )?(is |are )?(not checked|unchecked|ignored|not used|unused)|ignor\w* (the )?return|unchecked return|does not check the return|unchecked (erc-?20 )?transfer|unsafe (erc-?20 )?(transfer|approve)\b(?! reverts)', t): out.add('UnusedReturn')
    if re.search(r'arbitrary (external )?call|arbitrary calldata|arbitrary (address|target|contract) (is )?call|delegatecall to (an )?(arbitrary|user|untrusted)|untrusted (external )?(call|contract|target)|user.?(supplied|controlled|provided) (address|target|contract|calldata)', t) or 'CWE-829' in c: out.add('CallToUnknown')
    if re.search(r'unbounded|out of gas|block gas limit|gas limit|gas griefing|loop.*gas|gas.*loop', t) or c & {'CWE-834'}: out.add('DoSGas')
    elif re.search(r'\bdos\b|denial of service|griefing|permanently (locked|stuck|block)|can be blocked|brick', t) or c & {'CWE-400', 'CWE-770'}: out.add('DoS')
    if c & {'CWE-284', 'CWE-285', 'CWE-862', 'CWE-863', 'CWE-269', 'CWE-732'} or re.search(r'access control|unauthori|anyone can|missing (only|access|modifier)|not restricted|lack of access', t): out.add('AccessControl')
    return out
sha = lambda s: hashlib.sha256(s.encode('utf-8', 'ignore')).hexdigest(); STRIP = lambda s: re.sub(r'//[^\n]*|/\*.*?\*/', ' ', s, flags=re.S)
norm = lambda s: sha(re.sub(r'\s+', ' ', STRIP(s)).strip()); nows = lambda s: sha(re.sub(r'\s+', '', STRIP(s)))
TOK = re.compile(r'[A-Za-z_]\w*|\d+|[^\s\w]'); P = (1 << 61) - 1; rng = np.random.default_rng(20261206); A = rng.integers(1, P, 128, dtype=np.uint64); B = rng.integers(0, P, 128, dtype=np.uint64)
def shingles(t): k = TOK.findall(STRIP(t)); return {int(hashlib.blake2b(' '.join(k[i:i + 5]).encode(), digest_size=7).hexdigest(), 16) for i in range(max(0, len(k) - 4))}
def sig(sh):
    m = np.full(128, P, dtype=np.uint64); x = np.fromiter(sh, dtype=np.uint64, count=len(sh))
    for i in range(0, len(x), 8192): c = x[i:i + 8192]; m = np.minimum(m, ((A[:, None] * (c[None, :] % P) + B[:, None]) % P).min(1))
    return m
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read()
# ---------- evaluation exclusion reference (same as U2)
evt = [rd(p) for p in glob.glob(EV + '/indep72_2026-12-05/contracts/**/*.sol', recursive=True) + glob.glob(EV + '/indep_topup_2026-12-06/contracts_topup/**/*.sol', recursive=True)]
for S in ('calib', 't2', 't3', 't4'): evt += [rd(r['src']) for r in map(json.loads, open('%s/gate98_2026-12-06/%s_scores.jsonl' % (EV, S)))]
E3 = json.load(open(EV + '/e3_external_heldout_2026-11-30/population.json')); evt += [rd(os.path.join(E3['root'], c['file'])) for c in E3['contracts']]
evt += [rd(p) for p in glob.glob('/home/deployer/paper_backups/submit_paper2/domain2_handoff_g2/contracts/**/*.sol', recursive=True)]
PC = [json.loads(l) for l in gzip.open('u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')]
for r in PC:
    if r['split'] in ('test', 'sealed'): evt += [r['before_file'], r['after_file']]
EH = set(); [EH.update((sha(t), norm(t), nows(t))) for t in evt]; ESH = [shingles(t) for t in evt]; ESIG = np.stack([sig(s) for s in ESH]); print('eval texts', len(evt), flush=True)
dproj = lambda rel: rel.split('DAppSCAN-source/contracts/')[1].split('/')[0] if 'DAppSCAN-source/contracts/' in rel else rel
EVAL_PROJ = {dproj(l['origin']) for l in json.load(open(EV + '/indep72_2026-12-05/labels.json')) if l['source'] == 'dappscan'}
EVAL_PROJ |= {l['project'] for l in json.load(open(EV + '/indep_topup_2026-12-06/labels_topup.json')) if l['source'] == 'dappscan'}
EVAL_PROJ |= {dproj(r['id']) for r in map(json.loads, open(EV + '/gate98_2026-12-06/calib_scores.jsonl'))}
V2 = 'external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2'   # sealed_test_v2 (built 2026-11-14, never opened): its test projects and sealed hashes stay out of U10
V2P = json.load(open(V2 + '/positives.json')); V2_PROJ = {(e['dataset'], e['file'].split('/')[1] if e['file'].startswith('src/') else '/'.join(e['file'].split('/')[1:3])) for e in V2P}
EVAL_PROJ |= {p for d, p in V2_PROJ if d == 'dappscan'}; V2_ACV = {p for d, p in V2_PROJ if d == 'acv'}
V2H = {l.split('\t')[1] for l in open(V2 + '/sealed_hashes_v2.txt') if not l.startswith('#') and '\t' in l}
# ---------- candidates: (text, src, tier, group, labels set, known set, locs, evidence)
cand = []
def add(text, src, tier, group, labels, known, locs, ev, split=None): cand.append(dict(text=text, src=src, tier=tier, group=group, labels=set(labels), known=set(known), locs=locs, ev=ev, split_fixed=split))
CG = list(csv.DictReader(open('external_benchmarks/cgt/consolidated.csv'), delimiter=';')); by = collections.defaultdict(list)
for r in CG: by[r['fp_sol']].append(r)
for fp, rs in by.items():
    if any(r['dataset'] == 'SolidiFI' for r in rs): continue
    p = 'external_benchmarks/cgt/source/%s.sol' % fp
    if not os.path.exists(p): continue
    lab, known, ev = set(), set(), []
    for r in rs:
        c = CGTP.get(r['property'].strip().lower()) or SWC.get(r['swc'])
        if not c: continue
        known.add(c); ev.append('%s:%s=%s' % (r['dataset'], r['property'], r['property_holds']))
        if r['property_holds'] == 't': lab.add(c)
    if known: add(rd(p), 'cgt', 'manual_swc', 'cgt:' + (rs[0]['contractname'] or fp), lab, known, [], ev)
R = 'external_benchmarks/raw_downloads/dappscan_labels'; per = collections.defaultdict(lambda: dict(lab=set(), locs=[], ev=[]))
for f in sorted(glob.glob(R + '/DAppSCAN-source/SWCsource/**/*.json', recursive=True)):
    d = json.load(open(f)); rel = d['filePath']
    if dproj(rel) in EVAL_PROJ or not os.path.exists(os.path.join(R, rel)): continue
    for v in d.get('SWCs', []):
        c = SWC.get(v['category'].split('-')[1] if v['category'].startswith('SWC-') else '')
        if c == 'UncheckedCall':   # SWC-104 split: low-level call/send at the labelled line -> UncheckedCall, otherwise an ignored function return -> UnusedReturn
            try: ln = rd(os.path.join(R, rel)).split('\n')[int(v.get('lineNumber') or 0) - 1]
            except Exception: ln = ''
            c = 'UncheckedCall' if re.search(r'\.(call|send|delegatecall|staticcall)\b', ln) or not ln.strip() else 'UnusedReturn'
        if c: per[rel]['lab'].add(c); per[rel]['locs'].append(dict(cls=c, function=v.get('function'), line=v.get('lineNumber'))); per[rel]['ev'].append(v['category'])
for rel, x in per.items(): add(rd(os.path.join(R, rel)), 'dappscan', 'manual_swc', 'dappscan:' + dproj(rel), x['lab'], x['lab'], x['locs'], x['ev'])
for p in sorted(glob.glob('external_benchmarks/forge_curated/flatten/vfp/*.json')):
    d = json.load(open(p)); af = d['affected_files']; lab = collections.defaultdict(set); locs = collections.defaultdict(list); ev = collections.defaultdict(list)
    for f in d['findings']:
        if f.get('severity') not in ('Medium', 'High', 'Critical'): continue
        cat = f.get('category') or {}; cw = [x for k in ('1', '2', '3') for x in (cat.get(k) or [])] if isinstance(cat, dict) else []
        cs = title_map(f.get('title'), cw)
        for fp in (f.get('files') or []):
            n = os.path.basename(fp); lab[n] |= cs; ev[n].append('%s|%s|%s' % (f.get('severity'), ','.join(cw[:3]), (f.get('title') or '')[:90]))
            locs[n] += [dict(cls=sorted(cs), loc=l) for l in (f.get('location') or []) if isinstance(l, str) and l.startswith(n)]
    for n, text in af.items():
        if n in lab and lab[n]: add(text, 'forge', 'audit_map', 'forge:' + d['project_name'], lab[n], lab[n], locs[n], ev[n])
DASP = {'reentrancy': 'Reentrancy', 'arithmetic': 'IntegerOU', 'time_manipulation': 'Timestamp', 'bad_randomness': 'Timestamp', 'front_running': 'TOD',
        'denial_of_service': 'DoS', 'access_control': 'AccessControl', 'unchecked_low_level_calls': 'UncheckedCall'}
for d, c in DASP.items():   # SmartBugs-curated: one human-curated DASP folder per file (files also in the E3 population are removed by the eval exclusion)
    for p in sorted(glob.glob('external_benchmarks/smartbugs-curated/dataset/%s/*.sol' % d)): add(rd(p), 'smartbugs', 'manual_swc', 'smartbugs:' + os.path.basename(p), {c}, {c}, [], ['smartbugs:' + d])
SZ = json.load(open('external_benchmarks/salzano2025/line_labels.json'))['files']; SZK = set(DASP.values())
for e in SZ:   # Salzano-2025: DASP categories per file; "(sach)" files are clean for every DASP category checked -> known negative for the mapped classes
    p = os.path.join('external_benchmarks/salzano2025', re.sub(r'^dataset/', 'contracts/', e['path']))   # label paths say dataset/, raw sources live in contracts/
    if not os.path.exists(p): continue
    lab = {DASP[x] for x in (e.get('dasp') or []) if x in DASP}
    if lab: add(rd(p), 'salzano', 'manual_swc', 'salzano:' + e['name'], lab, lab, [dict(cls=sorted(lab), lines=e.get('vulnerable_lines', [])[:20])], ['salzano:' + ','.join(e.get('dasp') or [])])
    elif '(sach)' in (e.get('groups') or []) and not e.get('dasp'): add(rd(p), 'salzano', 'manual_swc', 'salzano:' + e['name'], set(), SZK, [], ['salzano:(sach)'])
for e in json.load(open('external_benchmarks/sealed_test_v1/labels_acv.json')):   # AccessControl ASE'25 (HelayLiu @a96ad42a): human-labelled access-control bugs; train-side projects only
    for df in (e.get('dir_files') or []):
        pj = '/'.join(df.split('/')[:2]); p = os.path.join('external_benchmarks/accesscontrol_ase25/repo/datasets', df)
        if pj in V2_ACV or not os.path.exists(p): continue
        add(rd(p), 'acv', 'manual_swc', 'acv:' + pj, {'AccessControl'}, {'AccessControl'}, [dict(cls=['AccessControl'], function=e.get('function_label'), lines=e.get('line_hint'))], ['acv:%s|%s' % (e.get('type'), e.get('year'))])
BITB = {'arithmetic': 'IntegerOU', 'bad_randomness': 'Timestamp', 'reentrancy': 'Reentrancy', 'time_manipulation': 'Timestamp', 'TOD': 'TOD', 'tx_origin': 'AccessControl',
        'unchecked_send': 'UncheckedCall', 'unsafe_delegatecall': 'CallToUnknown', 'unsafe_suicide': 'AccessControl'}   # gasless_send left out (no unambiguous class)
for d, c in BITB.items():   # bit_benchmark_dl labelled-dataset (389 author-labelled cases); safecontract = known negative for every mapped class
    for p in sorted(glob.glob('external_benchmarks/bit_benchmark_dl/repo/labelled-dataset/%s/**/*.sol' % d, recursive=True)): add(rd(p), 'bitbench', 'manual_swc', 'bitbench:' + os.path.basename(p), {c}, {c}, [], ['bitbench:' + d])
for p in sorted(glob.glob('external_benchmarks/bit_benchmark_dl/repo/labelled-dataset/safecontract/**/*.sol', recursive=True)): add(rd(p), 'bitbench', 'manual_swc', 'bitbench:' + os.path.basename(p), set(), set(BITB.values()), [], ['bitbench:safecontract'])
BCCC10 = {'DenialOfService': 'DoS', 'IntegerUO': 'IntegerOU', 'WeakAccessMod': 'AccessControl', 'Reentrancy': 'Reentrancy', 'Timestamp': 'Timestamp', 'BadRandomness': 'Timestamp',
          'TransactionOrderDependence': 'TOD', 'MishandledException': 'UncheckedCall', 'UnusedReturn': 'UnusedReturn', 'CallToUnknown': 'CallToUnknown', 'GasException': 'DoSGas'}
for e in json.load(open('external_benchmarks/huanggai_train_v1/labels.json'))['files']:   # HuangGai: bugs injected by design (exact by construction) -> TRAIN ONLY, tier 'injected'
    p = os.path.join('external_benchmarks/huanggai_train_v1', e['path'])
    lab = {BCCC10[x] for x in e.get('bccc') or [] if x in BCCC10}
    if lab and os.path.exists(p): add(rd(p), 'huanggai', 'injected', 'huanggai:' + e['name'], lab, lab, [], ['huanggai:' + ','.join(e.get('dasp') or [])])
fam = lambda c: re.sub(r'-(judging|v\d+|\d+)$', '', re.sub(r'-mitigation(-contest|-round2|-findings)?$', '', re.sub(r'^\d{4}-\d{2}(-\d{2})?-', '', c.lower())))
HELD_FAM = {r['family'] for r in PC if r['split'] in ('test', 'sealed')}; nskip = collections.Counter()
for lp in sorted(glob.glob('external_benchmarks/raw_downloads/audit_contests/*/*/labels.json')):
    base = os.path.dirname(lp); files = collections.defaultdict(lambda: dict(lab=set(), locs=[], ev=[]))
    for x in json.load(open(lp)):
        if (x.get('severity') or '').lower() not in ('high', 'medium') or not x.get('file'): continue
        if fam(x.get('contest') or '') in HELD_FAM: nskip['heldout_family'] += 1; continue
        cs = title_map(x.get('title'), [])
        if not cs: continue
        hits = glob.glob(os.path.join(base, 'code', '**', x['file']), recursive=True) or glob.glob(os.path.join(base, 'code', '**', os.path.basename(x['file'])), recursive=True)
        if len(hits) != 1: nskip['file_unresolved_or_ambiguous'] += 1; continue
        k = files[(x.get('contest'), hits[0])]; k['lab'] |= cs; k['locs'].append(dict(cls=sorted(cs), function=x.get('function'), lines=[x.get('line_start'), x.get('line_end')])); k['ev'].append('%s|%s' % (x.get('finding_id'), (x.get('title') or '')[:90]))
    for (contest, path), k in files.items(): add(rd(path), 'contest', 'audit_map', 'contest:' + fam(contest), k['lab'], k['lab'], k['locs'], k['ev'])
print('contest skips', dict(nskip), flush=True)
for r in PC:
    if r['split'] not in ('train', 'val'): continue
    cs = title_map(r.get('issue_title'), [])
    if cs: add(r['before_file'], 'pairs', 'audit_map', 'pairs:' + r['family'], cs, cs, [dict(cls=sorted(cs), diff_lines=r['diff_lines'])], [(r.get('issue_title') or '')[:120]], r['split'])
print('candidates', len(cand), collections.Counter((c['src'], c['tier']) for c in cand), flush=True)
# ---------- exclusion, merge duplicates (union labels/known), split
st = collections.Counter(); keep = {}
for c in cand:
    t = c['text']; h = (sha(t), norm(t), nows(t))
    if set(h) & EH: st['excl_exact_eval_' + c['src']] += 1; continue
    if h[0] in V2H: st['excl_sealed_v2_' + c['src']] += 1; continue
    sh = shingles(t)
    if not sh: st['excl_empty'] += 1; continue
    est = (ESIG == sig(sh)[None, :]).mean(1)
    if any(len(sh & ESH[k]) / max(1, len(sh | ESH[k])) >= 0.70 for k in np.where(est >= 0.5)[0]): st['excl_clone_eval_' + c['src']] += 1; continue
    k = h[2]
    if k in keep:
        o = keep[k]; o['labels'] |= c['labels']; o['known'] |= c['known']; o['locs'] += c['locs']; o['ev'] += c['ev']; o['srcs'].add(c['src']); st['merged_dup'] += 1; continue
    keep[k] = dict(c, srcs={c['src']})
os.makedirs(H + '/src', exist_ok=True); out = []
for k, c in keep.items():
    split = c['split_fixed'] or ('val' if int(hashlib.sha1(c['group'].encode()).hexdigest(), 16) % 7 == 0 else 'train')
    uid = sha(c['text'])[:16]; open('%s/src/%s.sol' % (H, uid), 'w').write(c['text'])
    out.append(dict(uid=uid, srcs=sorted(c['srcs']), tier=c['tier'], group=c['group'], split=split, y=[int(x in c['labels']) for x in CL], known=[int(x in c['known'] or x in c['labels']) for x in CL],
                    locs=c['locs'][:40], evidence=c['ev'][:40], ntok=len(TOK.findall(STRIP(c['text'])))))
with gzip.open(H + '/u10_raw.jsonl.gz', 'wt') as f:
    for r in out: f.write(json.dumps(r) + '\n')
pos = {s: collections.Counter() for s in ('train', 'val')}; neg = {s: collections.Counter() for s in ('train', 'val')}
for r in out:
    for i, cc in enumerate(CL):
        if r['known'][i]: (pos if r['y'][i] else neg)[r['split']][cc] += 1
rep = dict(classes=CL, exclusion=dict(st), n=len(out), by_split=dict(collections.Counter(r['split'] for r in out)), by_tier=dict(collections.Counter(r['tier'] for r in out)),
           positives=pos, known_negatives=neg, with_locations=sum(1 for r in out if r['locs']), sha256=hashlib.sha256(open(H + '/u10_raw.jsonl.gz', 'rb').read()).hexdigest())
json.dump(rep, open(H + '/u10_report.json', 'w'), indent=1); print(json.dumps(rep, indent=1))
