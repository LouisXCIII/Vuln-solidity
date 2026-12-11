"""VeriSmart CVE benchmark (Kim et al., IEEE S&P 2020; expert line labels) as an INDEPENDENT human gold for IntegerOU at function level.
Input: VeriSmart src/benchmarks/cve/*.sol + src/labels/cve_labels.csv (ID, LINE, VALIDITY, FUCNTION, ...). Output gold_functions.jsonl
(one row per function of every CVE file: cve, file, fn, ls, le, vulnerable=line-labelled function, overlap flags) + SUMMARY.json.
Overlap flags: exact/abstract (>=40 tok) function hash vs (a) expand_v1 trainset rows, (b) every protected/retired set via the formal
check reference index. Rows overlapping training are kept but flagged so the scorer can report clean-only numbers."""
import os, sys, csv, json, glob, gzip, re, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__))
VS = sys.argv[1]
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
lab = collections.defaultdict(set)
for r in csv.DictReader(open(VS + '/src/labels/cve_labels.csv')):
    lines = [int(x) for x in re.findall(r'\d+', r['LINE'])]
    lab[r['ID']].add((r['FUCNTION'].strip(), tuple(lines), r['VALIDITY'].strip()))
TR = [json.loads(l) for l in gzip.open(D + '/pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')]
TEX = {BP.exact_hash(t['code']) for t in TR}; TAB = {BP.abstract_hash(t['code']) for t in TR if len(BP.toks(t['code'])) >= 40}
rows = []; S = collections.Counter()
for p in sorted(glob.glob(VS + '/src/benchmarks/cve/*.sol')):
    cid = os.path.basename(p)[:-4].replace('CVE-', ''); src = open(p, encoding='utf-8', errors='ignore').read()
    L = lab.get(cid, set()); vlines = {ln for (_, ls, v) in L if v.upper().startswith('O') for ln in ls}; vfn = {f for (f, _, v) in L if v.upper().startswith('O')}
    for f in BP.functions(src):
        code = BP.func_text(src, f); nt = len(BP.toks(code))
        vul = bool(vlines & set(range(f['ls'], f['le'] + 1))) or f['name'] in vfn
        ov = BP.exact_hash(code) in TEX or (nt >= 40 and BP.abstract_hash(code) in TAB)
        rows.append(dict(cve=cid, file=os.path.relpath(p, VS), fn=f['name'], ls=f['ls'], le=f['le'], ntok=nt, vulnerable=vul, labelled_file=bool(L), overlaps_trainset=ov))
        S['fns'] += 1; S['vuln'] += vul; S['overlap'] += ov; S['vuln_overlap'] += vul and ov
    S['files'] += 1; S['files_labelled'] += bool(L)
with gzip.open(H + '/gold_functions.jsonl.gz', 'wt') as fo:
    for r in rows: fo.write(json.dumps(r) + '\n')
S = dict(S); S['script_sha256'] = hashlib.sha256(open(__file__, 'rb').read()).hexdigest()[:16]
S['gold_sha256'] = hashlib.sha256(open(H + '/gold_functions.jsonl.gz', 'rb').read()).hexdigest()[:16]
json.dump(S, open(H + '/SUMMARY.json', 'w'), indent=1); print(S)
