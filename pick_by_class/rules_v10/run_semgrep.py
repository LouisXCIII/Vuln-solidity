"""run_semgrep.py - Decurity semgrep-smart-contracts rules (rule_sources/, commit 2e878a8) over the measure_rules.py files, one batch run.
Each rule id is mapped to a project class with the keyword classes of RULE_INVENTORY.tsv (first matching class; 'other' -> None).
Writes pick_by_class/rules_v10/semgrep_v1/findings.jsonl.gz (pattern_id 'SG:<rule id>') for measure_rules.py --tag semgrep_v1."""
import os, sys, json, gzip, csv, tempfile, subprocess, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D)
RULES = 'external_benchmarks/rule_sources/semgrep-smart-contracts/solidity'; SG = '/home/deployer/.venvs/semgrep/bin/semgrep'
KW = {}
for r in csv.DictReader(open('external_benchmarks/rule_sources/RULE_INVENTORY.tsv'), delimiter='\t'):
    if r['tool'] == 'semgrep':
        c = r['classes_kw'].split(',')[0]; KW[r['rule']] = None if c in ('other', 'Oracle/Logic') else c
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
T = {}
for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
    r = json.loads(l)
    if r['sha'] in U2R: T[r['sha']] = r['text']
OUT = 'pick_by_class/rules_v10/semgrep_v1'; os.makedirs(OUT, exist_ok=True)
with tempfile.TemporaryDirectory(dir='/tmp/scratchpad') as td:
    for f, t in T.items(): open(os.path.join(td, f + '.sol'), 'w', encoding='utf-8', errors='surrogateescape').write(t)
    r = subprocess.run([SG, '--config', RULES, '--json', '--metrics=off', '--disable-version-check', '-j', '4', '--timeout', '60', td],
                       capture_output=True, text=True)
    js = json.loads(r.stdout)
res = collections.defaultdict(list); st = collections.Counter()
for x in js.get('results', []):
    f = os.path.basename(x['path'])[:-4]; rid = x['check_id'].split('.')[-1]
    res[f].append(dict(fn=None, line=x['start']['line'], type=rid, cls=KW.get(rid), pid='SG:' + rid, tier=(x.get('extra') or {}).get('severity'))); st[rid] += 1
with gzip.open(OUT + '/findings.jsonl.gz', 'wt') as fo:
    for f in T: fo.write(json.dumps(dict(sha=f, findings=res.get(f, []), fail=None, offset=0)) + '\n')
print('files', len(T), 'results', sum(st.values()), 'errors', len(js.get('errors', [])), st.most_common(15))
