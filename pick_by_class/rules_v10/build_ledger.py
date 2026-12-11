"""build_ledger.py <tag> [<tag> ...] - error ledger for rule improvement (user 2026-12-08: "phải nhớ những chỗ bắt sai, để mình nghiên cứu cải
tiến"). DEV split only (folds 0-2; the hold split stays untouched for final numbers). dump_cases.py does one class at a time; this groups the
false alarms by RULE across all classes and adds a per-rule summary.
Writes pick_by_class/rules_v10/ledger/<tag>/:
  FP_<class>__<rule>.md  every false alarm of that rule (negative row with the rule's finding inside the function): source, title, code
  FN_<class>.md          every missed positive of the class (no finding of the class inside), with the findings that did fire there
  SUMMARY.tsv            class, rule, TP, FP, precision, #FN of the class
Rules are pattern ids without the '@kind.target' suffix. Negatives = OtherLogic hard negatives + neg_after_fix/neg_verified of the class."""
import os, re, sys, json, gzip, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D)
X = set()
for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
          'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
    X |= {l.split('\t')[0] for l in open(p) if l.strip()}
rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
U2R = collections.defaultdict(set)
for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
    u = json.loads(l)
    for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
R2F = {rid: f for f, rs in U2R.items() for rid in rs}
TITLE = {}
for a in json.load(open('audit_findings_all.json')):
    TITLE.setdefault((a['contest'], a.get('function')), a['title'])
dev = lambda r: int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5 < 3
CLS = ['Reentrancy', 'TOD', 'DoS', 'AccessControl', 'IntegerOU', 'Timestamp', 'UnusedReturn', 'CallToUnknown', 'DoSGas', 'BadRandomness']
norm = lambda c: {'UncheckedCall': 'UnusedReturn', 'IntegerUO': 'IntegerOU'}.get(c, c)
rule = lambda pid: re.sub(r'@.*$', '', str(pid))


def block(r, extra):
    t = TITLE.get((str(r.get('ref', '')).split(':')[0], r['func']), '') if r['source'].startswith('audit') else ''
    head = '### %s  `%s` %s %s/%s  %s\n' % (r['id'], r['source'], r['func'], r['cls'], r['role'], ('— ' + t) if t else '')
    return head + extra + '\n```solidity\n' + (r.get('code') or '')[:4000] + '\n```\n'


CLEAN = '--clean' in sys.argv
if CLEAN:                                                  # positives of a class whose independent blind relabel says "not this class" are dropped
    import csv
    drop = set()
    for r in csv.DictReader(open('pick_by_class/relabel_tod_v1/relabel_tod_v1.tsv'), delimiter='\t'):
        if r['verdict'] != 'TOD': drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_dos_v1/relabel_dos_v1.tsv'), delimiter='\t'):
        if r['mechanism'].startswith('not_DoS'): drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_ac_v1/relabel_ac_v1.tsv'), delimiter='\t'):
        if r['verdict'] != 'AC': drop.add(r['row_id'])
    for r in csv.DictReader(open('pick_by_class/relabel_int_v1/relabel_int_v1.tsv'), delimiter='\t'):
        if r['verdict'] not in ('WRAP_ARITH', 'BATCH_MUL', 'UNSAFE_CAST', 'ASSEMBLY'): drop.add(r['row_id'])
    tp_ = 'pick_by_class/relabel_time_v1/relabel_time_v1.tsv'
    if os.path.exists(tp_):
        for r in csv.DictReader(open(tp_), delimiter='\t'):
            if r['verdict'] not in ('ENTROPY', 'EXACT_EQ', 'SHORT_WINDOW'): drop.add(r['row_id'])
    RAND = {r['row_id'] for r in csv.DictReader(open('pick_by_class/relabel_rand_v1/relabel_rand_v1.tsv'), delimiter='\t')}   # D24 (user 2026-12-10)
    rows = [dict(r, cls='BadRandomness') if r['id'] in RAND and r['role'] == 'pos' else r for r in rows]
    drop -= RAND
    rows = [r for r in rows if not (r['role'] == 'pos' and (r['id'] in drop or (r['cls'] == 'TOD' and r['source'] == 'erebus')))]   # Erebus TOD rows excluded (user decision 2026-12-10)
for tag in [t for t in sys.argv[1:] if not t.startswith('--')]:
    F = {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/%s/findings.jsonl.gz' % tag, 'rt'))}
    for o in F.values():                                  # block-value randomness detectors → BadRandomness (D24), also for older runs and tools
        for x in o['findings']:
            if re.match(r'RAND_00|SL:weak-prng|AD:weak-randomness|WK:weak', str(x['pid'])) and x.get('cls') in (None, 'Timestamp', 'BadRandomness'):
                x['cls'] = 'BadRandomness' if x.get('cls') != 'Timestamp' or str(x['pid']).startswith(('SL:', 'AD:')) else x['cls']
    OUT = 'pick_by_class/rules_v10/ledger/' + tag + ('_clean' if CLEAN else ''); os.makedirs(OUT, exist_ok=True)
    fp = collections.defaultdict(list); fn = collections.defaultdict(list); tp = collections.Counter()
    for r in rows:
        if not dev(r) or not r.get('ls'): continue
        o = F.get(R2F.get(r['id']))
        if not o or o['fail']: continue
        ls, le = int(r['ls']), int(r['le']); c = norm(r['cls'])
        inside = [x for x in o['findings'] if ls <= x['line'] <= le]
        for t in CLS:
            hits = sorted({rule(x['pid']) for x in inside if norm(x['cls']) == t})
            if r['role'] == 'pos' and c == t:
                if hits: tp.update((t, h) for h in hits)
                else: fn[t].append(block(r, 'fired here (other classes): %s\n' % sorted({str(x['pid']) for x in inside})[:8]))
            elif r['cls'] == 'OtherLogic' or (c == t and r['role'] in ('neg_after_fix', 'neg_verified')):
                for h in hits:
                    lines = sorted({x['line'] for x in inside if norm(x['cls']) == t and rule(x['pid']) == h})
                    fp[(t, h)].append(block(r, 'fired at lines %s\n' % lines))
    for (t, h), L in fp.items():
        open('%s/FP_%s__%s.md' % (OUT, t, re.sub(r'[^\w.-]', '_', h)), 'w').write('# %s %s: %d false alarms (dev)\n\n' % (t, h, len(L)) + '\n'.join(L))
    for t, L in fn.items():
        open('%s/FN_%s.md' % (OUT, t), 'w').write('# %s: %d missed positives (dev)\n\n' % (t, len(L)) + '\n'.join(L))
    with open(OUT + '/SUMMARY.tsv', 'w') as fo:
        fo.write('class\trule\tTP\tFP\tprecision\tFN_of_class\n')
        for k in sorted(set(fp) | set(tp)):
            a, b = tp[k], len(fp[k]); fo.write('%s\t%s\t%d\t%d\t%s\t%d\n' % (k[0], k[1], a, b, round(a / (a + b), 3) if a + b else '-', len(fn[k[0]])))
    print(tag, 'rules with FP', len(fp), 'classes with FN', {t: len(L) for t, L in fn.items()})
    for t in CLS:                                         # class-level recall/precision on dev (any rule of the class)
        P = [r for r in rows if dev(r) and r.get('ls') and r['role'] == 'pos' and norm(r['cls']) == t and F.get(R2F.get(r['id'])) and not F[R2F[r['id']]]['fail']]
        N = [r for r in rows if dev(r) and r.get('ls') and (r['cls'] == 'OtherLogic' or (norm(r['cls']) == t and r['role'] in ('neg_after_fix', 'neg_verified'))) and F.get(R2F.get(r['id'])) and not F[R2F[r['id']]]['fail']]
        h = lambda r: any(int(r['ls']) <= x['line'] <= int(r['le']) and norm(x['cls'] or '') == t for x in F[R2F[r['id']]]['findings'])
        tp_, fp_ = sum(map(h, P)), sum(map(h, N))
        print('   dev %-13s recall %3d/%-3d = %.2f   precision %.2f' % (t, tp_, len(P), tp_ / len(P) if P else 0, tp_ / (tp_ + fp_) if tp_ + fp_ else 0))
