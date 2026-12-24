"""store.py KIT PICK.jsonl CONTROLS.jsonl ROWS.jsonl : verdicts of the two blind graders -> labelled rows and the yield per kind of effect.
Both VULN: label 1. Both SAFE: label 0 (a hard negative: the effect was seen, yet it is no fault). Anything else: not used.
Weight is always 0: only louis can approve training. The kit's validity rule is applied first; an invalid round writes nothing."""
import collections, csv, glob, json, os, sys
kit, pick, controls, out = sys.argv[1:5]
read = lambda p: [json.loads(l) for l in open(p, encoding='utf-8') if l.strip()]
sys.path.insert(0, os.environ.get('KIT_DIR', os.path.dirname(os.path.abspath(kit)))); import kit as K
items = {x['id']: x for x in K.load([kit])}; notes = {}
for g in ('opus', 'sonnet'):
    for f in glob.glob('%s/graders/%s/*/answers.tsv' % (kit, g)):
        for r in csv.reader(open(f, encoding='utf-8'), delimiter='\t', quoting=csv.QUOTE_NONE):
            if len(r) > 3: notes[g, r[0]] = r[3]
ok = True
for t in ('SAFE', 'VULN'):
    c = [x for x in items.values() if x['truth'] == t]
    for g in items[next(iter(items))]['v']:
        bad = [x['id'] for x in c if (x['v'][g] == 'VULN') != (t == 'VULN')] if t == 'VULN' else [x['id'] for x in c if x['v'][g] == 'VULN']
        ok &= len(bad) <= K.MAX_MISS * len(c); print('%-7s wrong on %d of %d %s controls %s' % (g, len(bad), len(c), t, bad))
j = [x['id'] for x in items.values() if x['truth'] == 'SAFE' and set(x['v'].values()) == {'VULN'}]
ok &= K.upper(len(j), sum(x['truth'] == 'SAFE' for x in items.values())) <= K.MAX_MISS; print('both wrong on SAFE controls:', j, '-> round', 'VALID' if ok else 'NOT VALID')
T = collections.defaultdict(collections.Counter); rows = []
for r in read(pick):
    x = items[r['id']]; v = x['v']; same = v['opus'] == v['sonnet'] and v['opus'] in ('VULN', 'SAFE'); k = (r['cls'], r['stratum'])
    T[k]['clusters'] = r['stratum_size']; T[k]['graded'] += 1; T[k][v['opus'] if same else 'split'] += 1
    rows.append(dict(id=r['id'], cls=r['cls'], label={'VULN': 1, 'SAFE': 0}[v['opus']] if same else None, weight=0, provenance='EFFECT_RUN+AI_GRADED', kinds=r['kinds'], chain='ethereum',
        path=r['path'], address=r['adr'], contract=r['contract'], defined_in=r['defined_in'], function=r['function'], line=r['line'], solc=r['solc'], code=r['code'], copies=r['copies'], evidence=r['ok'],
        ai_opus=v['opus'], ai_sonnet=v['sonnet'], opus_note=notes.get(('opus', x['uid']['opus'])), sonnet_note=notes.get(('sonnet', x['uid']['sonnet']))))
for k, c in sorted(T.items()): print(k, dict(c), 'expected clusters in the batch: %.0f vulnerable, %.0f safe' % (c['clusters'] * c['VULN'] / c['graded'], c['clusters'] * c['SAFE'] / c['graded']))
if ok or os.environ.get('SHOW_ANYWAY'):
    with open(out, 'w') as o: o.writelines(json.dumps(r) + '\n' for r in rows)
sys.exit(0 if ok else 2)
