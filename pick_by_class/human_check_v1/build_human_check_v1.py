"""Blind human check of agent labels (TOD, UnusedReturn): 50 items per class, 25 agent-VULN + 25 agent-SAFE,
one item per family (family-disjoint), drawn by a fixed seed from release_v2 eval_agent_gold. The kit shows code only,
never agent verdicts; the KEY stays local. Run from pick_by_class/."""
import gzip, json, random, hashlib, os
SEED, N = 20261216, 25
R = [json.loads(l) for l in gzip.open('release_v2_2026-12-16/eval_agent_gold.jsonl.gz', 'rt')]
rng = random.Random(SEED); items = []
for cls in ('TOD', 'UnusedReturn'):
    used = set()
    for lab in ('1', '0'):
        pool = sorted((r for r in R if r['cls'] == cls and str(r['label']) == lab), key=lambda r: r['id'])
        rng.shuffle(pool); k = 0
        for r in pool:
            if k == N: break
            if r['family'] in used: continue
            used.add(r['family']); items.append(r); k += 1
        assert k == N, (cls, lab, k)
rng.shuffle(items)
os.makedirs('human_check_v1/kit', exist_ok=True)
with open('human_check_v1/kit/items.md', 'w') as f, open('human_check_v1/kit/answers.tsv', 'w') as a, \
     open('human_check_v1/KEY_local_do_not_share.tsv', 'w') as k:
    a.write('item\tclass\tverdict(VULN/SAFE/UNSURE)\tnote\n'); k.write('item\tid\tclass\tagent_label\tfamily\n')
    for i, r in enumerate(items, 1):
        it = 'H%03d' % i
        f.write('## %s — class: %s\nContract file: `%s`, function `%s`\n\n```solidity\n%s\n```\n' % (it, r['cls'], r['file'], r['func'], r['code']))
        if r.get('callee_code') and r['callee_code'] != 'None':
            f.write('\nHelpers / modifiers / callees in the same contract:\n\n```solidity\n%s\n```\n' % r['callee_code'])
        f.write('\n')
        a.write('%s\t%s\t\t\n' % (it, r['cls'])); k.write('%s\t%s\t%s\t%s\t%s\n' % (it, r['id'], r['cls'], r['label'], r['family']))
print(len(items), hashlib.sha256(open('human_check_v1/KEY_local_do_not_share.tsv', 'rb').read()).hexdigest()[:16])
