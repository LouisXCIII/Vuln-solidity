"""Score the human check: human verdict vs agent label, per class. Raw agreement, Gwet AC1, 95% bootstrap CI (2,000 resamples, seed 1).
UNSURE is reported separately and excluded from agreement. Usage (from pick_by_class/): python3 human_check_v1/score_human_check_v1.py"""
import csv, random, json
K = {r['item']: r for r in csv.DictReader(open('human_check_v1/KEY_local_do_not_share.tsv'), delimiter='\t')}
A = {r['item']: r for r in csv.DictReader(open('human_check_v1/kit/answers.tsv'), delimiter='\t')}
assert set(K) == set(A), 'item set mismatch'
def ac1(p):
    n = len(p); po = sum(a == b for a, b in p) / n; pi = (sum(a for a, _ in p) + sum(b for _, b in p)) / (2 * n)
    pe = 2 * pi * (1 - pi); return (po - pe) / (1 - pe) if pe < 1 else 1.0
out = {}
for cls in ('TOD', 'UnusedReturn', 'ALL'):
    rows = [i for i in K if cls == 'ALL' or K[i]['class'] == cls]
    v = {i: A[i]['verdict(VULN/SAFE/UNSURE)'].strip().upper() for i in rows}
    unsure = sum(x == 'UNSURE' for x in v.values()); blank = sum(x not in ('VULN', 'SAFE', 'UNSURE') for x in v.values())
    p = [(int(v[i] == 'VULN'), int(K[i]['agent_label'])) for i in rows if v[i] in ('VULN', 'SAFE')]
    rng = random.Random(1); bs = sorted(ac1([rng.choice(p) for _ in p]) for _ in range(2000))
    out[cls] = dict(n=len(rows), rated=len(p), unsure=unsure, blank=blank, agree=round(sum(a == b for a, b in p) / len(p), 3),
                    ac1=round(ac1(p), 3), ac1_ci95=[round(bs[49], 3), round(bs[1949], 3)],
                    agent_vuln_human_safe=sum(a == 0 and b == 1 for a, b in p), agent_safe_human_vuln=sum(a == 1 and b == 0 for a, b in p))
print(json.dumps(out, indent=1)); json.dump(out, open('human_check_v1/RESULT_human_check_v1.json', 'w'), indent=1)
