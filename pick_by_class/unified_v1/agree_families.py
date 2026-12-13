"""agree_families.py (2026-12-13) - does agreement of INDEPENDENT tool families raise label precision on our corpus?

Replicates the cloud sigmine finding (ERR-041, SmartBugs 889 functions: Reentrancy OR 0.315 -> 3/4-family agreement 0.871) on the
trainset, function level, dev folds only. Families: v10 rules (R:), Slither, Wake, Aderyn, 4naly3er; a family votes for class c in a
function when any of its detectors mapped to c reports a line inside the function. Only functions whose FILE was analysed by every
family in the comparison set are scored (otherwise "tool did not run" masquerades as "tool disagrees").
Labels: arm A = dataset labels; arm B = agent relabels (LLM verdicts, ablation only).
  python3 -I pick_by_class/unified_v1/agree_families.py [--tag v10_pc15] [--fams R,S,W] [--split dev]
"""
import os, sys, json, gzip, argparse, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import features as FE
import train_label_model as TL

TOOLS = {'S': 'slither_v1', 'W': 'wake_v1', 'A': 'aderyn_v1', 'N': 'n4_v1'}
CLS = ['Reentrancy', 'UnusedReturn', 'TOD', 'AccessControl', 'IntegerOU', 'Timestamp', 'DoS', 'BadRandomness']


def wilson_lcb(k, n, z=1.96):
    if n == 0: return 0.0
    p = k / n; d = 1 + z * z / n
    return (p + z * z / (2 * n) - z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5) / d


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--tag', default='v10_pc15'); ap.add_argument('--fams', default='R,S,W')
    ap.add_argument('--split', default='dev')
    ap.add_argument('--dump', default='', help='CLASS:K:RULE -> out/agree_<RULE>.tsv: every function (dev+hold, any label) with >= K families voting CLASS')
    a = ap.parse_args()
    fams = a.fams.split(','); os.chdir(D)
    cmap = TL.rule_class_map(a.tag)
    X = set()
    for p in FE.EXCL: X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
    U2R = collections.defaultdict(set)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
    R2F = {rid: f for f, rs in U2R.items() for rid in rs}
    src = {'R': 'pick_by_class/rules_v10/%s/findings.jsonl.gz' % a.tag}
    src.update({k: 'pick_by_class/rules_v10/%s/findings.jsonl.gz' % v for k, v in TOOLS.items()})
    FD = {k: {o['sha']: o for o in map(json.loads, gzip.open(src[k], 'rt'))} for k in fams}

    def fam_cls(k, x):
        pid = str(x['pid'])
        if k == 'R':
            c = cmap.get('R:' + pid.split('@')[0])
        elif k == 'S':
            c = cmap.get('S:' + pid.split(':', 1)[-1])
        else:
            c = x.get('cls')
        return FE.NORM.get(c, c) if c else None

    if a.dump:
        dc, dk, dr = a.dump.split(':'); dk = int(dk); n = collections.Counter()
        with open(os.path.join(HERE, 'out', 'agree_%s.tsv' % dr), 'w') as fo:
            fo.write('row_id\trule\tclass\tsplit\tfamilies\n')
            for r in rows:
                f = R2F.get(r['id'])
                if not r.get('ls') or not f or any(not FD[k].get(f) or FD[k][f]['fail'] for k in fams): continue
                ls, le = int(r['ls']), int(r['le'])
                votes = sorted({k for k in fams for x in FD[k][f]['findings'] if ls <= x['line'] <= le and fam_cls(k, x) == dc})
                if len(votes) >= dk:
                    sp = 'dev' if FE.fold_of(r) < 3 else 'hold'; n[sp] += 1
                    fo.write('%s\t%s\t%s\t%s\t%s\n' % (r['id'], dr, dc, sp, ''.join(votes)))
        print('dump', dr, dict(n)); return
    drop, rand = TL.relabel_drop()
    res = {}
    for arm in ('A', 'B'):
        for c in CLS:
            recs = []
            for r in rows:
                if not r.get('ls'): continue
                f = R2F.get(r['id'])
                if not f or any(not FD[k].get(f) or FD[k][f]['fail'] for k in fams): continue
                if (FE.fold_of(r) < 3) != (a.split == 'dev'): continue
                cl = FE.NORM.get(r['cls'], r['cls'])
                if arm == 'B' and r['id'] in rand and r['role'] == 'pos': cl = 'BadRandomness'
                if r['role'] == 'pos':
                    if cl != c: continue
                    if arm == 'B' and (r['id'] in drop or (c == 'TOD' and r['source'] == 'erebus')): continue
                    y = 1
                elif r['cls'] == 'OtherLogic' or (cl == c and r['role'] in ('neg_after_fix', 'neg_verified')):
                    y = 0
                else:
                    continue
                ls, le = int(r['ls']), int(r['le'])
                votes = {k for k in fams for x in FD[k][f]['findings'] if ls <= x['line'] <= le and fam_cls(k, x) == c}
                recs.append((y, votes))
            P = sum(y for y, _ in recs)
            R = dict(n=len(recs), pos=P)
            for kmin in range(1, len(fams) + 1):
                hit = [y for y, v in recs if len(v) >= kmin]
                tp = sum(hit)
                R['>=%d' % kmin] = dict(fired=len(hit), tp=tp, precision=round(tp / len(hit), 3) if hit else None,
                                        lcb=round(wilson_lcb(tp, len(hit)), 3), recall=round(tp / P, 3) if P else None)
            fam_alone = {}
            for k in fams:
                hit = [y for y, v in recs if k in v]
                fam_alone[k] = '%d/%d' % (sum(hit), len(hit))
            R['per_family_tp/fired'] = fam_alone
            res['%s/%s' % (arm, c)] = R
            line = '  '.join('%s P %s R %s (%d)' % (kk, R[kk]['precision'], R[kk]['recall'], R[kk]['fired']) for kk in R if kk.startswith('>='))
            print('arm %s %-13s n %5d pos %4d | %s | %s' % (arm, c, R['n'], P, line, fam_alone), flush=True)
    out = os.path.join(HERE, 'out', 'agree_%s_%s_%s.json' % (a.tag, ''.join(fams), a.split))
    json.dump(res, open(out, 'w'), indent=1); print('->', out)


if __name__ == '__main__':
    main()
