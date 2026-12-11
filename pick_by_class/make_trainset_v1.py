"""Train-ready function-level set from picks_v1_gated3 (decisions of the 2026-12-06 pilot review, see PLAN_DATASET.md 9).
Kept positives: status 'safe' (pairs_v3 TRAIN family or non-contest source) that passed gates v3, from these sources only:
  T1-FIX (pairs_v3), T1-EXPLOIT (DeFiHackLabs < 2025, erebus core), T2-CVE, T2-AUDIT (Sherlock/C4/Solodit, title rules),
  T3-FORGE and erebus non-core ('T1-EXPLOIT-aux' -> weak) with reduced weight.
Excluded as positives: DAppSCAN (pilot: Reentrancy 0/8 plausible, DoSGas ~2-4/8, AccessControl many already guarded),
  every 'check' row (awaiting the formal session's val/test/sealed overlap check), every 'gate_fail' row.
Negatives: the after-fix side of each fix pair and CGT contracts verified NOT to have the property (weight 1.0), and OtherLogic positives (weight 0.5, negative for
  every CL10 head). Weights: T0-FORGE 1.0 (P5 dynamically-confirmed, above T1), T1 1.0, T2 0.8, T3/aux 0.4.  Classes with < MIN_POS positives are reported, not trained.
Usage: python3 -I pick_by_class/make_trainset_v1.py [pick_by_class/out/picks_v1_gated3.jsonl.gz]
Output: out/trainset_v1.jsonl.gz, out/trainset_v1_stats.json"""
import os, sys, json, gzip, collections
HERE = os.path.dirname(os.path.abspath(__file__))
CL10 = ['Reentrancy', 'UncheckedCall', 'UnusedReturn', 'IntegerOU', 'Timestamp', 'TOD', 'AccessControl', 'CallToUnknown', 'DoS', 'DoSGas']
# T0-FORGE: P5 dynamically-confirmed (a demonstrated exploit in a local EVM sandbox, PoC-grade) -> top tier, weight 1.0, above T1.
# Distinct from the weak static Foundry tier T3-FORGE (0.4). Produced by sigmine/p5_foundry (solidity-vuln-pipeline); see ERR-018 and
# sigmine/p5_foundry/overlay_t0.py, which can also overlay these onto trainset_v1 directly without re-running this script.
W = {'T0-FORGE': 1.0, 'T1-FIX': 1.0, 'T1-EXPLOIT': 1.0, 'T2-CVE': 0.8, 'T2-AUDIT': 0.8, 'T2-CGT': 0.8, 'T3-FORGE': 0.4, 'T3-TAG': 0.4, 'T1-EXPLOIT-aux': 0.4}
MIN_POS = 40
MERGE = {'UncheckedCall': 'UnusedReturn'}          # one 'unchecked return' head: SWC-104 + ignored ERC20 return

def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'out', 'picks_v1_gated3.jsonl.gz')
    rows = [json.loads(l) for l in gzip.open(src, 'rt')]
    keep = []; st = collections.defaultdict(collections.Counter)
    for r in rows:
        if r['status'] != 'safe': st['_excluded']['status_' + r['status']] += 1; continue
        if r['source'] == 'dappscan': st['_excluded']['dappscan'] += 1; continue
        c = MERGE.get(r['cls'], r['cls'])
        if r['label'] == 1:
            w = W.get(r['tier'])
            if w is None: st['_excluded']['tier_' + r['tier']] += 1; continue
            keep.append(dict(r, cls=c, weight=w, role='pos' if c in CL10 else 'hardneg_otherlogic'))
        else:   # after-fix side of a fix pair, or a CGT contract verified NOT to have the property (same mechanism present)
            keep.append(dict(r, cls=c, weight=1.0, role='neg_after_fix' if r.get('pair') else 'neg_verified'))
    for r in keep:
        if r['role'] == 'hardneg_otherlogic': r['weight'] = 0.5
        st[r['cls']][r['role']] += 1; st[r['cls']]['w_' + r['role']] += r['weight']
    per = {}
    for c in [x for x in CL10 if x not in MERGE]:
        P = [r for r in keep if r['cls'] == c and r['role'] == 'pos']
        per[c] = dict(pos=len(P), pos_T0=sum(r['tier'] == 'T0-FORGE' for r in P),
                      pos_T1=sum(r['tier'].startswith('T1-') and r['tier'] != 'T1-EXPLOIT-aux' for r in P),
                      pos_T2=sum(r['tier'].startswith('T2') for r in P), pos_T3_or_aux=sum(r['tier'].startswith('T3') or r['tier'] == 'T1-EXPLOIT-aux' for r in P),
                      neg_after_fix=sum(1 for r in keep if r['cls'] == c and r['role'] == 'neg_after_fix'),
                      neg_verified=sum(1 for r in keep if r['cls'] == c and r['role'] == 'neg_verified'),
                      families=len({r['family'] for r in P}), groups=len({r['group'] for r in P}),
                      ge08=round(sum(1 for r in P if r.get('ge08')) / len(P), 3) if P else None,
                      ge08_neg=(lambda N: round(sum(1 for r in N if r.get('ge08')) / len(N), 3) if N else None)(
                          [r for r in keep if r['cls'] == c and r['role'] in ('neg_after_fix', 'neg_verified')]),
                      trainable=len(P) >= MIN_POS)
    with gzip.open(os.path.join(os.path.dirname(src), 'trainset_v1.jsonl.gz'), 'wt') as fo:
        for r in keep:
            fo.write(json.dumps({k: r.get(k) for k in ('id', 'cls', 'role', 'label', 'weight', 'tier', 'source', 'family', 'group', 'cluster', 'pair',
                                                      'file', 'func', 'ls', 'le', 'ge08', 'ref', 'code', 'callee_code', 'gate_note')}, ensure_ascii=False) + '\n')
    out = dict(per_class=per, hard_negatives_otherlogic=sum(1 for r in keep if r['role'] == 'hardneg_otherlogic'), rows=len(keep),
               excluded=dict(st['_excluded']), min_pos=MIN_POS, merged=MERGE, weights=W)
    json.dump(out, open(os.path.join(os.path.dirname(src), 'trainset_v1_stats.json'), 'w'), indent=1, ensure_ascii=False)
    for c, v in per.items(): print('%-13s pos %4d (T1 %3d, T2 %3d, T3/aux %3d)  neg_pair %3d  neg_verified %4d  families %3d  ge08 pos %s / neg %s  %s' % (
        c, v['pos'], v['pos_T1'], v['pos_T2'], v['pos_T3_or_aux'], v['neg_after_fix'], v['neg_verified'], v['families'], v['ge08'], v['ge08_neg'], 'TRAIN' if v['trainable'] else 'too few'))
    print('hard negatives (OtherLogic):', out['hard_negatives_otherlogic'], '| rows', len(keep), '| excluded', out['excluded'])

if __name__ == '__main__':
    main()
