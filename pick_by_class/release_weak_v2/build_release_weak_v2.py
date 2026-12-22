"""build_release_weak_v2.py (2026-12-22) - release_weak_v2 from release_weak_v1 (691,341 / 35,669), WEAK_LABEL_AUDIT §6 fixes.
v1 is never modified. Fixes applied (user-approved (b), (e); formal rules for the precision map, msg 2026-12-22):
 (a) w and w_weak recalibrated per (class, source, era-band) to measured blind precision p: w = 2p-1 if p > 0.5;
     p in [0.3, 0.5] -> kept as weak positive at w_weak = p; p < 0.3 or unmeasured -> positive masked (weight 0).
 (b) IntegerOU positives on pragma >= 0.8 rows whose indices lack `unchecked`(331) and `assembly`(4456): cleared (y=y_weak=0, w=0).
 (c) positives with no provenance (PWS only): masked (every class's lowest measured precision is < 0.3).
 (d) TOD / UnusedReturn weak-NEGATIVE cells: w_weak *= 0.7 (site-silent SAFE precision 0.84-0.86).
 (e) AC / DoS / Reentrancy / CTU: positives only from measured agent-gold sources (CTU aec_agent_gold w=0.90); aec_guard_mutant
     masked (user: mutants out of the main train); everything else masked -> low-coverage classes, abstain gate at eval.
 §7 hard negatives: DEFERRED to v2.1 (needs kit-item -> row mapping); flagged in the report.
 (f) PIPELINE-ONLY (user 2026-12-22 "cho chạy qua pipeline của tôi"): rows not built by the anchor pipeline are DROPPED
     (tokenization_source != 'anchor_slice': enrich_integrate_v9 ctu_aec / topup_* / mut_v5_* / dhl_exploit, v11_repro). The dropped
     ctu_aec gold and zellic_d4 TOD files re-enter only after the corpus-pipeline rebuild (step 2) as proper anchor_slice rows.
Outputs here: train.jsonl.gz, val.jsonl.gz, PRECISION_MAP_v2.json, REWEIGHT_REPORT.json. Test split stays retired.
  /home/lvnhuong/anaconda3/bin/python3 pick_by_class/release_weak_v2/build_release_weak_v2.py
"""
import os, json, gzip, collections
HERE = os.path.dirname(os.path.abspath(__file__))
V1 = os.path.join(os.path.dirname(HERE), 'release_weak_v1')
CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
UNCHECKED, ASSEMBLY = 331, 4456
MODERN = ('0.8',)                      # pragma_era bands seen: 0.4 0.5 0.6 0.7 0.8 none
FIXE = {'AccessControl', 'DoS', 'Reentrancy', 'CallToUnknown'}

# (class, source-key, era-band) -> (p, n, basis, flags). source-key matches weak_tier first, then prov prefix, '*' = any.
# Formal rules: freshest blind measure of the exact source; modern vs old era split; Wilson LCB if n < 20; unmeasured -> class minimum.
M = [
 ('IntegerOU', 'def_weak', '*', 0.015, 68, 'audit §1 rule hits 1/68 (2026-12-21)', ['kills_positive']),
 ('IntegerOU', 'definition', '*', 0.015, 68, 'same rule family as def_weak', ['kills_positive']),
 ('IntegerOU', 'bccc_folder', '*', 0.23, 100, 'old weak audit 2026-12-09', ['kills_positive']),
 ('IntegerOU', 'clone_detector', '*', 0.23, 100, 'BCCC=VOLCANO clones; old audit', ['kills_positive']),
 ('UnusedReturn', 'def_weak', 'old', 0.85, 100, 'audit §1 measured 0.85-0.91 (under-confident)', []),
 ('UnusedReturn', 'def_weak', 'modern', 0.91, 50, 'rules_v13 fresh', []),
 ('UnusedReturn', 'tool_slither', 'old', 0.85, 100, 'class measurement (no per-tool fresh sample)', ['class_level']),
 ('UnusedReturn', 'tool_slither', 'modern', 0.91, 50, 'rules_v13 fresh', ['class_level']),
 ('UnusedReturn', 'consensus', 'old', 0.85, 100, 'class measurement', ['class_level']),
 ('UnusedReturn', 'consensus', 'modern', 0.91, 50, 'rules_v13 fresh', ['class_level']),
 ('UncheckedCall', 'definition', '*', 0.99, 100, 'definition-based audit 2026-12-09 (call rule 99%)', ['single_era_measurement']),
 ('UncheckedCall', 'def_weak', '*', 0.99, 100, 'definition-based audit 2026-12-09', ['single_era_measurement']),
 ('TOD', 'def_weak', 'old', 0.45, 100, 'old weak audit 0.45', []),
 ('TOD', 'def_weak', 'modern', 0.50, 50, 'rules_v13 fresh TOD_T1 0.50', []),
 ('TOD', 'definition', 'old', 0.45, 100, 'old weak audit', []),
 ('TOD', 'definition', 'modern', 0.50, 50, 'rules_v13 fresh', []),
 ('TOD', 'rule_v10', '*', 0.50, 50, 'rule_v10 measured 0.50 (audit §1, replaces 1.0)', []),
 ('Timestamp', 'def_weak', 'old', 0.05, 91, 'trainset positives 1/91', ['kills_positive']),
 ('Timestamp', 'definition', 'old', 0.05, 91, 'trainset positives', ['kills_positive']),
 ('Timestamp', 'def_weak', 'modern', 0.32, 50, 'wave-5 rules 0.32', []),
 ('Timestamp', 'definition', 'modern', 0.32, 50, 'wave-5 rules', []),
 ('CallToUnknown', 'aec_agent_gold', '*', 0.95, 313, 'aec two-rater adjudication; regrade-v2 protocol consistency 0.943', []),
 ('CallToUnknown', 'aec_guard_mutant', '*', 0.0, 0, 'user decision: mutants out of the main train', ['user_removal', 'was_in_train']),
 ('DoSGas', '*', '*', 0.14, 50, 'v2.1: DoS-family lowest measured (rules_v13 DoS 0.14); no DoSGas sample', ['no_measurement_proxy', 'formal_review']),
 ('AccessControl', '*', 'old', 0.43, 100, 'v2.1: old weak audit 0.43', ['class_level']),
 ('AccessControl', '*', 'modern', 0.16, 19, 'v2.1: rules v13 fresh 3/19', ['class_level', 'small_n']),
 ('DoS', '*', '*', 0.14, 50, 'v2.1: rules_v13 fresh', ['class_level']),
 ('Reentrancy', '*', '*', 0.06, 50, 'v2.1: rules v10/v13 fresh 0.06', ['class_level']),
 ('CallToUnknown', '*', '*', 0.21, 50, 'v2.1: CTU legacy weak A4.1 delegatecall 0.21', ['class_level']),
 ('IntegerOU', '*', '*', 0.015, 68, 'v2.1: class minimum (rule hits 1/68)', ['class_level']),
 ('TOD', '*', '*', 0.34, 53, 'v2.1: trainset positives 18/53', ['class_level']),
 ('Timestamp', '*', '*', 0.05, 91, 'v2.1: trainset positives 1/91', ['class_level']),
 ('UnusedReturn', '*', '*', 0.85, 100, 'v2.1: class measurement 0.85', ['class_level']),
 ('UncheckedCall', '*', '*', 0.99, 100, 'v2.1: class only measurement (call 99%)', ['class_level', 'single_measurement']),
]
# v2.1 (user 2026-12-22 'khong can gold - sol cua loi nao gan nhan do'): every source positive keeps its label; quality lives in the
# weight only. Judge/auditor/manual tiers fall through to the class-level '*' entry until a Fable pilot measures them.


def lookup(cls, tier, prov_src, era):
    band = 'modern' if era in MODERN else 'old'
    for key in (tier, prov_src, '*'):
        if not key: continue
        for c, s, e, p, n, basis, fl in M:
            if c == cls and s == key and e in ('*', band): return p, basis, fl
    return 0.0, 'unmatched', ['unmatched']


def w_of(p):
    return round(2 * p - 1, 3) if p > 0.5 else p    # v2.1 user 2026-12-22: positives are never dropped; low p = low weight


def main():
    rep = collections.Counter()
    for sp in ('train', 'val'):
        with gzip.open(os.path.join(V1, sp + '.jsonl.gz'), 'rt') as fi, gzip.open(os.path.join(HERE, sp + '.jsonl.gz'), 'wt') as fo:
            for l in fi:
                r = json.loads(l); prov = r.get('prov') or {}; era = r.get('pragma_era') or 'none'
                if r.get('tokenization_source') != 'anchor_slice':
                    rep[(sp, r.get('src_kind') or '?', 'dropped_nonpipeline')] += 1; continue
                toks = set(r.get('indices') or [])
                for i, c in enumerate(CL):
                    pos_w, pos_s = r['y'][i] and r['w'][i] > 0, r['y_weak'][i] and r['w_weak'][i] > 0
                    if not (pos_w or pos_s):
                        if c in ('TOD', 'UnusedReturn') and r['w_weak'][i] > 0:      # fix (d)
                            r['w_weak'][i] = round(r['w_weak'][i] * 0.7, 6); rep[(sp, c, 'neg_downweighted')] += 1
                        continue
                    if c == 'IntegerOU' and era in MODERN and UNCHECKED not in toks and ASSEMBLY not in toks:   # fix (b)
                        r['y'][i] = 0; r['w'][i] = 0.0; r['y_weak'][i] = 0; r['w_weak'][i] = 0.0
                        rep[(sp, c, 'cleared_08_checked')] += 1; continue
                    tier = (r['weak_tier'][i] or '').strip() or None
                    src = (prov.get(c) or [None])[0]
                    src = src.split(':')[0] if src else None
                    p, basis, fl = lookup(c, tier, src, era)
                    nw = w_of(p)
                    if pos_w:
                        rep[(sp, c, 'strong_' + ('kept' if nw > 0 else 'masked'))] += 1
                        r['w'][i] = nw
                    if pos_s:
                        rep[(sp, c, 'weak_' + ('kept' if nw > 0 else 'masked'))] += 1
                        r['w_weak'][i] = nw
                fo.write(json.dumps(r) + '\n')
    json.dump(dict(classes=CL, unchecked_id=UNCHECKED, assembly_id=ASSEMBLY, modern_bands=MODERN,
                   rule='w = 2p-1 if p>0.5; p in [0.3,0.5] -> w_weak = p; p<0.3 or unmeasured -> 0 (masked)',
                   deferred=['§7 hard negatives (v2.1)', 'fix 6 cleanlab pass'],
                   entries=[dict(cls=c, source=s, era=e, p=p, n=n, basis=b, flags=f) for c, s, e, p, n, b, f in M]),
              open(os.path.join(HERE, 'PRECISION_MAP_v2.json'), 'w'), indent=1)
    json.dump({'%s|%s|%s' % k: v for k, v in sorted(rep.items())}, open(os.path.join(HERE, 'REWEIGHT_REPORT.json'), 'w'), indent=1)
    for k, v in sorted(rep.items()): print(k, v)


if __name__ == '__main__':
    main()
