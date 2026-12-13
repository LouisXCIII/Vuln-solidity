"""build_ruleset.py - the unified rule set RULESET_v1.{json,md}: every rule that fires, its class, tier and the evidence behind the tier.

Sources of evidence (development numbers only; nothing from the cloud branches' DAppSCAN / cve / SmartBugs tuning counts as evidence):
  dev counts      rules_v10/ledger/v10_pc15/SUMMARY.tsv (arm A = dataset labels, dev) → tier; ledger/v10_pc11_clean (arm B = agent
                  relabels, LLM verdicts, declared ablation) shown beside it, never used for the tier
  blind audit     rules_v10/blind_audit_v1..v3 (independent agent, code + SWC definition only)   → precision by audit (agent, not human)
  label model     unified_v1/out/A/weights_<class>.tsv (arm A, dataset labels)                  → learned weight of the rule's feature
Tier rule (pre-set; the human gate of the research plan is the final word once human gold exists):
  LABEL-CANDIDATE  arm-A dev label-agreement ≥ 0.8 with ≥ 10 TP AND blind-audit precision (if any) ≥ 0.85 → human gold check (≥ 29/29)
  REVIEW           one of the two signals only (e.g. RAND_001: 17/0 on agent labels but blind audit 0.33)
  fix differential (fix_differential_v1/fix_diff_v10_rules.json, U1 pairs_v3 TRAIN only): removed-or-guarded rate on class-matched fixes vs
                   other fixes, Wilson CIs disjoint = evidence free of negative-label contamination. blind ≥ 0.85 + disjoint fix
                   differential → LABEL-CANDIDATE; disjoint fix differential alone → REVIEW
  ANCHOR           fires on ≥ 1 dev positive of its class                                → candidate locator for slicing and model input
  OFF              in vulnerability_analyzer._V10_DROP (measured precision 0.00-0.13)    → not emitted under RULES_V10
"""
import os, re, csv, json, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D)
BLIND = {'RET_V10_ERC20': 0.94, 'TIME_V10_ENTROPY': 0.90, 'RAND_001': 0.33, 'INT_009': 0.07, 'INT_003': 0.07, 'TIME_001': 0.0,
         'DOS_V10_PUSH_OTHER': 0.06, 'DOS_V10_PUSH_ADMIN': 0.08, 'RET_002': 0.13, 'RET_001': 0.40, 'REEN_V10_R1': 0.36,
         'ACC_V10_SETTER': 0.25, 'ACC_V10_FROM': 0.21, 'ACC_V10_IDOR_FROM': 0.18, 'ACC_V10_ACVAR': 0.17, 'ACC_V10_CALLBACK': 0.15,
         'ACC_V10_EXPOSED': 0.15, 'ACC_V10_DELEGATE_PRIV': 0.12, 'ACC_V10_OBJ': 0.05}
# rules that passed a frozen prereg gate on AGENT-RATED gold (PREREG_label_grade_v2 A2); human rating would upgrade or revoke them
# rules that FAILED a frozen prereg gate (PREREG_label_grade_v1 A3): they stay ANCHOR whatever the other signals say
PREREG_FAILED = {'INT_011', 'RET_V10_ERC20', 'TOD_DEFI_NODEADLINE', 'INT_V11_USER_OPERAND'}   # INT_V11: PREREG v3 A1
AGENT_GOLD_PASS = {'RET_V11_USER_TOKEN': 'PREREG v2 A2: dev 46/46 (LCB .944), hold 20/20, agent-rated, homogeneous kit, 2-item margin'}
src = open('vulnerability_analyzer.py', encoding='utf-8', errors='replace').read()
m = re.search(r"_V10_DROP = \{([^}]*)\}", src, re.S)
DROP = set(re.findall(r"'([A-Z0-9_]+)'", m.group(1))) if m else set()
rows = list(csv.DictReader(open('pick_by_class/rules_v10/ledger/v10_pc15/SUMMARY.tsv'), delimiter='\t'))
B = {(r['class'], r['rule']): r for r in csv.DictReader(open('pick_by_class/rules_v10/ledger/v10_pc15_clean/SUMMARY.tsv'), delimiter='\t')}
for k, r in B.items():                                   # classes that exist only in arm B (BadRandomness)
    if not any((x['class'], x['rule']) == k for x in rows): rows.append(dict(r, TP='0', FP='0', _onlyB=True))
FX = json.load(open('pick_by_class/fix_differential_v1/fix_diff_v10_rules.json'))['rules'] if os.path.exists('pick_by_class/fix_differential_v1/fix_diff_v10_rules.json') else {}
W = {}
WD = 'pick_by_class/unified_v1/out/A_full'
for c in (os.listdir(WD) if os.path.isdir(WD) else []):
    if c.startswith('weights_'):
        for r in csv.DictReader(open(os.path.join(WD, c)), delimiter='\t'):
            W[(c[8:-4], r['feature'])] = float(r['weight'])
out = []
for r in rows:
    rid, cls = r['rule'], r['class']; tp, fp = int(r['TP']), int(r['FP'])
    prec = tp / (tp + fp) if tp + fp else None; b = BLIND.get(rid)
    rb = B.get((cls, rid)); btp, bfp = (int(rb['TP']), int(rb['FP'])) if rb else (0, 0)
    sig_lab = prec is not None and prec >= 0.8 and tp >= 10; sig_bl = b is not None and b >= 0.85
    fx = FX.get(rid, {}); sig_fx = bool(fx.get('disjoint'))
    if rid in AGENT_GOLD_PASS: tier = 'LABEL-AGENT-GOLD'
    elif rid in DROP: tier = 'OFF'
    elif rid in PREREG_FAILED: tier = 'ANCHOR'
    elif (sig_lab and (b is None or sig_bl)) or (sig_bl and sig_fx): tier = 'LABEL-CANDIDATE'
    elif sig_bl or sig_lab or sig_fx or (btp >= 10 and btp / max(1, btp + bfp) >= 0.8): tier = 'REVIEW'
    elif tp >= 1 or btp >= 1: tier = 'ANCHOR'
    else: tier = 'ANCHOR-UNPROVEN'
    out.append(dict(rule=rid, cls=cls, tier=tier, ablation_only_class=cls == 'BadRandomness', dev_tp=tp, dev_fp=fp,
                    dev_agree=None if prec is None else round(prec, 3), armB_tp=btp, armB_fp=bfp,
                    blind_audit_precision=b, model_weight=W.get((cls, 'R:' + rid)),
                    fixdiff='%s/%s vs %s/%s' % (fx.get('match_ab'), fx.get('match_n'), fx.get('other_ab'), fx.get('other_n')) if fx else None, fixdiff_disjoint=sig_fx))
for rid in sorted(DROP - {o['rule'] for o in out}):
    out.append(dict(rule=rid, cls=None, tier='OFF', ablation_only_class=False, dev_tp=0, dev_fp=0, dev_agree=None, armB_tp=0, armB_fp=0,
                    blind_audit_precision=BLIND.get(rid), model_weight=None, fixdiff=None, fixdiff_disjoint=False))
out.sort(key=lambda o: (o['cls'] or 'zz', ['LABEL-AGENT-GOLD', 'LABEL-CANDIDATE', 'REVIEW', 'ANCHOR', 'ANCHOR-UNPROVEN', 'OFF'].index(o['tier']), -(o['dev_tp'] or 0)))
json.dump(out, open('pick_by_class/unified_v1/RULESET_v1.json', 'w'), indent=1)
L = ['# RULESET_v1 (generated by build_ruleset.py, 2026-12-11)', '',
     'Tiers: LABEL-AGENT-GOLD → passed a frozen prereg gate on agent-rated gold (emitted as label, caveats in the prereg); LABEL-CANDIDATE → gold check before any label use; ANCHOR → locator/model input only; OFF → not emitted under RULES_V10.',
     'Tier from arm A (dataset labels, dev split, v10_pc15; label-AGREEMENT, not true precision). Arm B (agent relabels, LLM verdicts) shown',
     'beside it, never used for the tier. blind = independent-agent audit (not human). BadRandomness exists only in arm B: ablation only.', '',
     '| class | rule | tier | arm A dev TP/FP | arm A agree | arm B TP/FP | blind P | fix diff matched vs other (disjoint) | model weight (arm A) |', '|---|---|---|---|---|---|---|---|---|']
for o in out:
    L.append('| %s%s | %s | %s | %d/%d | %s | %d/%d | %s | %s | %s |' % (o['cls'], ' (ablation)' if o['ablation_only_class'] else '', o['rule'], o['tier'],
             o['dev_tp'], o['dev_fp'], o['dev_agree'], o['armB_tp'], o['armB_fp'], o['blind_audit_precision'],
             (o.get('fixdiff') or '') + (' ✓' if o.get('fixdiff_disjoint') else ''), o['model_weight']))
c = collections.Counter(o['tier'] for o in out)
L += ['', 'Totals: ' + ', '.join('%s %d' % kv for kv in c.most_common())]
open('pick_by_class/unified_v1/RULESET_v1.md', 'w').write('\n'.join(L) + '\n')
print(dict(c)); print([o['rule'] for o in out if o['tier'] == 'LABEL-CANDIDATE'])
