# Weak-label audit of release_weak_v1 train (formal session, 2026-12-21)

Read-only. Input: `train.jsonl.gz` (750,398 rows). A cell is scored if `w > 0` (target `y`) or else `w_weak > 0`
(target `y_weak`, trainer weight `w_weak * 0.3`). The measured precision values come from existing blind two-rater
samples in this repo; the raters are agents, not humans.

## 1. The weak weights claim far more confidence than measured precision supports
`w_weak = |2P - 1|` (pws_integrate_v2.py), so a weak positive with weight w implies P(vuln) = (1 + w) / 2.

| class | weak positives: weight values (cells) | implied P | measured precision of the same kind of label |
|---|---|---|---|
| IntegerOU | 0.65 (54.8k), 0.46 (18.2k), 0.94 (15.3k), 0.79 (14.9k); 135k with no prov | 0.73-0.97 | trainset positives 10/67 = 0.15; rule hits 1/68; old weak audit 0.23; modern rules 0/4 |
| AccessControl | 0.96-1.00 | 0.98-1.00 | old weak audit 0.43; modern rules v13 0.16 (3/19) |
| Timestamp | 0.41 (2.2k), 0.85 (1.1k) | 0.71-0.93 | trainset positives 1/91 = 0.01; old weak audit 0.05; wave-5 rules 0.32 |
| DoS | 0.13 (7.0k), 0.34 (6.7k), 0.96 (2.0k) | 0.57-0.98 | modern rules 0.03-0.14 |
| Reentrancy | 0.53, 0.86; zellic_d2 rule_v10 top-up 1.0 (656) | 0.77-1.00 | v10/v12 rules on modern code 0.06 (wave 5), 0.06 (v13 fresh) |
| TOD | zellic_d4 rule_v10 top-up 1.0 (1,233); def_weak 0.2 (3.9k) | 1.00 / 0.60 | rules v13 fresh 0.50; trainset positives 18/53 = 0.34 |
| CallToUnknown | agent gold 0.95, guard mutants 0.67 | 0.98 / 0.84 | mutants 0.673 (blind) - consistent |
| UnusedReturn | def_weak 0.20-0.25, slither 0.30 | 0.60-0.65 | 0.85-0.91 - under-confident (safe direction) |

Sources: `agent_labels_v1/out/score.json` (stratum A_class_pos = existing trainset positives), `rules_v13/RESULTS_v13.md`,
`HANDOFF_2026-12-17.md` §2.

## 2. Positives without provenance
Weak positives with no `prov` entry and no `weak_tier`: IntegerOU 135,393, DoSGas 26,922, DoS 15,630, Timestamp 3,284,
AccessControl 2,688, Reentrancy 1,304. Almost all of them are anchored at FN_ENTRY. Their weights come from the PWS label
model, and no blind sample can be mapped to them. They cannot be audited per source.

## 3. IntegerOU on Solidity >= 0.8
18,976 train rows with pragma_era 0.8 are IntegerOU positives, but only 5,739 (30 %) of these slices contain the
`unchecked` token (vocab_v9 id 331). The other 13,237 rows use checked arithmetic, which reverts on overflow. These are
almost certainly false positives; 6,209 of them are even "strong" (w > 0, tier definition).
IntegerOU is positive on 46 % of 0.4-era rows and 8 % of 0.8-era rows. The label mostly encodes the pragma era.

## 4. Negatives
About 700k silent cells per class are weak negatives (target 0, total weight about 200k per class). For most classes
rule silence is close to SAFE (A_rule_silent 0/34, 0/58). It is not for TOD and UnusedReturn: site-silent functions are
VULN 20/138 (14 %) and 30/192 (16 %).
Positive : negative loss mass is about 1 : 200 for Reentrancy, AccessControl and CTU.

## 5. What this means
The model is trained to reproduce the rules and the PWS model with near-certain weight on classes where those rules are
right about 5-20 % of the time on modern code. This matches the known failure mode of noisy vulnerability datasets:
20-71 % of labels inaccurate and large in-distribution / real-world gaps (Croft et al. ICSE'23; Chakraborty et al. TSE'21;
Nie et al. ISSTA'23). Label models fitted on one code era are not calibrated on another; this is the supervision-drift
problem in the weak-supervision literature.

## 6. Proposed fix (release_weak_v2; do not overwrite v1)
1. Recalibrate `w_weak` per (class, source, era) to the measured blind precision: w = 2*prec - 1 when prec > 0.5;
   otherwise keep the cell only as a weak positive at low weight (<= prec) or drop it from the positive loss.
   Top-ups labelled by rule_v10 get the rule's measured precision (TOD 0.50, Reentrancy 0.06), not 1.0.
2. IntegerOU: clear positives on pragma >= 0.8 slices without `unchecked`/assembly. That includes the 6,209 strong ones,
   since this tier assigns them from the definition rule.
3. Positives with no provenance: attach their LF pattern from the PWS run, or weight them with the class's lowest measured
   precision.
4. TOD / UnusedReturn site-silent negatives: down-weight them to prec(SAFE) = 0.84-0.86, or treat them as unlabelled (PU).
5. Classes whose best measured precision is < 0.3 on modern code (AC, DoS, Reentrancy, CTU apart from agent gold,
   IntegerOU >= 0.8): train only on agent-gold / judged / mutant labels with measured precision, use the abstain gate,
   and report them as low-coverage.
6. After the rebuild: run confident learning (cleanlab) on out-of-fold predictions to flag remaining label errors, and
   take a fresh blind sample per (class, source) to verify the new weights.

## 7. Metadata shortcuts (scored cells, train)
I scored each class using one metadata field at a time: per-category positive rate as the score, weighted AUC. The input
tokens contain no `<SOLC_*>` / `<GK_*>` markers (checked on a 10 % sample), so these fields leak only through code style.

| class | era | src_kind | slice_method | anchor pattern_id | n_tokens |
|---|---|---|---|---|---|
| CallToUnknown | 0.77 | 0.997 | 0.997 | 1.000 | 0.68 |
| UnusedReturn | 0.74 | 0.957 | 0.50 | 0.76 | 0.65 |
| TOD | 0.66 | 0.83 | 0.71 | 0.91 | 0.53 |
| Timestamp | 0.58 | 0.59 | 0.50 | 0.85 | 0.67 |
| Reentrancy | 0.60 | 0.67 | 0.58 | 0.84 | 0.54 |
| UncheckedCall | 0.68 | 0.66 | 0.50 | 0.83 | 0.52 |
| IntegerOU | 0.71 | 0.68 | 0.50 | 0.70 | 0.70 |

Share of positive cells that sit in a (src_kind, anchor) group with no negative cell at all, i.e. the label is fully
determined by "which source, which rule anchored it": UnusedReturn 79 %, TOD 73 %, CallToUnknown 68 %, Reentrancy 25 %,
DoSGas 8 %, DoS 8 %. Examples: slither_new UnusedReturn 100 % positive in every era; anchor RET_001 12,920/12,920;
TOD_T1 2,414/2,414; topup_zellic_d4_TOD 1,233/1,233. Only positive cells are scored there, so the model gets no signal
to separate a rule's true positives from its false positives (TOD_T1 measured 0.50). It can at best re-learn the rule
plus the source's code style.
Fix: in each such group, add the blind-rated SAFE rule hits (wave 5, rules_v13 validate, CTU adjudication SAFE 957 + 300,
TOD/UR kits) as hard negatives. Otherwise train those classes conditionally on rated items only. Acceptance check: after
the rebuild, no class keeps more than 10 % of its positives in a group with no negatives, and per-field AUC ≤ 0.75.
