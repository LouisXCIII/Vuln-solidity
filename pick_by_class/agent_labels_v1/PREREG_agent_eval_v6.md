# PREREG agent eval v6 — 4-seed ensemble AGENT_LABEL models on a fresh, family-disjoint, stratified gold kit (2026-12-15, BEFORE any v6 run)

Status: frozen before the ensemble is re-run, before the kit is sampled and before any rating; changes only by dated addendum. User
("tiếp tục", 2026-12-15) after the proposal: (1) the model is the 4-seed ensemble declared up front; (2) a fresh gold kit v6.
Predecessor: PREREG_agent_labels_v1 (+A1–A8). A8's verdicts stand; the descriptive post-hoc ensemble numbers there are not evidence.

## 1. Model (declared now)
For each of TOD, IntegerOU, Timestamp: the A6 primary training rows (agreed + third-rater AGENT_LABEL of the class's own sub-label,
eval families and QC removed), UniXcoder recipe of mutation v2 §3, seeds 20261215, 1, 2, 3, retrained by ensemble_v6.py; model score =
mean of the four sigmoid scores. Definitions as now in force (TOD without TOD_APPROVE, IntegerOU without RECIPIENT_ADD / PPS); the
definition variants are re-run the same way and reported, decision-bearing only if the user selects them before the kit is rated.

## 2. Kit v6 (pick_by_class/human_gold_v6/, local)
Candidate pool per class = trainset rows NOT in features.excluded_ids(), not in any earlier kit (gold, mutation, prevalence, v5,
agent-label KEY), code ≤ 6000 chars, whose family IS an evaluation family (so every v6 row is family-disjoint from the AGENT_LABEL
training rows), and which are class candidates: rows labelled with the class (positives / neg_fix), OtherLogic rows where a class
rule fires, OtherLogic rows with a class site (agent_labels build_pool.site). Strata, sampled without replacement (seed 20261216):
- S1 model-top: the 40 highest ensemble scores;
- S2 rule-hit: 40 uniform among the remaining rows where a v10 class rule fires;
- S3 random: 60 uniform among all remaining candidates.
≤ 3 rows per family per stratum. Two isolated raters (Opus 5.5, Fable 5.1) + Sonnet tie-break under the A5 QC gate; KEY-free;
DEFINITIONS asserted per class; the kit also carries the 15 480-dev QC items of the class (scored as QC, never as evaluation).

## 3. Metrics and decision
Primary: inverse-probability-weighted AP over the candidate pool (each rated item weighted by its stratum's pool size / sample size),
model ensemble vs RULE-BEST (the single class rule with the highest weighted AP on v6 — chosen after rating, favouring the rule) and
RULE-ANY; stratified bootstrap (resample within strata, 2000, seed 20261215). POSITIVE iff the 95% lower bound of weighted
AP(ensemble) − max weighted AP(comparators) > 0. Secondary: unweighted AP, per-stratum VULN rates, the era strata (A7), precision@k
of the ensemble in S1. If a class has fewer than 30 agreed VULN in the kit, it is reported as underpowered, no decision.

## Addendum A1 (before any run) — candidate pool sizes (design input only)
TOD 1485 (class positives 144, OtherLogic rule hits 151, OtherLogic site 1190); IntegerOU 721 (77 / 1 / 643); Timestamp 655
(positives 47, neg_fix 56, rule hits 62, site 490). Rows with any class rule firing: TOD 194, IntegerOU 37, Timestamp 115 (S2 takes
all when fewer than 40 remain).

## Addendum A2 (2026-12-15, before the v6 kit is built or rated)
The §3 bootstrap resamples FAMILIES within each stratum (cluster bootstrap; a plain item bootstrap under-covers with few positives
and several rows per family), 2000 resamples, seed 20261215. The item-level bootstrap is reported as secondary. Decision unchanged.

## Addendum A3 (2026-12-15, before the v6 kit is built or rated)
User decision (agent labels A11): the approve race counts as TOD. By §1 the TOD model of v6 is therefore the def_plus_TOD_APPROVE
4-seed ensemble (TOD + TOD_APPROVE training labels), and S1 of the TOD kit is drawn by its score. IntegerOU stays without
RECIPIENT_ADD / PPS (still undecided); Timestamp unchanged.

## Addendum A4 (2026-12-15, kit built, BEFORE rating)
Ensembles (ensemble_v6.py 73366cf + MODEL_ARM 6648916): TOD = TOD+approve arm (481 training rows, 291 VULN), IntegerOU primary
(782 / 63), Timestamp primary (424 / 60); each 4 seeds. Kit pick_by_class/human_gold_v6: 450 items = per class S1 40 + S2 + S3 60 +
15 QC. TOD pool 1485; IntegerOU pool 721 (S2 = all 25 rule hits left); Timestamp pool 655 (S2 40 of 114). Inverse-probability
weights are in the KEY (S1 1.0; S2 = pool/sample; S3 = pool/sample). DEFINITIONS sections IntegerOU, UnusedReturn, Timestamp, TOD.

## Addendum A5 (2026-12-16) — result (score_v6.py 14e2bbf; two raters AC1 0.932, QC 14–15/15 per rater per class; Sonnet tie-break 35)
| class | evaluated (VULN) | S1 model-top / S2 rule-hit / S3 random VULN | weighted AP: ensemble vs RULE-ANY / RULE-BEST | verdict |
|---|---|---|---|---|
| TOD (TOD+approve ensemble) | 135 (28; 25 by Sonnet among the 135 labels) | 10/38, 12/38, 6/59 | 0.171 vs 0.251 / 0.228 (TOD_DEFI_NODEADLINE) | UNDERPOWERED (28 < 30) |
| IntegerOU | 125 (13) | 4/40, 7/25, 2/60 | 0.111 vs 0.100 / 0.108 (INT_011) | UNDERPOWERED |
| Timestamp | 140 (0) | 0/40, 0/40, 0/60 | — | UNDERPOWERED (no VULN) |
- No decision for any class. Descriptively (not a verdict) the ensembles do NOT beat the rules on this family-disjoint, mostly
  modern-era audit code: TOD ensemble 0.171 vs rule 0.251 (secondary TOD-only arm 0.206); IntegerOU ≈ rule. The A8 mean gains are
  therefore not confirmed out of the A8 kits. Main reasons visible here: true positives are rare in these families (0–28 of ~130),
  and 93% of AGENT_LABEL VULN training labels are pre-0.8 smartscan code.
