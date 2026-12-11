# The labelling layer, re-measured, and the signature model refitted on human labels

Ngày 2026-12-11. Câu hỏi: rule (tầng 1) chỉ tạo anchor; nhãn được quyết định ở tầng 2. Bộ rule đã
đổi nhiều từ lần đo tầng 2 trước (v17). Precision nhãn giờ ra sao, và fit signature model trên nhãn
người gán (cve_v1) có tốt hơn fit trên nhãn DAppSCAN không?

## 1. Hai công cụ vẫn tái lập số cũ

`label_policy.py` và `signature_model.py` chạy lại trên đúng đầu vào cũ (v17 DAppSCAN, v16 Salzano,
v17 SmartBugs) cho **đúng** số đã ghi: AccessControl FAMILY-2 hold p=0.182 F1=0.121; UnusedReturn
qua cổng 0.084 -> 0.222, 0.348 -> 0.467, 0.779 -> 0.852. Mọi khác biệt dưới đây là do đầu vào.

Bộ rule đo là **v22 trên cả ba benchmark** (Salzano và SmartBugs chạy lại; bảng per-class và
per-rule giống hệt v21, nên G49 cũng bằng 0 trên hai bộ đó).

## 2. Tầng 2: mọi việc ở tầng 1 gần như không dịch precision nhãn

```
class          set            OR p  v17 -> v22    best policy p  v17 -> v22
AccessControl  dappscan-hold   0.028 -> 0.028      FAMILY-2 0.182 -> 0.182
AccessControl  salzano         0.031 -> 0.031      FAMILY-2 0.344 -> 0.324   <- giảm
DoSGas         dappscan-hold   0.089 -> 0.091      OR
IntegerOU      dappscan-hold   0.073 -> 0.073      BEST     0.172 -> 0.172
Reentrancy     dappscan-hold   0.087 -> 0.087      OR
TOD            dappscan-hold   0.024 -> 0.024      BEST     0.048 -> 0.048
UnusedReturn   salzano         0.348 -> 0.348      OR
(the remaining cells move in the third decimal or not at all)
```

TOD L1 went 0.363 -> 0.415 and its OR precision did not move: the rules added 2-3 true anchors
against FP volumes in the thousands (`ACC_V11_PRIV_FUNDS` alone: 5665 FP on DAppSCAN). **Precision on
real audited code is still 0.002-0.091 under OR and 0.048-0.182 under the best fixed policy** - the
binding constraint named in ARCHITECTURE_signature_model.md section 0 is exactly where it was.

### The one movement is a regression, and it is structural

AccessControl FAMILY-2 on Salzano fell 0.349 -> 0.328 (direct count; label_policy reports 0.344 ->
0.324). Every one of the 4 new flags is false, and every one has `ACC_V12_VERIFY_REVERSED` (G29) as
the new second family, alongside `ACC_V10`. At tầng 1 that rule is nearly free - 5 FP in 43587, fpr
0.0001 - but FAMILY-2 counts any second family as independent evidence, so a rule with no TP
manufactures agreement. **The project's KEEP criterion judges a rule only at the anchor level and
cannot see this.** Not patched here: an ad-hoc exclusion in label_emit would be one more fixed
policy, and per-family weighting is what tầng 2's model is for.

## 3. Signature model refitted on cve_v1 human labels

`pick_by_class/cve_v1/cve_lf.py` builds the per-function matrix (it reproduces the cve_v1 counts:
20338 and 24261 functions).

```
positive  the 720 gold spans of cve_sources (IntegerOU 577, AccessControl 136, CallToUnknown 9)
negative  the 24261 functions of the 774 EXAMINED-CLEAN contracts
EXCLUDED  the 19618 other functions of cve_sources - unknown, and fitting on them as negatives is
          the NO-GO item "using 'no finding' as a certain negative"
```

Gated on DAppSCAN (all 948 annotated contracts), Salzano and SmartBugs, none fitted on. The output
now prints how many labels each precision rests on and its Wilson 95% lower bound; the verdict rule
is unchanged.

### IntegerOU: the verdict flips, the evidence does not

```
gate        policy                         CVE-fit model                  DAppSCAN-fit model (v22)
dappscan    106/1599 = 0.066 (lcb 0.055)     2/5   = 0.400 (lcb 0.118)       (fit corpus)
salzano    1086/3336 = 0.326 (lcb 0.310)    51/105 = 0.486 (lcb 0.392)     217/498 = 0.436 (lcb 0.393)
smartbugs    21/156  = 0.135 (lcb 0.090)     2/2   = 1.000 (lcb 0.342)       2/16 = 0.125 (lcb 0.035)
verdict                                     MODEL                           KEEP POLICY
```

On the one gate where both models emit enough labels to measure, **the two have the same lower bound
- 0.392 and 0.393 - and the DAppSCAN-fitted one emits 4.7x as many labels.** The verdict flip is
SmartBugs: 2 of 2 against 2 of 16, both noise on a corpus with 21 IntegerOU positives. With
`--no-fitprec` the CVE model reads 2/13 on DAppSCAN (lcb 0.043, under the policy's 0.055) and 1/2 on
SmartBugs. So **fitting on human labels did not measurably improve the IntegerOU labeller.**

What it does show is real and worth stating: two models fitted on corpora that share nothing - 2018
token CVEs and modern audited DApps - land on the same precision lower bound on a third corpus
neither has seen. That is transfer evidence for the feature basis, not for the labels.

### AccessControl: does not transfer

```
gate        policy                    CVE-fit model
dappscan     2/26 = 0.077               0/3  = 0.000      FAILS
salzano     22/68 = 0.324 (lcb 0.224)   8/66 = 0.121 (lcb 0.063)   FAILS
smartbugs    6/17 = 0.353 (lcb 0.173)   8/20 = 0.400 (lcb 0.219)
```

cve_v1's AccessControl is transferProxy / approveProxy / owner-assignment bugs in 2018 tokens; the
other corpora's AccessControl is a different population. Fitting on the first does not label the
second.

### The confound, tested rather than named

Every positive came from one corpus and every negative from another, so the model could have learned
corpus identity. Tested on the 19618 EXCLUDED functions - same corpus as the positives, no label:

```
model label rate on   unlabelled cve_sources   0.68%  (134 of 19618)
                      Salzano negatives         0.13%  ( 54 of ~42552)
```

Five times higher, which fits either reading. The 134 were read. Of a sample of 12, **11 are genuine
unchecked arithmetic in 0.4 code** - `msg.sender.send(amount * sellPrice)`, `balanceOf[owner] -=
_value` in a loop with no check, `allowance[_from][msg.sender] -= _value` with no allowance check -
and one is a minified whole-file span. Over all 134: 99% pre-0.8, 100% with raw `+ - *`, 0% SafeMath,
against 27% raw arithmetic and 5% SafeMath among all 19618. The model keys on the mechanism.

That has a second consequence: **cve_v1's gold is incomplete.** Unnamed functions of CVE contracts
hold real overflow bugs. Had they been used as negatives, the model would have been taught that
`distributeToken`'s underflow is safe - which is what the NO-GO rule is for. The sample is heavy with
clones of the 2018 token-factory templates (`distributeToken` x3, `sell` x3), so 134 is not 134
independent bugs.

### UnusedReturn, with support printed

```
salzano     policy 359/1032 = 0.348 (lcb 0.319)   model 50/101 = 0.495 (lcb 0.400)   real
smartbugs   policy  67/86   = 0.779 (lcb 0.681)   model 26/32  = 0.812 (lcb 0.647)   not significant
```

Its MODEL verdict also rests on one real gate and one point-precision margin the lower bounds do not
support.

## 4. What this changes

1. **The written gate is not reliable at small support**, and both "MODEL" verdicts lean on it. The
   recommendation - not applied, because changing an acceptance rule after seeing its results is
   tuning on the answer - is to compare Wilson lower bounds and require a minimum label count per
   gate, decided before the next run and applied to every class at once.
2. **Nothing is wired into label_emit.** The signature model has never been, including UnusedReturn
   since 2026-12-09. A labeller with recall 0.05 used as a replacement would cut IntegerOU positives
   roughly thirtyfold. Where it does earn a place is as a confidence TIER over the OR labels - the
   trainset already weights tiers - rather than as a filter that deletes the rest. That is a product
   decision and is left to the project owner.
3. The binding constraint is unchanged: label precision on audited DApp code, 0.002-0.182. The
   tầng-1 work of the last iterations bought reach, not label quality.

Files: `pick_by_class/cve_v1/cve_lf.py` (new), `signature_model.py` (support and lower bound in the
gate output; the fit corpus's hold split is now printed as `fit-hold`, where it used to read
`dappscan-hold` whatever the corpus). The CVE matrices are derived data in the scratchpad and are
regenerated by `cve_lf.py --which pos|neg` in about fifteen minutes.
