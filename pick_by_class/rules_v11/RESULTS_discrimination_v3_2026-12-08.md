# Class discrimination with a real model, and the negative result that matters

**Question.** `preflight_mech.py` split the 318 DAppSCAN misses into 133 `no_anchor` (a rule can reach
them; ceiling +0.179 L1) and 185 `wrong_class` — the region was found, the class was wrong. No anchor
can fix a `wrong_class` miss; only a classifier over the span can. `discriminate_v2.py` showed a plain
multinomial naive Bayes over function tokens reaches **0.408** on held-out `wrong_class` spans against a
**0.163** prior, and I reported that as **+0.101 L1, more than all the rule work of this session (+0.064)**.

That report was incomplete, and this file corrects it.

## Protocol

Model selection by `GroupKFold(4)` on the **dev half only**, grouped by audit directory. Hold is scored
**once**, with the single configuration CV picked. Dev and hold share **0 audit directories**
(dev 192 dirs / 420 spans, hold 139 dirs / 276 spans). Candidates: logistic regression (balanced and
plain), LinearSVC (balanced and plain), random forest. CV picked the random forest at 0.452.

Salzano is on the project's never-train list (`HANDOFF.md:85`), so it is only ever **scored**, never
fitted. That rules out a within-Salzano replication and leaves exactly one legal cross-benchmark test:
fit on DAppSCAN-dev, score Salzano.

## Within DAppSCAN: the signal is real

| population | n | RF | NB floor (v2) | prior | gain |
|---|---:|---:|---:|---:|---:|
| all annotated spans | 276 | **0.504** | 0.435 | 0.261 | +0.243 |
| **wrong_class** | 50 | 0.400 | 0.408 | 0.180 | +0.220 |
| no_anchor | 64 | **0.547** | 0.492 | 0.297 | +0.250 |
| anchor_ok | 162 | 0.519 | – | 0.272 | +0.247 |

sklearn beats the naive-Bayes floor on `all` (+0.069) and `no_anchor` (+0.055) but **not on
`wrong_class`** (0.400 vs 0.408, n=50 — the same number twice). The floor was already the ceiling on the
population that the L1 arithmetic depends on.

Prior-free view, because top-1 accuracy moves with the target's class prior even when the model's
`P(class | content)` is unchanged — macro-recall over classes with >=5 cases, where a majority-only model
scores 1/k:

```
hold (dappscan)   macro-recall 0.430   floor 1/8 = 0.125     3.4x the floor
  IntegerOU 37/72  Reentrancy 16/39  UnusedReturn 14/39  DoSGas 24/37
  Timestamp 23/34  TOD 18/31        AccessControl 6/24  DoS 0/6
```

## Across benchmarks: it is not there at all

Same model, Salzano, never fitted on:

| population | n | RF | prior | gain |
|---|---:|---:|---:|---:|
| all | 2504 | 0.317 | 0.445 | **-0.128** |
| wrong_class | 150 | 0.107 | 0.060 | +0.047 |
| no_anchor | 78 | 0.269 | 0.308 | -0.038 |

```
salzano (transfer) macro-recall 0.180   floor 1/7 = 0.143     1.26x the floor - noise
  IntegerOU 625/1114  Timestamp 114/730  UnusedReturn 14/358  DoS 3/242
  Reentrancy 10/87    AccessControl 26/86  TOD 1/14
```

**Two explanations, and they were separated.** Label granularity was ruled out by measurement: Salzano's
annotations are line-precise (1073 single-line, 675 spanning 2-5 lines, 53 spanning 6-20) and only 16% of
a file's functions carry one (median 9%), so this is not whole-contract labelling. What is left is
**era/vocabulary shift**: DAppSCAN is 0.8-era DeFi (`rayMul`, `safeTransferFrom`, `IPool`), Salzano is
0.4-era token code (`throw`, `suicide`, `call.value()()`). A TF-IDF model over identifiers cannot bridge
that, and the classes it keeps on transfer are exactly the two whose *mechanism* survives the era change.

## The obvious cure does not work either

The project's own tokenizer already abstracts identifiers to 15 semantic name-classes
(`AUTH BALANCE FEE PRICE DEBT REWARD TIME BLOCK NONCE FLAG LIMIT ACCOUNT ASSETREF INDEX`). If that
abstraction were era-invariant, transfer should recover. `vocab_v10/tokenizer_v10.py` is byte-pinned and
imports torch, so the three pinned definitions are executed out of the file verbatim — no edit, no torch.

| feature view | dappscan hold macro-recall | salzano transfer macro-recall |
|---|---:|---:|
| raw identifiers | **0.430** (floor 0.125) | 0.180 (floor 0.143) |
| name-class abstraction | 0.403 | 0.146 |
| both concatenated | 0.402 | **0.134 — below the 0.143 floor** |

The abstraction redistributes predictions on transfer — `UnusedReturn` 14/358 -> 63/358, `DoS` 3/242 ->
18/242 — while losing `IntegerOU` 625/1114 -> 369/1114. Net macro-recall is unchanged and still at the
floor; concatenating the two views is *worse* than the floor (0.134 vs 0.143), i.e. the extra
features only add era-specific noise. **The name-class lexicon is not the era-invariant representation this needs.** That is worth
knowing before the pipeline trains on it.

## What this changes

1. **The earlier +0.101 claim is DAppSCAN-only.** It is a real within-benchmark gain and it is additive
   to rule work there, but it is not a general gain and must not be quoted as one.
2. **The `wrong_class` ceiling of +0.248 L1 is reachable only with in-distribution training data.** A
   model fitted on one benchmark's era does not carry to another's.
3. **`no_anchor` is the better-behaved half**: 0.547 there vs 0.400 on `wrong_class`, and it is also the
   half that rules can reach. Rule work and model work both pay off better on `no_anchor`.
4. For "best across the most kinds of data", the measured implication is that the training set has to
   span the eras it will be deployed on. DAppSCAN alone buys DAppSCAN.
