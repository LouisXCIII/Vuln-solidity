# holdout_v1 — blind-adjudication precision holdout (scaffold)

The **only** instrument in this repo that can produce a defensible 98–99% precision
claim. Read `PREREG_holdout_v1.md` first and fill its frozen fields BEFORE drawing.

This is a scaffold: the logic (sampling, dedup guard, Clopper–Pearson scorer) is here
and self-tested. The formal/local machine supplies the three things only it has:
1. the detector's **alert emissions on population P** at a frozen operating point θ,
2. the **non-alert pool** from P (for coverage/prevalence context), and
3. the **independent human adjudications** (non-LLM gold).

## Pipeline

```bash
# 0. (formal machine) emit alerts on P at frozen θ -> alerts.jsonl
#    each row: {uid, family, cl10, detector_verdict, code_ref, provenance}

# 1. quarantine: drop any alert whose family is a mined row in consolidated_v1
python3 holdout_lib.py guard \
  --alerts alerts.jsonl \
  --manifest ../consolidated_v1/manifest.jsonl \
  --out alerts_disjoint.jsonl

# 2. draw blind sample (one per family), n0 from PREREG (149 single / 183 Bonferroni)
python3 holdout_lib.py sample \
  --alerts alerts_disjoint.jsonl --nonalerts nonalerts.jsonl \
  --n0 149 --seed <frozen-seed> --out run_<date>/
#   -> run_/packets_index.jsonl, sealed_key.jsonl (SEAL IT), assignment.jsonl

# 3. (humans) adjudicate blind -> adjudications.jsonl  rows: {uid, label in VULN|SAFE|UNSURE}

# 4. score ONCE
python3 holdout_lib.py score \
  --sealed run_<date>/sealed_key.jsonl --adj adjudications.jsonl \
  --alpha 0.05 --target 0.98        # alpha 0.025 per class if claiming >=2 classes
```

## Scorer guarantees (self-tested, `holdout_lib.py`)

- Clopper–Pearson one-sided lower bound `beta.ppf(alpha, tp, n-tp+1)` — identical to
  `precision_gate_v8`. Verified: 149 alert-families @0 FP → LCB 0.9801 (PASS);
  148 @0 FP → 0.9800 (FAIL) — so 149 is the true minimum at alpha=.05, target=.98.
- Precision numerator = **ALERT** families only; non-alerts never enter it.
- `UNSURE` reported two ways: worst-case-FP and excluded (both printed). Adjudicator
  and detector abstention land in coverage, never silently dropped.
- One alert per family; holdout is single-use (a tuned θ needs a new frozen snapshot).
- `dedup_guard` makes the holdout disjoint from every consolidated_v1 mined family.

## What a PASS means

At θ, on P, the per-family alert PPV one-sided 95% lower bound ≥ target for the
claimed classes — simultaneously if ≥2 classes (Bonferroni). It says nothing about
recall, and does not generalise beyond P/θ.
