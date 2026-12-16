# Handoff for the local dataset session: review of the Codex branch at a082e6b (2026-12-16)

Branch: `origin/codex/v7-prod-comparator-and-precision-eval` (solidity-vuln-pipeline), base main @ 9b1252e.
Reviewed commit: **a082e6b** "Document TOD_010's disabled precision history" (16 commits after main, 36c701c … a082e6b).
Two later commits exist on the branch head (b0e1ff6, 272d2b2); they are reviewed in §3 because one of them breaks the rescore.
Files: `PRECISION_V8_RUNBOOK.md` (new), `precision_gate_v8.py` (new), `build_kit_v7.py` (+rescore path), `score_v7.py` (+sidecar).
Nothing has been run locally; all statements below are from reading the code.

## 1. What the branch proposes
- **Track 1 — TOD_010 sensitivity of the v7 comparator.** Re-score the already-rated v7 kit with the analyzer's TOD_010
  (SWC-114 allowance overwrite, disabled by default because its CGT precision fell 0.957 → 0.756) switched on, write a PID
  sidecar `TOD010_PIDS.tsv`, and re-run `score_v7.py --pids-file … --output score_tod010_sensitivity.json`. Purpose: check
  whether the v7 TOD verdict (model > rules) depends on TOD_010 being off. Explicitly not a production change.
- **Track 2 — 98 % precision gate** (`precision_gate_v8.py`): one preselected candidate per independent family, dev/holdout
  family-disjoint, threshold chosen on dev by one-sided exact (Clopper–Pearson) LCB ≥ target, evaluated once on holdout;
  UNSURE counted as an error (conservative). States the arithmetic correctly: 0 FP needs ≥ 149 alerted families for
  LCB ≥ 0.98 at α = 0.05.
- Runbook restates the v8 local evidence correctly (UR: V12 .953 > S+D .880, −.065 [−.161, .022]; TOD: S+D+W4 .977 vs
  V10∪V12 .755, +.212 [.071, .368]; both raters Opus) and the next step (TOD model work; UR rule-first).
- Taxonomy notes are correct: DOS_V10_APPROVE_NONZERO is a USDT zero-first-approve DoS, not TOD; no RULES_V11 path exists
  in the v7 analyzer (the earlier V11 comparator change was a no-op and was removed — good).

## 2. Findings at a082e6b
**F1 (bug, high): the sensitivity setting leaks into the normal v7 build.** `reserve_rules()` now hard-codes
`V4_TOD010='1'` and the cache path `d2_rules_reserve_tod010_sensitivity.jsonl.gz` for *every* caller, including `main()`
(the normal kit build). Running `build_kit_v7.py` without `--rescore-tod010` would silently build the comparator with
TOD_010 ON and write into the sensitivity cache — the opposite of the runbook's "keep disabled for production".
Fix: `reserve_rules(sids, workers, tod010=False)` with a separate cache file per setting; only `rescore_tod010()` passes
`tod010=True`.

**F2 (minor): `rescore_tod010()` analyses every reserve source**, not only the rated kit's sources — slow but not wrong
(fixed by b0e1ff6).

**F3 (ok): `score_v7.py --pids-file`** requires the sidecar item set to equal the KEY item set (QC rows included with
empty PIDs) and only overrides the `pids` column; the original `score.json` is not overwritten (default output
`score_tod010_sensitivity.json`).

**F4 (doc): `PRECISION_V8_RUNBOOK.md` contains a literal `\n\n`** in the "Scope correction" paragraph — cosmetic.

## 3. Findings on the later head commits (after a082e6b)
**F5 (bug, blocks Track 1): b0e1ff6 broke the KEY parsing in `rescore_tod010()`.** The line became
`[l.split('\\t') for l in open(key_path).read().split('\\n') if l]` — it splits on the two-character strings
backslash-t / backslash-n, so the whole file is one "line" with one field, and the function raises
"Unexpected v7 KEY; missing column item". It must be `split('\t')` / `split('\n')` as at a082e6b.

**F6 (ok): 272d2b2 precision gate counts U/UNSURE as an error for precision and as positive in the recall denominator.**
That is the conservative choice; keep it.

## 4. Assessment
- Track 1 is the right check: v7's TOD verdict should not hinge on a disabled rule; if enabling TOD_010 raises max-rule
  wAP above S+D, report it. It is cheap (no rating; analyzer + scorer only). Run it only after F1 and F5 are fixed.
- Track 2 is methodologically sound (exact binomial, family level, dev/holdout disjoint, U = error). Limits to state with
  any result: (a) labels are AGENT-RATED (in v7/v8 r1 = r2 = Opus), not independently adjudicated, so a PASS is
  "98 % on agent gold"; (b) on modern code only UR and TOD have enough positives — ≥ 149 independent alerted families with
  0 FP is out of reach for the other classes; (c) the v7/v8 kits are stratified/IPW-weighted and therefore NOT valid inputs
  to this gate — it needs a new representative family-level sample (untouched D2 reserve families or a fresh pool), with
  the threshold frozen before rating.

## 5. Actions for the local session
1. Before running anything from this branch: fix F1 (parameterise TOD_010 + separate cache) and F5 (`'\t'`, `'\n'`);
   fix F4. Do the fixes in the local dataset tree; do not merge the branch wholesale.
2. Add a PREREG addendum *before* running Track 1: "TOD_010 sensitivity rescore of the fixed v7 kit, descriptive; decision
   unchanged; report max-rule wAP and the S+D − max rule CI with and without TOD_010".
3. Run Track 1 (`build_kit_v7.py --rescore-tod010`, then `score_v7.py --pids-file …`); keep both score files local.
4. For Track 2 write its own prereg (target, α, family definition, candidate-selection rule, sample source, rater protocol
   incl. a second model or a human subset) and build a representative family-level kit — do not reuse v7/v8.
5. Send results to the formal session for an independent re-computation, as for v7/v8.
