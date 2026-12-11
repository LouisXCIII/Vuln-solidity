# p5_draft — P5 step-2: per-contract drafted harness (the recall finisher)

Self-contained port of the P5 step-2 framework into `ext_tools/`, so it runs in this repo beside
`mythril_lf.py` / `consensus_tier.py`. Its **confirmed** rows feed the existing P5 LF
(`consensus_tier.py STRONG['p5']` and the label fusion) — same path as template P5, just higher recall.

## Why
Generic P5 templates confirm ~2% of arbitrary benchmark contracts (they can't reach the state an arbitrary
contract needs). SmartPoC/ReX show a **per-contract drafted** PoC reaches ~84% recall at ~98.5% precision.
This is that loop.

## Soundness (why an LLM may draft it)
The drafter writes **only** `DECLS` + `SETUP` + `ATTACK`. The framework appends a **FIXED differential
oracle** — the attacker's profit (ETH + its balance in the target token) must strictly increase — and the
drafter **cannot write any assertion**. A wrong/over-eager draft is `not_triggered`, never a false confirm.
The LLM does **harness synthesis**, not labelling; the EVM oracle owns the verdict (0-FP by construction).

## Pieces
- `drafted.t.sol.tmpl` — harness: target from bytecode, `tgt`/`attacker`/`vm`, `{{DECLS/SETUP/ATTACK}}`
  slots, fixed profit oracle (token term capped at 2²⁵⁵ so an underflow-wrapped balance can't overflow the
  sum and self-revert).
- `draft_run.py` — stdlib-only: compile target with its own solc (cross-version) → `forge test` → verdict
  (confirmed / not_triggered / inconclusive). No sigmine import.
- `drafters.py` — `build_prompt(row, abi)` (the LLM instruction, incl. the no-assertion rule),
  `heuristic(row, abi)` (no-LLM fallback), `from_file`.
- `SigmineTest.sol` — minimal forge-std stand-in (cheatcodes + asserts), no `forge install`/network.

## Run with an LLM
```
python3 -c "import json,sys;sys.path.insert(0,'pick_by_class/rules_v11/ext_tools/p5_draft');import drafters as D;\
    print(D.build_prompt(json.load(open('row.json')), json.load(open('abi.json'))))" > prompt.txt
#   -> send prompt.txt to the model; save its JSON reply {decls,setup,attack} to draft.json
python3 -I pick_by_class/rules_v11/ext_tools/p5_draft/draft_run.py --row row.json --draft draft.json \
    --forge <forge> --solc-dir <dir of solc-vX.Y.Z>
```
Validated: FrontRunPot real exploit → confirmed; no-op draft → not_triggered (oracle rejects); UnderflowToken
LLM-quality draft → confirmed. Multi-contract/mainnet exploits still need a fork. The oracle is single-metric
(attacker profit up): economic/stateful core; griefing/timestamp-only classes use the class templates instead.
Full engine + ledger (ERR-013..024) live in the solidity-vuln-pipeline repo (`sigmine/p5_foundry`).
