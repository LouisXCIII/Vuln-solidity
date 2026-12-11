# Label tiers built from context - state on 2026-12-11

Yardstick (G74): the mechanism benchmarks - SmartBugs-curated (numbers only) and cve_v1 (readable) - are the
target; Salzano (lint-like labels) and DAppSCAN (auditor notions) are reported as agreement, not as the goal.
P = precision against gold, lcb = Wilson 95% lower bound, R = recall. "Read" = precision by reading each case.

| class | best tier (what it requires) | mechanism benchmarks | status |
|---|---|---|---|
| UnusedReturn | rules AND Slither unchecked-transfer/-lowlevel/-send | SmartBugs P .93 (lcb .83) R .98; DAppSCAN read ~.99 (lcb ~.97) | measured (G56-G58); labels use rule OR (SmartBugs .88) |
| Reentrancy | rule AND value-carrying .call to a USER-chosen callee AND state write after it | SmartBugs P .80 R .90 (all fns), .91 (lcb .73) on the 614 fns all tools analyse | **in label_emit** (G67, G70, G72) |
| IntegerOU | rule AND a public/external non-constructor function with a caller-controlled, unbounded, unprotected raw op | cve P .57 R .965 (read: .66 counting golds filed under AccessControl); SmartBugs P .465 R .95 | **in label_emit** (G71) |
| IntegerOU | the above AND Mythril SWC-101 | SmartBugs P 1.00 (14/14, lcb .78) R .70; cve sample P .86 R .31 | measured; needs Mythril on the corpus (slow) |
| AccessControl | FAMILY-2 (two mechanism families) | cve P .75 R .65; SmartBugs .35 | unchanged; context variants rejected (G68-G70, G72) |
| Timestamp | block value into hash / % / blockhash (randomness) | SmartBugs P .44 R .71 | not shipped: Salzano labels deadlines (G73); split the class |
| DoS / DoSGas | - | SmartBugs rules OR P .11 | context variants rejected (G74) |

Gains and why (each step read on readable cases before the next):
- Reentrancy .207 -> .800 on SmartBugs: an attacker re-enters only through code they choose (USER callee);
  ETH .transfer/.send has 2300 gas (0 TP in 345 firings); without a later state write half the mechanism
  is missing (ETH-send helpers, executors).
- IntegerOU .135 -> .465 (SmartBugs), .228 -> .570 (cve): internal helpers, msg.value (bounded by the ETH in
  existence), operands compared to a balance (bounded by supply) and per-operation checks cannot overflow.
- UnusedReturn recall .68 -> .78 on DAppSCAN: a pipeline bug, not a rule - anchors on a blank line above the
  statement were dropped (G63).

Not reachable by rules, measured: Salzano / DAppSCAN golds that label lint or auditor notions (G58, G65, G66,
G69, G73, G74); CVE-filing status of admin-only overflows (G74); token-callback reentrancy (G67).
