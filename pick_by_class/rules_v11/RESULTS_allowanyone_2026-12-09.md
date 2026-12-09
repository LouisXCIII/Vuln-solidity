# ACC_V12_SPEND_NO_ALLOW: AccessControl L1 0.878 -> 0.927 on cve_v1

Full story, including the two predicate defects found by measuring, in ROOTCAUSE_LEDGER.md G28.
Unit cases: `acc_v12_allowanyone_cases.py` (18/18). Rule: `acc_v12.py`.

## What it fires on

The function debits a balance-like mapping at an address PARAMETER, credits a SECOND address
parameter, and nothing in the body constrains whether the first account consented. sec-bit
C1 `centralAccount-transfer-anyone` (CVE-2018-1000203, Soarcoin) and A18 `allowAnyone`.

`is_guarded` is not consulted - `onlycentralAccount` is the vulnerability, not an exemption.
Visibility is - an `internal` function has an in-contract caller the body cannot see.

## A/B in one harness: the two candidate pids patched out of KEEP, nothing else changed

```
                                       OFF           ON      delta
cve_v1 CVE-listed  AccessControl L1  108/123  ->  114/123      +6     0.878 -> 0.927
                   ...no_anchor            6  ->       1
                   ...wrong_class          9  ->       8
                   ALL L1            683/702  ->  689/702      +6     0.973 -> 0.981
                   attacked function 694/700  ->  699/700             0.991 -> 0.999
                   AccessControl all_fns  1101 ->    1129     +28
                   any anchor             5663 ->    5688     +25     of 20338
cve_v1 examined-clean  any anchor         4814 ->    4815      +1     of 24261
                       AccessControl contracts 337/774 -> 337/774  0
```

6 functions gained for 28 new AccessControl anchors = 3.7 false anchors per function gained.
Shipped rules in this project sit at 48-115. All 6 are `zero_fee_transaction`; 0 pairs lost.
The OFF run reproduces v6 to the function, so nothing else in the change moved a number.

## Firing rate on the test benchmarks (annotations never read for fitting)

```
corpus             functions   fires   new false anchors   TP(AccessControl)
Salzano               39654       8            8                  0
DAppSCAN             157377      11            1 (dev) / 0 (hold) 0
SmartBugs-curated       864       0            0                  0
```

0 TP on both is expected and is recorded as a zero, not argued away: A18/C1 is a 2017-18 ERC20
token defect and these two benchmarks are DeFi protocol audits and 0.4-era non-token code.

## ACC_V12_ALLOW_UNCHECKED_SUB: rejected at lift 128.5

Its 4 dev TPs are the A18 family (VRToken, BAI20, EduCoin, PDAToken, four byte-identical bodies) and
all four already carry `ACC_V10_FROM` **on the same line**; with the new pids patched out,
`ACC_V10_FROM` is the anchor in each. Marginal recall 0, against 3 new false anchors on the test
benchmarks. Re-running the shipped configuration (S1 kept, S2 rejected) gives 114/123 and 5688/20338
- identical to the both-on run to the function, which is the measurement of "it bought nothing".

Code and the new per-pid era gate (`acc_v12.ERA_PRE08_PIDS`, honoured in
`vulnerability_analyzer._detect_v11`) stay for the first corpus where the A18 shape is not already
covered. The gate exists because the shape only wraps below 0.8; from 0.8 the decrement reverts and
the allowance is enforced by the compiler.

## Remaining AccessControl misses: 9

```
getToken      3   balances[msg.sender] += _value, unguarded public: free self-credit
transferFrom  4   CVE-2018-10468 reversed comparison - a separate mechanism, deliberately not folded in
constructor   2   needs the enclosing contract name (ledger G26)
```
