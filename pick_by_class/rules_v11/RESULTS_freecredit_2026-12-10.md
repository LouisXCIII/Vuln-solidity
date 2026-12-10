# ACC_V12_FREE_CREDIT: AccessControl L1 0.927 -> 0.951 on cve_v1

Full story in ROOTCAUSE_LEDGER.md G29. Cases: `acc_v12_freecredit_cases.py` (16/16).

## What it fires on

An externally reachable, unguarded function credits a balance-like mapping by an amount taken from a
PARAMETER, and the body pays nothing for it - no msg.value, no debit anywhere (including through a
helper call or an `= x - y` form), no incoming transfer, no proof, no one-shot flag, no `_mint(` and
no totalSupply write. Tokens out of nothing, for whoever calls. sec-bit `getToken-anyone`.

`is_guarded` IS consulted, unlike ACC_V12_SPEND_NO_ALLOW: the slug says "-anyone", and owner-only
minting is ACC_MINT's shape and the centralization reading of AccessControl.

## A/B: v9 (params_of fix only) vs v10 (+ the rule)

```
                                        v9            v10       delta
AccessControl L1                     114/123  ->   117/123       +3    0.927 -> 0.951
  wrong_class                              8  ->         5
  no_anchor                                1  ->         1
ALL L1                               689/702  ->   692/702       +3    0.981 -> 0.986
attacked function                    699/700  ->   699/700
AccessControl all_fns                   1129  ->      1134       +5
any anchor, positive corpus             5688  ->      5688        0    of 20338
any anchor, examined-clean              4815  ->      4815        0    of 24261
AccessControl contracts, clean       337/774  ->   337/774        0
```

Exactly the 3 `getToken` pairs flipped, 0 lost. 2 new non-attacked AccessControl anchors for 3
functions gained = 0.67 false anchors per function; shipped rules here sit at 48-115.

## Firing rate on the benchmarks

```
corpus              functions   fires   new false anchors   TP(AccessControl)
cve_v1 clean            18560       0           0                  -
Salzano                 33152       3           3                  0
DAppSCAN               155896      29           0 dev / 0 hold     0
SmartBugs-curated         854       0           0                  0
```

dev lift 77.1 at fpr 0.0003. The 29 DAppSCAN fires were read: 23 in Mock*/Test*/*Mockup files, 6 in
`MintableERC20.mint` and `DSToken.allocateTo` ("Arbitrarily adds tokens to any account"). All true
instances of the mechanism, in test faucets, and none annotated AccessControl.

## params_of, fixed and measured in isolation

`acc_v11.params_of` closed the parameter list at `rfind(')')`, running past it into `returns (...)`:
`function f(uint v, address to) returns (bool)` lost `to` entirely. Run on its own with no new rule,
over both corpora, the fix changed nothing (114/123, 689/702, 5688/20338, 4815/24261 - identical to
v8 in every field). A real defect in shared code, latent so far, fixed because it blocked this rule.

## Remaining AccessControl misses: 6

```
transferFrom  4   CVE-2018-10468, allowance compared the wrong way round
constructor   2   needs the enclosing contract name (ledger G26)
```
