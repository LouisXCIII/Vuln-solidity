# ACC_V12_VERIFY_REVERSED: AccessControl L1 0.951 -> 0.976 on cve_v1

CVE-2018-10468 / sec-bit A10 `verify-reverse-in-transferFrom`. Full story in ROOTCAUSE_LEDGER.md G30.
Cases: `acc_v12_verifyreversed_cases.py` (14/14).

## What it fires on

> the debit happens on the branch where the balance or allowance is INSUFFICIENT

The sign alone cannot decide it: sec-bit's bad code 1 is `if (allowed[f][s] >= value) return false;`
and its good code 1 is `require(allowed[f][s] >= value);` - the same operator. The rule pairs each
comparison with the control flow it governs: `gate` (the debit is reached when the comparison holds)
or `reject` (the branch taken when it holds exits before the debit), and fires on a gate that admits
insufficiency or a reject that fires on sufficiency.

## v10 -> v11

```
                                        v10           v11       delta
AccessControl L1                     117/123  ->   120/123       +3    0.951 -> 0.976
  wrong_class                              5  ->         2
  no_anchor                                1  ->         1
ALL L1                               692/702  ->   695/702       +3    0.986 -> 0.990
attacked function                    699/700  ->   699/700
AccessControl all_fns                   1134  ->      1140       +6
any anchor, positive corpus             5688  ->      5688        0    of 20338
any anchor, examined-clean              4815  ->      4815        0    of 24261
```

Exactly 3 pairs flipped, 0 lost, and no function in either corpus gained its first anchor.
1.0 false anchor per function gained; shipped rules here sit at 48-115.

## Family recall is the number that decided the keep

```
corpus              functions   fires   TP    rate      lift   new false anchors
cve_v1 CVE-listed      16453       79    76   0.00480  123.7    -
cve_v1 clean           18560        0     -   0.00000    -      -
Salzano                33152        5     0   0.00015    -      1
DAppSCAN              155896        0     0   0.00000    -      0 dev / 0 hold
SmartBugs-curated        854        0     0   0.00000    -      0
```

Of the 78 A10 addresses this corpus holds it fires on 76. Its 3 non-gold dev fires are real A10
instances missing from sec-bit's A10 list (RemiCoin, RoyalClassicCoin, FansChainToken), each listed
there under a different bug.

## Two findings about the labels

- **Soarcoin 0xd65960facb is a false A10 label**: its `transferFrom` is sec-bit's own good code.
  Gold left unchanged; AccessControl's achievable L1 is therefore **122/123**, not 123/123. Evidence:
  `pick_by_class/cve_v1/SECBIT_LABEL_DEFECTS.md`.
- **XmasToken 0xcda0f7d68e** is reversed in the OVERFLOW guard (`!overflowed` where `overflowed`
  means "did not overflow"), a sub-shape this rule deliberately does not cover: 0 marginal L1.

## Remaining AccessControl misses: 3

```
constructor   2   needs the enclosing contract name (ledger G26)
transferFrom  1   the Soarcoin label defect - unreachable by any rule
```
