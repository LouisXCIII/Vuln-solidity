# ACC_V12_NAMED_CONSTRUCTOR: AccessControl L1 0.976 -> 0.992, the ceiling these labels allow

sec-bit A22 `constructor-mistyping`. Full story in ROOTCAUSE_LEDGER.md G31.
Cases: `acc_v12_namedctor_cases.py` (8/8).

## What it fires on

A function literally named `constructor`, externally reachable, unguarded, that writes state.
`constructor` was not a keyword before 0.4.22, so such a function is an ordinary public one and the
contract has no constructor at all.

No era gate, and that was measured rather than recalled - `function constructor() public { owner =
msg.sender; }` compiles under 0.4.15, 0.4.21, 0.4.22 and 0.4.26 and is rejected by 0.5.0 with
"This function is named "constructor" but is not the constructor of the contract". A body that
compiled and carries that name is pre-0.5 by construction.

## v11 -> v12a (isOwner guard fix) -> v12b (+ the rule)

```
                                        v11          v12a          v12b      delta
AccessControl L1                     120/123  ->  120/123  ->   122/123      +2    0.976 -> 0.992
  wrong_class                              2  ->        2  ->         1
  no_anchor                                1  ->        1  ->         0
ALL L1                               695/702  ->  695/702  ->   697/702      +2    0.990 -> 0.993
attacked function                    699/700  ->  699/700  ->   700/700      +1    0.991 -> 1.000
AccessControl all_fns                   1140  ->     1140  ->      1142      +2    (both on gold)
any anchor, positive corpus             5688  ->     5688  ->      5689      +1    of 20338
any anchor, examined-clean               4815 ->     4815  ->      4815       0    of 24261
```

Exactly 2 pairs flipped, 0 lost, 0 false anchors per function gained.

## Measured before the keep

```
corpus              functions   fires   TP   rate      lift   new false anchors
cve_v1 CVE-listed      16453        3     3   0.00018  128.5    -
cve_v1 clean           18560        0     -   0.00000    -      -
Salzano                33152        0     0   0.00000    -      0
DAppSCAN              155896        0     0   0.00000    -      0 dev / 0 hold
SmartBugs-curated        854        0     0   0.00000    -      0
```

The zeros are structural, not evidence of generalisation: `function constructor(` occurs 3 times in
cve_sources and 0 times in each of the other four corpora.

## Two corrections to this project's own earlier work

- **Ledger G26 was half wrong.** It concluded the constructor family needs the enclosing contract
  name. True of A14 `constructor-case-insensitive`; false of A22, where the name alone decides and
  `_detect_v11`'s body-only interface is enough. The interface change is still not made.
- **`acc_v11.GUARD_INLINE` read `require(!isOwner[_owners[i]])` as a caller check**, because
  `isOwner` was a bare alternative. It must be indexed or called with msg.sender. Found because the
  rule missed MultiSigTokenWallet while my own fixture of the same function passed - the fixture had
  dropped that line. Measured alone (5/9/30/43/4 functions change verdict across the corpora) it
  changed no number; shipped because it is wrong.

## AccessControl is at its ceiling

`no_anchor` 0; the single remaining `wrong_class` is Soarcoin's `transferFrom`, the false sec-bit A10
label recorded in `pick_by_class/cve_v1/SECBIT_LABEL_DEFECTS.md`. 122/123 is the ceiling, and it was
stated before this run.

## What is left across all classes: 5 of 702

```
IntegerOU      3   0x8ba49452e1 mintToken, 0x8ba49452e1 sell (both anchored TOD), 0xf121ce76c6 mint
CallToUnknown  1   0x461733c17b isAuthorized
AccessControl  1   Soarcoin - the label defect
```
