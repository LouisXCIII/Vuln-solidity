# IntegerOU and CallToUnknown: the last rule-reachable misses of cve_v1

Four misses were left after G31: `0x8ba49452e1 mintToken` and `sell` (IntegerOU),
`0xf121ce76c6 mint` (IntegerOU), `0x461733c17b isAuthorized` (CallToUnknown). They turned out to be
three different things - one label defect of my own making, one blind spot shared by every
line-oriented rule, and one real attack that needed a rule.

Ledger: ROOTCAUSE_LEDGER.md G32 (ADLab labels), G33 (minified source), G34 (CTU_V13), G35 (a ratio
that printed above 1).

## The four steps, each measured alone

```
                                 v12b     g33a     g33b     g33c/d
                                        +G33     +G32     +G34
IntegerOU L1                  574/577  576/577  576/576  576/576
  rate                          0.995    0.998    1.000    1.000
AccessControl L1              122/123  122/123  122/123  122/123    0.992
CallToUnknown L1                  1/2      1/2      1/2      2/2    1.000
ALL L1                        697/702  699/702  699/701  700/701
  rate                          0.993    0.996    0.997    0.999
anchor on annotated functions       -        -        -  699/699    1.000
IntegerOU all_fns                3059     3060     3060     3060
CallToUnknown all_fns             349      349      349      353
any anchor, positive corpus      5689     5689     5689     5693    / 20338
any anchor, CLEAN corpus         4815     4815        -     4815    / 24261
CallToUnknown contracts, clean  15/774   15/774        -   15/774    0.019
```

g33a isolates the code change (same labels as v12b). g33b isolates the label repair (same code as
g33a). g33c adds the one new rule. g33d is g33c re-run after the G35 ratio fix; its L1 table is
identical to g33c's.

## G33: INT_011 skipped the body it was reading

GMile.sol is one line of 3862 characters. `func_source` for `mintToken` is therefore a single
physical line beginning with `function`, and INT_011's first filter drops any such line - so the
whole body went unread. 103 files in these two corpora are like this (324 of 19034 functions in
cve_sources, 71 of 22537 in cve_neg_sources).

`_iter_code_statements` splits a physical line at `;`, `{`, `}` outside parentheses, brackets and
strings, keeping the PHYSICAL line index so anchors still land where they did. A single-statement
line comes back byte-identical, and a `for (...; i < a.length; ...)` header stays whole - the two
properties that let one rule be rewired without moving any other number.

Function-level A/B over all 402 files in both corpora holding a multi-statement line:

```
GAINED an INT_011 anchor: 3   GMile.mintToken, GMile.sell, GMile.buy
LOST   an INT_011 anchor: 0
```

Two of the three are the gold pair. Clean corpus unchanged in every cell, contract-level shares
included.

## G32: the label `mint` was never a label

`ERT.mint` in EristicaICO is `balances[h].add(v)` / `totalSupply.add(v)` under `using SafeMath`
behind `icoOnly`. It cannot overflow. The gold row came from the vendored ADLab annotation, in which
all 374 addresses shared the same four function names - because all 398 advisory files in
BlockChainsSecurity/EtherTokens are symlinks into two umbrella files and my extractor read a whole
umbrella per address. `adlab_parse.py` parses the umbrellas per token section instead; 373
addresses, 372 distinct token names, one function each.

Blast radius on this corpus: **one pair**, exactly the one diagnosed by reading. L1 does not improve
by catching anything - a row no rule could satisfy stops being counted. Labels: `fetch_list_v6.json`
(v5 kept so every earlier number reproduces).

Also withdrawn: the two-annotator agreement "173 of 177 = 0.977" in `human_gold.py`, which with one
name list per corpus only asked whether VeriSmart had named one of four names. Recomputed honestly
against per-address lists: **172 of 177 = 0.972**.

## G34: CTU_V13_SELF_AUTH_CALLABLE

The ATN attack as a conjunction of two syntactic facts over one source bundle - an authorization
predicate that returns true for `address(this)`, and a low-level call whose target and selector both
come from the caller. Measured before writing: 4 of 820 cve_v1 contracts, **0 of 774 clean
contracts**; all 4 on sec-bit's A16 list, which this predicate had no part in making.

Counted honestly, that is **2 independent cases, not 4**: ATN, OMT and AGT differ in two lines (the
pragma and a token name), so they are one family. The independent one is BetGame, whose
`tokenFallback` does `this.call(_data)` - the self-call written out - and it is a true positive on
reading.

Cost on the positive corpus: 4 anchors, each on a function that previously had none, 1 on gold.
Cost on the clean corpus: zero.

**KEEP is provisional.** Two independent cases in one corpus is not evidence of generalisation. The
three benchmarks (DAppSCAN, Salzano, SmartBugs-curated) are being re-measured as v18, which also
covers G27 and the five acc_v12 rules of G28-G31 for the first time.

## G35: a ratio printed 1.003

`entry_points_with_anchor / entry_points_located` mixed a per-pair numerator with a per-name
denominator; two cve_v1 addresses name one function under two classes. The G31 report quoted
"700 of 700 = 1.000" from that ratio. Corrected, it is 699 of 699 = 1.000 - the same value, but the
earlier one was two offsetting errors rather than a measurement.

## What is left: 1 of 701

Soarcoin's `transferFrom` - the false sec-bit A10 label recorded in G30 and
`pick_by_class/cve_v1/SECBIT_LABEL_DEFECTS.md`. `no_anchor` is 0 in every class, so nothing is left
that a rule could take.

## Benchmarks (v18base vs v18, the clean A/B)

v17 turned out not to be a usable baseline: three Salzano contracts timed out in it and were
analysed in v18, which moved the denominators (IntegerOU pos 1115 -> 1123) and would have credited
G33 with +8 L1 it did not earn; and v17 ran with GAS_GFB ON, because the scratchpad `env_prod.sh` it
sourced was missing `RULES_PRUNE_V1=1` while its own header claimed the prune. Ledger G36.

v18base is the same session, env and worker count with a pristine `vulnerability_analyzer.py` loaded
from a shadow directory of symlinks - no statement iterator, no NEEDS_SOURCE, so CTU_V13 cannot
load.

```
benchmark          comparable   ann     L1 base -> v18   L2 delta       total FP
DAppSCAN (clean)        yes     825       489 ->  489 (0)      0   11189 -> 11189
SmartBugs-curated       yes     168       161 ->  161 (0)      0     593 ->   593
Salzano                 yes    2664      2518 -> 2518 (0)      0   14210 -> 14210
```

Not one per-rule row differs on any of the three. Zero false positives added.

Whether these corpora could have shown a gain was measured rather than assumed:

```
corpus              fns on decl line   no arithmetic   from 0.8   SafeMath   CANDIDATES
cve_sources                      324             301          0          0           23
DAppSCAN                         733             630         59          5           39
Salzano                          286             235         51          0            0
SmartBugs-curated                 10              10          0          0            0
```

Salzano and SmartBugs offer no opportunity at all. DAppSCAN's 39 are `BoringMath`-style one-liners
whose arithmetic is checked by a `require` on the same line, which INT_011 is right to leave alone.
CallToUnknown has `pos = 0` on Salzano and SmartBugs, so CTU_V13's recall is untested outside cve_v1.

**KEEP.** G33 is a correctness fix to how an existing rule reads its input, measured at zero cost on
three benchmarks and the clean corpus. CTU_V13 is kept on the fpr side of the criterion only - fpr
exactly 0 across every corpus here - with 2 independent true cases and no demonstration that it
generalises.
