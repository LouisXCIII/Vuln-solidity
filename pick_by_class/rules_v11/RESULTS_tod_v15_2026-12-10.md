# TOD and Reentrancy, 2026-12-10: one measurement correction, one rule, three rejections

Target chosen by the rule in G9 - the weakest class on two independent benchmarks. TOD was
DAppSCAN 0.363 and Salzano 0.357, the only class below 0.4 anywhere.

## 1. What the misses turned out to be

Reading first. Of the 58 DAppSCAN TOD misses, **11 were not misses**: five contiguous audit line
ranges each straddled several functions and were counted once per function (G38). One further
annotation had been placed at line 104 because `SWC-104` contains a number (G39). Both are defects in
my own measurement, fixed, with 29 cases in `ds_place_cases.py`.

```
                      npos          L1               L2            rules
v18                825 / TOD 91  0.593 / 0.363   0.804 / 0.692   unchanged
v19gt  G38+G39     812 / TOD 82  0.600 / 0.390   0.808 / 0.720   unchanged
v20    + TOD_V15   812 / TOD 82  0.602 / 0.415   0.808 / 0.720   TOD_V15_SPOT_BOUND
```

v18 -> v19gt is **not** a rule A/B: the denominator moved on purpose, and the numerator with it
(TOD_T5 went 10 TP to 9, because one dropped function was a hit). v19gt -> v20 **is** one: identical
ground truth, 812 rows, keys identical, 0 annotations lost.

## 2. The rule: TOD_V15_SPOT_BOUND

```solidity
uint[] memory amounts = router.getAmountsOut(amountIn, path);        // the spot quote
uint amountOut = amounts[amounts.length.sub(1)];
router.swapExactTokensForTokens(_amountIn, amountOut.mul(_slippageFactor).div(1000), ...);
                                           ^^^^ the bound, computed from the price it bounds
```

The complement of `TOD_DEFI_NOBOUND`, not a duplicate: `_slippageFactor` IS caller-supplied, so
NOBOUND correctly treats the call as bounded. A bound exists, and it is pinned to nothing the caller
knows - see G44 for why the stronger wording this file first carried was withdrawn.

```
                    annotated     not annotated     lift       end to end on the pipeline
spot quote -> local   6 / 82       100 / 19155      12.9
+ used as a bound     3 / 82         2 / 19155     322.8      3 TP  0 FP  fpr 0.0000  prec 1.000
```

FP-per-NEW, the metric G11 says decides: **0.0** (shipped rules 48-115; TOD_V14 30-36).

Gain: +2 annotated functions, `StratX2_PCS._safeSwap` and `StratX2_HERO_QuickV2._safeSwap` - the
same family, so **one independent case**. Over all of DAppSCAN it fires 9 times in 4 families, each
read by hand; 6 of the 9 are unannotated and read as the same pattern, which is my judgement of my
own rule's output and not an independent label.

Cost where the shape does not exist: `cve_sources`, `cve_neg_sources`, `salzano` and
`smartbugs-curated` contain **no** function where a spot quote reaches a local. Confirmed by running
the pipeline, not only the scan - the scan is known to miss a file whose parse fails, which is how it
under-counted `StratX2_HERO_QuickV2` above:

```
benchmark            ALL L1      TOD_V15 rows   per-class table   per-rule table
salzano       2664   0.945  =       0           identical to v18  identical to v18
smartbugs      168   0.958  =       0           identical to v18  identical (order only)
```

0 fires over Salzano's 43661 TOD negatives and all of SmartBugs-curated. On cve_v1 the whole
positive pass reproduces g33d - ALL L1 700 of 701 = 0.999, any-anchor 5693 of 20338 - and the
774-contract examined-clean pass is **identical to g33c line for line**, output filename apart:
4815 of 24261 = 0.198 and all nine contract-level shares unchanged.

Not grounded in a published detector, and that is stated in the module: SWC-114 supports the class
but its example and remediation are the approve race and commit-reveal; **Slither has no detector for
front-running, TOD or slippage** (whole detector list read); the three sources that state the pattern
itself could not be fetched in this session.

## 3. Three things measured and rejected

```
candidate                            NEW   FP on unanchored   FP/NEW   why rejected
TOD_V15_SHARE_PRICE                    1                 11     11.0   lift 19.6 < 50, one family
Reentrancy: bare state write by fact   0                 21      inf   gains nothing
Reentrancy: any verb (Slither's def)   2                424    212.0   worse than every shipped rule
```

The Reentrancy pair is the useful negative: its 68 DAppSCAN misses are 24 in one shape - an external
call on a typed interface then a state write - and widening `ree_v11` in either of the two ways that
shape suggests costs more than this project accepts. Reaching them needs an interprocedural
state-write analysis over the call graph, not a tighter regex.

## 4. What the rest of the TOD gap is

Triage of all 82 annotations by shape, so reading went where the mass is:

```
defi sink 15/18     approve race 8/11    quote or oracle 5/8    token/eth send 13/22
block value 7/14    plain setter 2/23    other 1/14             no body 0/1
```

The collapse is `plain setter` and `other`, and what DAppSCAN calls SWC-114 there is an interface
declaration with no code, `SetZauction`, `transferOwnership`, `burn`, `finalizePresale`. A rule
reaching those fires on every `onlyOwner` setter, which is the NO-GO item. Provable rather than
judged: 3 of 82 TOD annotations sit on a `view`/`pure` function or a body-less declaration, where
the class cannot occur; measured for every class that is 2-8 annotations each, recorded and not used
as an excuse.

## 5. L1 per SWC id, not per class (G43)

Five CL10 classes merge several SWC ids, and two ids have never been caught once:

```
DoSGas  SWC-128 101 ann 0.772   SWC-126 7 ann 0.286   SWC-134 13 ann 0.000
AccCtrl SWC-105  42 ann 0.548   SWC-115 7 ann 0.857   SWC-106  2 ann 1.000   SWC-124 6 ann 0.000
Timest  SWC-116  68 ann 0.824   SWC-120 19 ann 0.789
```

Both zeros were chased to the end and both are label facts:

* **SWC-134** means `msg.sender.transfer(x)` here - the 2300-gas stipend. A one-argument
  `.transfer`/`.send` predicate scores 17 TP / 195 FP, **NEW 16, FP/NEW 11.8** - better than every
  shipped rule, and it would lift DoSGas 0.656 -> 0.784. Rejected anyway: it fires on **3.4-10.7% of
  every corpus** (684 functions of the 774-contract examined-clean set), and those are not false -
  SWC-134 would flag them too. It is a lint, not a class, and optimising it is the NO-GO item.
* **SWC-124**: all six annotated functions were read. Four marked lines write **memory**, one reads
  an array length, one is an internal call; two of the six are `view`, so they cannot write storage
  at all. There is nothing of that class in the corpus.

`HANDOFF.md` already lists DAppSCAN's SWC-104/128/105 as badly mislabelled; SWC-124 and SWC-134
belong on that list. Per-class L1 on DAppSCAN mixes detectors of very different kinds, so the per-id
table is the honest denominator from here on.

Files: `tod_v15.py`, `tod_v15_cases.py` (23/23), `ds_place_cases.py` (29/29),
`ext_measure.py` (G38, G39). Flag `RULES_TOD_V15=1`, default off.
