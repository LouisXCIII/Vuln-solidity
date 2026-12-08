# RESULTS: the measurement was counting the wrong denominator (2026-12-08)

## Tóm tắt

Tôi tìm ra một lỗi **trong chính cách đo**, không phải trong rule. 81/948 file DAppSCAN không ra AST nên
không có function span nào; **57 annotation CL10 bị mắc trong đó**, cộng 15 annotation nằm ngoài mọi span:
**12% annotation của benchmark không bao giờ đến được rule**. Vì vậy `L1 = 0.593` của v14 là recall **với
điều kiện file biên dịch được** — mẫu số 745 đã âm thầm bỏ 79 hàm thật sự có annotation.

Nguyên nhân là một cái kéo hai lưỡi, mỗi lưỡi được giải bằng lưỡi kia (chi tiết ở `ROOTCAUSE_LEDGER.md` §G8).
Sửa bằng `era_downconv.py`: stub import + hạ cấp cú pháp 0.4 **giữ nguyên số byte**.

**Kết quả: 81 file → 75 ra AST; 55/57 annotation đã vào được span. Đo trên mẫu số ĐÚNG (824 hàm),
recall 0.536 → 0.587, +0.051 — lớn hơn cả ba vòng lặp viết rule gần nhất cộng lại.**

---

## 1. How it was found

`ACC_V12_RECV_WRITES` fired 60× on Salzano but appeared in **neither** column of the DAppSCAN table — not a
TP, not an FP. Its one DAppSCAN finding sat at `Token.sol:158` and the span lookup returned `spans near: []`.
`pragma ^0.4.4`, with `throw` and `var`: no AST, no spans, so the finding fell outside the accounting
entirely.

That is the kind of silence worth chasing. I stopped work on the rule and measured the pipeline.

## 2. What 12% means

| fate of a locatable CL10 annotation (DAppSCAN) | n |
|---|---:|
| inside some function span — a rule can see it | 528 |
| in a file with **no AST**, contributing no spans | **57** |
| in a parsed file but outside every span | **15** |
| **total locatable** | **600** |

Loss per class: Timestamp 0.208, IntegerOU 0.155, DoS 0.143, DoSGas 0.140, AccessControl 0.122,
Reentrancy 0.104, UnusedReturn 0.069, TOD 0.053. Spread over audit directories too — the worst loses 3.
This is not one project's quirk.

## 3. The fix, and what it is allowed to do

`pick_by_class/rules_v11/era_downconv.py`. Two parts:

1. **Stub the imports** — standard-json resolves an import from its own `sources` map, so one empty entry per
   target means the read callback never fires. 0 → 27 of 81 on its own.
2. **Down-convert the 0.4-era tokens the *parser* rejects**, so 0.8.19 accepts the file: nameless
   `function ()` → `fallback ()`, header `constant` → `view`, `throw;` → `{    }`, `var` → blank,
   `finney`/`szabo` → `ether`, bare Yul builtins → `0`, reserved words → `appl_`/`support_`, extra pragmas
   blanked, version pragma widened to `*`.

**Every rewrite preserves the exact byte length**, so solc `src` offsets and line numbers stay valid —
the same contract `blank_comments_keep_bytes` already honours. `downconv()` asserts it on every call.

That contract is what licenses the semantics-destroying rewrites. `gas` → `0` and `var` → blank change what
the code *means*. They are only ever used to obtain **function spans**: this AST is already
`parse_only=True` (no types, no `referencedDeclaration`), and **the rules read the original cleaned text,
never the down-converted bytes.** Nothing downstream of spans sees them.

| step | of 81 with an AST |
|---|---:|
| as shipped | 0 |
| + import stubs | 27 |
| + fallback / constant / throw | 45 |
| + the rest | **75** |

A near-miss worth recording: the module's first run on cleaned source read **4/81**, because the version
pragma was not widened and 0.8.19 refuses a file whose pragma says `^0.4.8`. The code was already right; the
measurement was wrong.

## 4. The numbers

In production: DAppSCAN `no_ast` **81 → 2**, `0.8.19/downconv/parse_only=79`. Annotated lines outside any
function span **604 → 101**. Function pool 21 137 → 22 770; functions with a gold class 716 → **795**.

**L1 as reported barely moves, and that is the point.** A recovered file adds to the *denominator* at the
same time as the numerator:

| class | v14 L1/pos | v15 L1/pos | recall on the TRUE (v15) denominator |
|---|---|---|---|
| IntegerOU | 99/155 = 0.639 | 107/174 = 0.615 | 0.569 → **0.615** (+0.046) |
| Reentrancy | 65/129 = 0.504 | 68/137 = 0.496 | 0.474 → **0.496** (+0.022) |
| DoSGas | 76/112 = 0.679 | 82/126 = 0.651 | 0.603 → **0.651** (+0.048) |
| UnusedReturn | 70/103 = 0.680 | 74/108 = 0.685 | 0.648 → **0.685** (+0.037) |
| TOD | 28/89 = 0.315 | 28/91 = 0.308 | 0.308 → 0.308 (+0.000) |
| Timestamp | 56/69 = 0.812 | 71/88 = 0.807 | 0.636 → **0.807** (+0.170) |
| AccessControl | 30/53 = 0.566 | 34/60 = 0.567 | 0.500 → **0.567** (+0.067) |
| DoS | 12/24 = 0.500 | 14/29 = 0.483 | 0.414 → **0.483** (+0.069) |
| CallToUnknown | 6/11 = 0.545 | 6/11 = 0.545 | 0.545 → 0.545 (+0.000) |
| **ALL** | **442/745 = 0.593** | **484/824 = 0.587** | **0.536 → 0.587 (+0.051)** |

**+42 annotated functions detected that v14 could not see at all**, and v14's headline 0.593 was flattering
itself by 0.057 through a denominator that dropped the hardest files. Timestamp gains most (+0.170): the
pre-0.5 files are full of `now`.

SmartBugs-curated **0.958, unchanged** (it never had a failing file). Salzano **0.945, unchanged**; its 6
remaining `no_ast` files are truncated sources (`Expected ';' but got '}'`), 6 of 2 182, not worth chasing.
The 2 remaining DAppSCAN files are the same shape.

### Why "no regression" is structural here

The hook in `ext_measure.job()` runs **only** where every other compile path has already returned no AST. No
file that compiles can be affected. That is why the v15 caches could be seeded from v14 with just the
`no_ast` records removed instead of re-analysing 3 273 files — and why this claim is a property of the
change rather than something hoped for and spot-checked.

## 5. What this does to the 99+ target

The target has to be stated against a fixed denominator, and until today it was not. DAppSCAN's ceiling is
**two** numbers multiplied:

```
end-to-end  =  reachability          ×  detection | reachable
     before =  528/600 = 0.880       ×  0.593       =  0.522
     now    =  583/600 = 0.972       ×  0.587       =  0.571
```

Reachability is now nearly closed: 0.972, with 17 annotations left (2 unparseable files, 15 outside every
span in files that *do* parse — a separate span-extraction question, not a compiler one).

So the remaining gap to 99 lives entirely in the second factor, and G6/G7 already measured what it is made
of: of the `no_anchor` half, a large share needs cross-function dataflow at **lift ~2** without variable
identity, ~7 come from a single audit directory (one observation, not seven), and ~3 are centralization
findings with a guard present — a taxonomy question, not a rule. The `wrong_class` half needs
in-distribution training data, and §RESULTS_discrimination_v3 showed class discrimination does not transfer
across benchmarks (Salzano 0.180 against a 0.143 floor).

**Honest statement: 99 on L1 for DAppSCAN is not reachable with rules.** SmartBugs-curated (0.958) and
Salzano (0.945) are already near it and reachability there is ~1.0. The thing that moved most today was not
a rule at all — it was finding that the measurement had been quietly discarding its hardest 12%.
