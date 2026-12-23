# Does the model learn more than the rules? Test fixed before v2.4 is trained

Written 2026-12-23 by Claude, before any run. louis has not approved it.

## Runs
Same command, seed, epochs and `val` for all three. Only the add-on differs.
1. **A**: the training set without the add-on.
2. **B**: with the add-on.
3. **C**: with the add-on, labels shuffled inside each (class, source, era) cell. It shows what the extra rows do when their labels say nothing.

One seed cannot tell a small gain from chance. If time allows only one seed, only a gain of at least 0.05 counts.

## Main figure
AP per class on `val`, only on functions where **every rule is silent** (v13 4ae8fc8, PR 21, PR 24, PR 25, PR 26 rules). A gain only where a rule alerts means that the model copied the rule.

A class passes when, on those functions, B is above A **and** above C by at least 0.03 with three seeds (0.05 with one). It needs at least 15 positives there; below that the class gets no verdict.

## Second figure: the reserved rows of this package
Never train on them. `use` = `reserve_shape` holds whole alert shapes that the training rows do not contain (`RESERVED_SHAPES` in `build_addon.py`). `use` = `reserve_graded` holds positives graded right whose effect the run did not show.
Report recall at the threshold that gives 5 % false alarms on `val` negatives of the class. These rows are nearly all positives, so they say nothing about precision.
The threshold comes from `val`, never from these rows.

## Third figure: real attacks
The 50 development incidents of PR 22 with a defect in the ten classes where every rule is silent. Their clones were removed from this package. DeFiHackLabs before 2025 is already in the training positives, so those incidents and their clones must leave the training set first, or this figure is void. Never open the 182 held incidents for this.

## What would count against v2.4
- B is not above C: the gain comes from more rows, not from the labels.
- B loses 0.03 or more in AP on any class against A: the add-on of that class goes back to weight 0.
- `leak_check.py` (2a7ed8b, unchanged) fails on a class that passed without the add-on.
