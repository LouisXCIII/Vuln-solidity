# UnusedReturn on development contracts: pass mark, written before any grade (2026-12-24)

Why: the six other shapes were chosen on alerts graded blind by two AI graders. The UnusedReturn figure (708 of 711) is Claude's own reading, and only of Ethereum files that compile alone.
No final run before UnusedReturn has passed the same kind of grading. This one uses development contracts only (files other threads have read: Polygon b0-ff, Ethereum 16, 1f, 2c, 2f).

- Alerts: `detector.py` as committed with this file. One per near-duplicate cluster, in the fixed file order (`measure/clusters.py`). First 100 clusters of `erc20_return`, first 50 of `low_level_call`.
- Graders: Opus and Sonnet, blind, own sessions, `ai_grading_kit` (DEFINITIONS.md as it stands, A11). 61 SAFE and 30 VULN decoys of the class whose answers come from execution or compiler types. Seed 20261224.
- Right = both say VULN. The grading counts only if the kit calls it valid.
- **A group may alert if at least 98 % are right and the one-sided 95 % Wilson bound is at least 0.90:** at most 2 wrong in 100, at most 1 wrong in 50. The same rule as for the other shapes (`shapes.py`).
- A group that fails is silent in v1, or the rule is repaired and graded again on other development contracts; both are reported. No verdict is changed after it is seen.
