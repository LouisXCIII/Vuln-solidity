# Project context for rule analysis (2026-12-08)

Bottleneck: files were analysed alone; 77% of positive files import missing files → parse-only AST, no inherited modifiers/interfaces.
Fix: project_context_v10.py flattens a contest file with all transitively imported files (relative, remappings, node_modules, repo
suffix match, and 15 official dependency libraries in external_benchmarks/dep_libs: OpenZeppelin 3.4/4.4/4.9/5.0 + upgradeable, solmate,
solady, Uniswap v2/v3 core+periphery, Chainlink; OZ version chosen from the target pragma); aliased imports renamed back; the target keeps
its line numbers (findings shifted by the prefix length, findings inside dependencies dropped). secondAnalyzer.py (RULES_V10): AST-only
type-checked compile before the parse-only fallback (full compiles ask for bin and fail in codegen on large sources).
Harness: measure_rules.py --project-context (audit-sourced files whose repo file equals the trainset text).

Coverage: 1,263 files flattened; imports resolved 47,753, missing 2,551 (95% resolved).

| class | recall dev (alone → context) | recall hold | precision dev | precision hold |
|---|---|---|---|---|
| Reentrancy | 0.53 → 0.64 | 0.37 → 0.41 | 0.109 → 0.097 | 0.082 → 0.067 |
| IntegerOU | 0.81 → 0.79 | 0.81 → 0.81 | 0.158 → 0.190 | 0.105 → 0.122 (FP 1,100 → 851 dev) |
| TOD | 0.24 → 0.25 | 0.22 → 0.22 | 0.26 → 0.27 | 0.24 → 0.23 |
| DoS | 0.22 → 0.24 | 0.26 → 0.27 | 0.11 → 0.11 | 0.11 → 0.11 |
| AccessControl | 0.21 → 0.21 | 0.44 → 0.44 | 0.35 → 0.30 | 0.33 → 0.27 |
| Timestamp / UnusedReturn / DoSGas / CTU | unchanged | unchanged | unchanged | unchanged |
Conclusion: context is a real but moderate gain (Reentrancy recall +11 pts dev, IntegerOU false alarms −23% dev via visible SafeMath);
it is not the main bottleneck for TOD / DoS / AccessControl, where misses are label noise and business logic.
