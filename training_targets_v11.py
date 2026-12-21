"""Pure helpers for calibrated v11 slice-training targets.

This module is stdlib-only so target policy can be tested without importing the
GPU trainer. Legacy trainers remain unchanged unless their v11 CLI flags opt in.
"""
from __future__ import annotations

import math
from typing import Dict, Iterable, List, Mapping, Sequence, Tuple

Target = Tuple[int, float, float]


def _weight(label: Mapping[str, object], enabled: bool) -> float:
    if not enabled:
        return 1.0
    raw = label.get("weight", 1.0)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return 1.0
    value = float(raw)
    if not math.isfinite(value):
        return 1.0
    return max(0.0, min(1.0, value))


def _merge(targets: Iterable[Target]) -> List[Target]:
    """Merge duplicate (head,target) cells using the strongest weight."""
    merged: Dict[Tuple[int, float], float] = {}
    for head, target, weight in targets:
        key = (int(head), float(target))
        merged[key] = max(merged.get(key, 0.0), float(weight))
    return [(head, target, merged[(head, target)])
            for head, target in sorted(merged, key=lambda item: (item[0], item[1]))]


def trainset_unit_targets(
    labels: Sequence[Mapping[str, object]],
    class_index: Mapping[str, int],
    any_index: int,
    *,
    use_label_weights: bool = True,
    separate_unchecked_call: bool = True,
) -> List[Target]:
    """Resolve trainset slice labels into weighted BCE cells.

    POS labels supervise their class and ANY. NEG labels supervise only their
    class. HARDNEG/OtherLogic supervises every class and ANY as negative.
    UncheckedCall is merged into UnusedReturn only when explicitly requested
    for backward compatibility.
    """
    out: List[Target] = []
    for label in labels or ():
        cls = str(label.get("cls") or "")
        if cls == "UncheckedCall" and not separate_unchecked_call:
            cls = "UnusedReturn"
        head = class_index.get(cls)
        kind = str(label.get("label") or "")
        role = str(label.get("role") or "")
        weight = _weight(label, use_label_weights)
        if weight <= 0.0:
            continue
        if kind == "POS":
            if head is not None:
                out.append((head, 1.0, weight))
            out.append((any_index, 1.0, weight))
        elif kind == "HARDNEG" or role == "hardneg_otherlogic":
            out.extend((idx, 0.0, weight) for idx in range(any_index + 1))
        elif head is not None:
            out.append((head, 0.0, weight))
    return _merge(out)
