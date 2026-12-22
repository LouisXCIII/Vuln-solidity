from __future__ import annotations

import argparse
import gzip
import itertools
import json
import math
from collections import Counter, defaultdict
from statistics import NormalDist
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from .schema import (
    ALLOWED_CLASSES,
    ProtectedRegistry,
    has_match_identity,
    SignatureBank,
    SignatureSpec,
    canonical_json,
    sha256_file,
    sha256_json,
)


SAFE_PREFIXES = ("R:", "RK:", "S:", "C:")
FORBIDDEN_EXACT = {"C:nopragma", "S:_covered"}
FORBIDDEN_PREFIXES = (
    "C:len_",
    "SRC:",
    "SOURCE:",
    "FAMILY:",
    "PROJECT:",
    "REPO:",
    "TOKEN:",
    "NAME:",
    "SOLC:",
    "ANCHOR_CLASS:",
)


def check_folds(rows: Sequence[Mapping[str, Any]]) -> None:
    """Fail on leakage across folds: an (id, class) twice, a family or a group_id in more than one fold."""
    seen = Counter((row["id"], row["class_id"]) for row in rows)
    dup = [k for k, v in seen.items() if v > 1]
    if dup:
        raise ValueError(f"duplicate (id, class_id) rows: {dup[:5]}")
    for key in ("family", "group_id"):
        folds = defaultdict(set)
        for row in rows:
            if row.get(key) not in (None, ""):
                folds[row[key]].add(row["fold"])
        bad = [k for k, v in folds.items() if len(v) > 1]
        if bad:
            raise ValueError(f"{key} crosses folds: {bad[:5]}")


def wilson_lcb(successes: int, total: int, z: float = 1.96) -> float:
    if total <= 0:
        return 0.0
    p = successes / total
    denominator = 1.0 + z * z / total
    centre = p + z * z / (2.0 * total)
    margin = z * math.sqrt(p * (1.0 - p) / total + z * z / (4.0 * total * total))
    return max(0.0, (centre - margin) / denominator)


def family_votes(fired: Sequence[Mapping[str, Any]]) -> Tuple[int, int]:
    """(families where every fired row is positive, families fired). Rows of one family are clones, not independent evidence."""
    correct: Dict[str, bool] = {}
    for row in fired:
        correct[row["family"]] = correct.get(row["family"], True) and row["label"] == 1
    return sum(correct.values()), len(correct)


def safe_atom(atom: object, class_id: str) -> bool:
    if not isinstance(atom, str) or not atom.strip():
        return False
    up = atom.strip().upper()   # forbidden / safe prefixes are checked case-insensitively ("src:x" must not slip through)
    if up in {a.upper() for a in FORBIDDEN_EXACT} or up.startswith(tuple(p.upper() for p in FORBIDDEN_PREFIXES)):
        return False
    if not atom.startswith(SAFE_PREFIXES):
        return False
    if atom in ("C:pre08", "C:post08") and class_id != "IntegerOU":
        return False
    return True


def sanitized_features(record: Mapping[str, Any], class_id: str) -> Tuple[str, ...]:
    raw = record.get("features", record.get("feats", ()))
    if not isinstance(raw, (list, tuple, set)):
        raise ValueError("features/feats must be a list, tuple, or set")
    return tuple(sorted({atom for atom in raw if safe_atom(atom, class_id)}))


def _row(record: Mapping[str, Any]) -> Dict[str, Any]:
    class_id = record.get("class_id", record.get("cls"))
    if class_id not in ALLOWED_CLASSES:
        raise ValueError(f"invalid class_id: {class_id!r}")
    label = record.get("label")
    if isinstance(label, bool):
        label = int(label)
    if label not in (0, 1):
        raise ValueError("label must be 0 or 1")
    fold = record.get("fold")
    if isinstance(fold, bool) or not isinstance(fold, int) or fold < 0:
        raise ValueError("fold must be a non-negative integer")
    split = str(record.get("split") or "").strip().lower()
    if split != "train":
        raise ValueError("signature training rows must have split='train'")
    family = record.get("family")
    if not isinstance(family, str) or not family.strip():
        raise ValueError("every signature training row must have a non-empty family")
    row_id = record.get("id", record.get("row_id"))
    if not isinstance(row_id, str) or not row_id.strip():
        raise ValueError("every signature training row must have an id or row_id")
    result = dict(record)
    result.update(
        id=row_id,
        class_id=class_id,
        label=label,
        fold=fold,
        split=split,
        family=family,
        features=sanitized_features(record, class_id),
    )
    return result


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    rows = []
    with opener(path, "rt", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                rows.append(_row(json.loads(line)))
            except Exception as exc:
                raise ValueError(f"invalid signature row at line {line_number}: {exc}") from exc
    return rows


def _fires(atoms: Tuple[str, ...], row: Mapping[str, Any]) -> bool:
    return all(atom in row["features"] for atom in atoms)


def _candidate_atoms(
    rows: Sequence[Mapping[str, Any]],
    max_conjunction: int,
    min_discovery_pos: int,
    max_atoms_per_class: int,
) -> List[Tuple[str, ...]]:
    positives = [row for row in rows if row["label"] == 1]
    support = Counter(atom for row in positives for atom in row["features"])
    atoms = [
        atom
        for atom, count in sorted(support.items(), key=lambda item: (-item[1], item[0]))
        if count >= min_discovery_pos
    ][:max_atoms_per_class]
    candidates = []
    for width in range(1, max_conjunction + 1):
        candidates.extend(itertools.combinations(atoms, width))
    return candidates


def train_bank(
    rows: Sequence[Mapping[str, Any]],
    source_sha256: str,
    registry: ProtectedRegistry,
    discovery_folds: Sequence[int] = (0, 1),
    calibration_fold: int = 2,
    min_discovery_pos: int = 8,
    min_calibration_support: int = 30,
    min_calibration_families: int = 5,
    target_lcb: float = 0.8,
    max_conjunction: int = 2,
    max_atoms_per_class: int = 64,
) -> Tuple[SignatureBank, Dict[str, Any]]:
    if calibration_fold in discovery_folds:
        raise ValueError("calibration_fold must not be a discovery fold")
    if max_conjunction not in (1, 2):
        raise ValueError("max_conjunction must be 1 or 2")
    if not 0.5 <= target_lcb < 0.95:
        raise ValueError("target_lcb must be in [0.5, 0.95)")
    normalized = [_row(row) for row in rows]
    check_folds(normalized)
    protected = []
    usable = []
    no_identity = 0
    for row in normalized:
        if not has_match_identity(row):   # cannot be cleared against the registry -> fail closed
            no_identity += 1
            continue
        hits = registry.hits(row)
        if hits:
            protected.append((row["id"], hits))
        else:
            usable.append(row)
    discovery_folds = tuple(sorted(set(discovery_folds)))
    signatures: List[SignatureSpec] = []
    report: Dict[str, Any] = {
        "input_rows": len(normalized),
        "protected_rows_rejected": len(protected),
        "protected_examples": protected[:20],
        "rows_rejected_no_identity": no_identity,
        "classes": {},
    }
    for class_id in ALLOWED_CLASSES:
        class_rows = [row for row in usable if row["class_id"] == class_id]
        discovery = [row for row in class_rows if row["fold"] in discovery_folds]
        calibration = [row for row in class_rows if row["fold"] == calibration_fold]
        candidates = _candidate_atoms(
            discovery,
            max_conjunction=max_conjunction,
            min_discovery_pos=min_discovery_pos,
            max_atoms_per_class=max_atoms_per_class,
        )
        accepted = []
        tested = []
        for atoms in candidates:
            d_fire = [row for row in discovery if _fires(atoms, row)]
            d_pos = sum(row["label"] for row in d_fire)
            if d_pos >= min_discovery_pos:
                tested.append((atoms, d_pos, len(d_fire) - d_pos))
        # one-sided 5% error shared by every conjunction tried for this class (cloud accept_signatures convention)
        z = max(1.96, NormalDist().inv_cdf(1.0 - 0.05 / max(1, len(candidates))))
        hold = [row for row in class_rows if row["fold"] not in discovery_folds and row["fold"] != calibration_fold]
        for atoms, d_pos, d_neg in tested:
            c_fire = [row for row in calibration if _fires(atoms, row)]
            tp, families = family_votes(c_fire)   # one family = one vote; a family with any fired negative counts wrong
            fp = families - tp
            support = families
            precision = tp / support if support else 0.0
            lcb = wilson_lcb(tp, support, z=z)
            if support < min_calibration_support or families < min_calibration_families or lcb < target_lcb:
                continue
            signature_id = "LS1_" + sha256_json({"class": class_id, "all": atoms})[:20]
            accepted.append(
                SignatureSpec(
                    signature_id=signature_id,
                    class_id=class_id,
                    all_atoms=atoms,
                    discovery_pos=d_pos,
                    discovery_neg=d_neg,
                    calibration_tp=tp,
                    calibration_fp=fp,
                    calibration_families=families,
                    calibration_precision=precision,
                    calibration_lcb=lcb,
                    # Keep every learned result below LabelResolver's 0.95
                    # strong-positive threshold. Raw calibration remains in evidence.
                    emitted_confidence=min(0.94, lcb),
                )
            )
        accepted.sort(
            key=lambda item: (
                -item.calibration_lcb,
                -(item.calibration_tp + item.calibration_fp),
                len(item.all_atoms),
                item.all_atoms,
            )
        )
        pruned: List[SignatureSpec] = []
        for item in accepted:
            atom_set = set(item.all_atoms)
            if any(
                set(kept.all_atoms).issubset(atom_set)
                and kept.calibration_lcb >= item.calibration_lcb
                for kept in pruned
            ):
                continue
            pruned.append(item)
        signatures.extend(pruned)
        hold_eval = {}
        for item in pruned:
            h_fire = [row for row in hold if _fires(item.all_atoms, row)]
            h_right, h_fam = family_votes(h_fire)
            hold_eval[item.signature_id] = dict(atoms=list(item.all_atoms), hold_fired_rows=len(h_fire),
                                                hold_families=h_fam, hold_right_families=h_right,
                                                hold_lcb95=wilson_lcb(h_right, h_fam))
        report["classes"][class_id] = {
            "candidates_tested_on_calibration": len(tested),
            "bonferroni_z": z,
            "hold_rows": len(hold),
            "hold_eval": hold_eval,
            "discovery_rows": len(discovery),
            "calibration_rows": len(calibration),
            "candidates": len(candidates),
            "accepted_before_prune": len(accepted),
            "accepted": len(pruned),
        }
    parameters = {
        "discovery_folds": list(discovery_folds),
        "calibration_fold": calibration_fold,
        "min_discovery_pos": min_discovery_pos,
        "min_calibration_support": min_calibration_support,
        "min_calibration_families": min_calibration_families,
        "target_lcb": target_lcb,
        "max_conjunction": max_conjunction,
        "max_atoms_per_class": max_atoms_per_class,
        "feature_policy": {
            "safe_prefixes": list(SAFE_PREFIXES),
            "forbidden_exact": sorted(FORBIDDEN_EXACT),
            "forbidden_prefixes": list(FORBIDDEN_PREFIXES),
            "provenance_features": "disabled",
        },
        "multiple_testing": "Wilson LCB, one-sided 5% shared over the class's candidate conjunctions",
        "family_gate": "one family = one vote (all fired rows must be positive)",
        "emission_policy": "training-only weak positive RuleFact; no hard negatives; confidence < 0.95",
    }
    bank = SignatureBank(
        source_sha256=source_sha256,
        protected_registry_sha256=registry.sha256,
        discovery_folds=discovery_folds,
        calibration_fold=calibration_fold,
        parameters=parameters,
        signatures=tuple(signatures),
    )
    report["bank_hash"] = bank.bank_hash
    report["signatures"] = len(signatures)
    return bank, report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train transparent, train-only learned vulnerability signatures")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--protected-registry", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--discovery-folds", default="0,1")
    parser.add_argument("--calibration-fold", type=int, default=2)
    parser.add_argument("--min-discovery-pos", type=int, default=8)
    parser.add_argument("--min-calibration-support", type=int, default=30)
    parser.add_argument("--min-calibration-families", type=int, default=5)
    parser.add_argument("--target-lcb", type=float, default=0.8)
    parser.add_argument("--max-conjunction", type=int, default=2)
    parser.add_argument("--max-atoms-per-class", type=int, default=64)
    args = parser.parse_args()

    registry = ProtectedRegistry.load(args.protected_registry)
    rows = read_jsonl(args.input)
    bank, report = train_bank(
        rows,
        source_sha256=sha256_file(args.input),
        registry=registry,
        discovery_folds=tuple(int(item) for item in args.discovery_folds.split(",") if item),
        calibration_fold=args.calibration_fold,
        min_discovery_pos=args.min_discovery_pos,
        min_calibration_support=args.min_calibration_support,
        min_calibration_families=args.min_calibration_families,
        target_lcb=args.target_lcb,
        max_conjunction=args.max_conjunction,
        max_atoms_per_class=args.max_atoms_per_class,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bank.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(canonical_json({"bank_hash": bank.bank_hash, "signatures": len(bank.signatures)}))


if __name__ == "__main__":
    main()
