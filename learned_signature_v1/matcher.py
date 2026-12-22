from __future__ import annotations

import argparse
import gzip
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Sequence, Tuple

from .schema import ProtectedRegistry, SignatureBank, SignatureSpec, has_match_identity, load_signature_bank
from .trainer import sanitized_features


DISALLOWED_SPLITS = {
    "val",
    "validation",
    "test",
    "sealed",
    "external",
    "synthetic_heldout",
    "eval_agent_gold",
    "eval_v7v8",
}


DISALLOWED_SPLIT_PARTS = ("val", "test", "seal", "extern", "holdout", "heldout", "eval", "reserve", "protect")


def blocked_split(record: Mapping[str, Any]) -> bool:
    """Fail closed: normalise, then block any split whose name contains an evaluation marker ('holdout', 'TEST ', ...)."""
    split = str(record.get("split") or "unlabeled").strip().lower()
    return split in DISALLOWED_SPLITS or any(part in split for part in DISALLOWED_SPLIT_PARTS)


def skip_reason(record: Mapping[str, Any], registry: ProtectedRegistry) -> str:
    if blocked_split(record):
        return "skipped_disallowed_split"
    if not has_match_identity(record):
        return "skipped_no_identity"
    if registry.hits(record):
        return "skipped_protected"
    return ""


def _function_id(record: Mapping[str, Any]) -> str:
    value = record.get("function_id", record.get("id", record.get("row_id")))
    if not isinstance(value, str) or not value.strip():
        raise ValueError("match records need function_id, id, or row_id")
    return value.strip()


def _anchor(record: Mapping[str, Any]) -> Tuple[int, int]:
    start = record.get("anchor_start", record.get("ls", 0))
    end = record.get("anchor_end", record.get("le", start))
    try:
        start, end = int(start or 0), int(end or start or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("anchor/line fields must be integers") from exc
    if start < 0 or end < start:
        raise ValueError("anchors must satisfy 0 <= start <= end")
    return start, end


def facts_for_record(
    record: Mapping[str, Any],
    bank: SignatureBank,
    registry: ProtectedRegistry,
) -> Tuple[Dict[str, Any], ...]:
    if skip_reason(record, registry):
        return ()
    function_id = _function_id(record)
    start, end = _anchor(record)
    facts = []
    for signature in bank.signatures:
        features = sanitized_features(record, signature.class_id)
        if not signature.fires(features):
            continue
        evidence = {
            "source_type": "model",
            "source_tier": "learned_signature",
            "candidate": True,
            "training_only": True,
            "bank_hash": bank.bank_hash,
            "protected_registry_sha256": registry.sha256,
            "signature_id": signature.signature_id,
            "signature_definition": {
                "all": list(signature.all_atoms),
                "any": list(signature.any_atoms),
                "none": list(signature.none_atoms),
            },
            "calibration": {
                "tp": signature.calibration_tp,
                "fp": signature.calibration_fp,
                "families": signature.calibration_families,
                "precision": signature.calibration_precision,
                "wilson_lcb": signature.calibration_lcb,
            },
            "raw_calibrated_confidence": signature.calibration_lcb,
            "emitted_confidence_cap": signature.emitted_confidence,
            "record_id": function_id,
            "record_content_sha256": record.get("content_sha256"),
            "record_family": record.get("family"),
            "record_group_id": record.get("group_id"),
        }
        # plain fact record (the label_resolver_v11 dependency was dropped: its human-tier test trusted self-declared
        # provenance). Training-only weak positive; no hard negative; confidence < 0.95.
        facts.append(dict(rule_id=signature.signature_id, rule_version=bank.version, class_id=signature.class_id,
                          subtype="learned_signature_candidate", function_id=function_id, anchor_start=start, anchor_end=end,
                          mechanism=signature.mechanism, vote="POSITIVE", confidence=signature.emitted_confidence,
                          provenance="learned_signature", eval_allowed=False, analysis_complete=False, evidence=evidence))
    return tuple(sorted(facts, key=lambda fact: (fact["class_id"], fact["rule_id"])))


def resolve_record(record: Mapping[str, Any], bank: SignatureBank, registry: ProtectedRegistry) -> Dict[str, Any]:
    facts = facts_for_record(record, bank, registry)
    return {"record_id": record.get("id", record.get("row_id", record.get("function_id"))), "bank_hash": bank.bank_hash,
            "facts": list(facts)}


def _read(path: Path) -> Iterable[Dict[str, Any]]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at line {line_number}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"line {line_number} must be a JSON object")
            yield value


def main() -> None:
    parser = argparse.ArgumentParser(description="Match a frozen learned-signature bank and emit training-only RuleFacts")
    parser.add_argument("--bank", required=True, type=Path)
    parser.add_argument("--protected-registry", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--audit", required=True, type=Path)
    args = parser.parse_args()

    bank = load_signature_bank(args.bank)
    registry = ProtectedRegistry.load(args.protected_registry)
    if registry.sha256 != bank.protected_registry_sha256:
        raise ValueError("protected registry differs from the registry pinned by the signature bank")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.audit.parent.mkdir(parents=True, exist_ok=True)
    counts = Counter()
    opener = gzip.open if args.output.suffix == ".gz" else open
    with opener(args.output, "wt", encoding="utf-8") as handle:
        for record in _read(args.input):
            why = skip_reason(record, registry)
            if why:
                counts[why] += 1
                continue
            result = resolve_record(record, bank, registry)
            if not result["facts"]:
                counts["abstain_no_match"] += 1
            else:
                counts["matched_records"] += 1
                counts["facts"] += len(result["facts"])
                for fact in result["facts"]:
                    counts["class:" + fact["class_id"]] += 1
            handle.write(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n")
    audit = {
        "bank_hash": bank.bank_hash,
        "protected_registry_sha256": registry.sha256,
        "counts": dict(sorted(counts.items())),
        "policy": {
            "eval_allowed": False,
            "hard_negatives": False,
            "strong_positives": False,
            "default": "abstain",
        },
    }
    args.audit.write_text(json.dumps(audit, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(audit, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
