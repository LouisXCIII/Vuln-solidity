from __future__ import annotations

import argparse
import gzip
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping

from .schema import IDENTITY_FIELDS, REGISTRY_VERSION, sha256_file


def _records(path: Path) -> Iterable[Mapping[str, Any]]:
    path = Path(path)
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    value = json.loads(line)
                    if not isinstance(value, dict):
                        raise ValueError(f"{path}: JSONL records must be objects")
                    yield value
        return
    text = path.read_text(encoding="utf-8")
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise ValueError(f"{path}: JSONL records must be objects")
                yield item
        return
    if isinstance(value, list):
        for item in value:
            if not isinstance(item, dict):
                raise ValueError(f"{path}: JSON list entries must be objects")
            yield item
    elif isinstance(value, dict) and isinstance(value.get("identities"), dict):
        yield value
    elif isinstance(value, dict):
        yield value
    else:
        raise ValueError(f"{path}: unsupported protected-source structure")


def build_registry(registry_id: str, inputs: Iterable[Path]) -> Dict[str, Any]:
    if not isinstance(registry_id, str) or not registry_id.strip():
        raise ValueError("registry_id must be a non-empty string")
    identities = defaultdict(set)
    sources = []
    for path in sorted((Path(item) for item in inputs), key=lambda item: str(item)):
        if not path.is_file():
            raise FileNotFoundError(path)
        before = sum(len(values) for values in identities.values())
        for record in _records(path):
            nested = record.get("identities") if isinstance(record.get("identities"), dict) else None
            source = nested or record
            for field_name in IDENTITY_FIELDS:
                raw = source.get(field_name)
                values = raw if isinstance(raw, (list, tuple, set)) else (raw,)
                identities[field_name].update(str(value) for value in values if value not in (None, ""))
        after = sum(len(values) for values in identities.values())
        sources.append({
            "name": path.name,
            "sha256": sha256_file(path),
            "identities_added_before_global_dedup": after - before,
        })
    if not any(identities.values()):
        raise ValueError("protected registry inputs produced no recognized identities")
    return {
        "version": REGISTRY_VERSION,
        "registry_id": registry_id.strip(),
        "identities": {
            field_name: sorted(identities.get(field_name, ()))
            for field_name in IDENTITY_FIELDS
        },
        "sources": sources,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a fail-closed protected identity registry")
    parser.add_argument("--registry-id", required=True)
    parser.add_argument("--input", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    registry = build_registry(args.registry_id, args.input)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(registry, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "registry_id": registry["registry_id"],
        "identities": sum(len(values) for values in registry["identities"].values()),
        "sources": len(registry["sources"]),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
