from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Sequence, Tuple


ALLOWED_CLASSES = (
    "IntegerOU",
    "DoS",
    "Reentrancy",
    "CallToUnknown",
    "DoSGas",
    "UncheckedCall",
    "TOD",
    "Timestamp",
    "UnusedReturn",
    "AccessControl",
)

IDENTITY_FIELDS = (
    "content_sha256",
    "normalized_file_hash",
    "function_exact_hash",
    "function_abstract_hash",
    "token_sequence_hash",
    "family",
    "repository",
    "group_id",
    "near_duplicate_cluster",
    "pair_id",
    "file_pair_id",
    "template_id",
)

BANK_VERSION = "learned-signature-bank-v1"
REGISTRY_VERSION = "protected-registry-v1"


def canonical_json(value: Any) -> str:
    return json.dumps(value, allow_nan=False, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _nonempty(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _probability(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number in [0, 1]")
    result = float(value)
    if not math.isfinite(result) or not 0.0 <= result <= 1.0:
        raise ValueError(f"{name} must be a finite number in [0, 1]")
    return result


def _atoms(name: str, values: Iterable[str]) -> Tuple[str, ...]:
    result = tuple(sorted(set(values)))
    if any(not isinstance(value, str) or not value.strip() for value in result):
        raise ValueError(f"{name} must contain non-empty strings")
    return result


HASH_FIELDS = ("content_sha256", "normalized_file_hash", "function_exact_hash", "function_abstract_hash", "token_sequence_hash")
# identities that make a record matchable at all; a record with none of them cannot be cleared against the registry
MATCH_IDENTITY_FIELDS = ("content_sha256", "normalized_file_hash", "function_exact_hash", "function_abstract_hash")


def normalize_identity(field_name: str, value: object) -> str:
    """Registry and records are compared on the same normal form: stripped, and lower-case for hex hashes
    (a hash differing only in case / padding must still match - the v1 matcher failed open on that)."""
    text = str(value).strip() if value is not None else ""
    return text.lower() if field_name in HASH_FIELDS else text


def has_match_identity(record: Mapping[str, Any]) -> bool:
    return any(normalize_identity(f, record.get(f)) for f in MATCH_IDENTITY_FIELDS)


@dataclass(frozen=True)
class SignatureSpec:
    signature_id: str
    class_id: str
    all_atoms: Tuple[str, ...]
    any_atoms: Tuple[str, ...] = ()
    none_atoms: Tuple[str, ...] = ()
    discovery_pos: int = 0
    discovery_neg: int = 0
    calibration_tp: int = 0
    calibration_fp: int = 0
    calibration_families: int = 0
    calibration_precision: float = 0.0
    calibration_lcb: float = 0.0
    emitted_confidence: float = 0.0
    mechanism: str = "mechanism_feature_conjunction"

    def __post_init__(self) -> None:
        object.__setattr__(self, "signature_id", _nonempty("signature_id", self.signature_id))
        if self.class_id not in ALLOWED_CLASSES:
            raise ValueError(f"class_id must be one of {ALLOWED_CLASSES}")
        all_atoms = _atoms("all_atoms", self.all_atoms)
        any_atoms = _atoms("any_atoms", self.any_atoms)
        none_atoms = _atoms("none_atoms", self.none_atoms)
        if not all_atoms:
            raise ValueError("all_atoms must not be empty")
        if set(all_atoms) & set(none_atoms):
            raise ValueError("an atom cannot be both required and forbidden")
        object.__setattr__(self, "all_atoms", all_atoms)
        object.__setattr__(self, "any_atoms", any_atoms)
        object.__setattr__(self, "none_atoms", none_atoms)
        for name in (
            "discovery_pos",
            "discovery_neg",
            "calibration_tp",
            "calibration_fp",
            "calibration_families",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        for name in ("calibration_precision", "calibration_lcb", "emitted_confidence"):
            object.__setattr__(self, name, _probability(name, getattr(self, name)))
        if self.emitted_confidence >= 0.95:
            raise ValueError("learned signatures must remain below the strong-positive threshold 0.95")
        object.__setattr__(self, "mechanism", _nonempty("mechanism", self.mechanism))

    def fires(self, features: Iterable[str]) -> bool:
        values = set(features)
        return (
            all(atom in values for atom in self.all_atoms)
            and not any(atom in values for atom in self.none_atoms)
            and (not self.any_atoms or any(atom in values for atom in self.any_atoms))
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signature_id": self.signature_id,
            "class_id": self.class_id,
            "all": list(self.all_atoms),
            "any": list(self.any_atoms),
            "none": list(self.none_atoms),
            "discovery_pos": self.discovery_pos,
            "discovery_neg": self.discovery_neg,
            "calibration_tp": self.calibration_tp,
            "calibration_fp": self.calibration_fp,
            "calibration_families": self.calibration_families,
            "calibration_precision": self.calibration_precision,
            "calibration_lcb": self.calibration_lcb,
            "emitted_confidence": self.emitted_confidence,
            "mechanism": self.mechanism,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SignatureSpec":
        return cls(
            signature_id=value["signature_id"],
            class_id=value["class_id"],
            all_atoms=tuple(value.get("all") or ()),
            any_atoms=tuple(value.get("any") or ()),
            none_atoms=tuple(value.get("none") or ()),
            discovery_pos=int(value.get("discovery_pos", 0)),
            discovery_neg=int(value.get("discovery_neg", 0)),
            calibration_tp=int(value.get("calibration_tp", 0)),
            calibration_fp=int(value.get("calibration_fp", 0)),
            calibration_families=int(value.get("calibration_families", 0)),
            calibration_precision=float(value.get("calibration_precision", 0.0)),
            calibration_lcb=float(value.get("calibration_lcb", 0.0)),
            emitted_confidence=float(value.get("emitted_confidence", 0.0)),
            mechanism=value.get("mechanism", "mechanism_feature_conjunction"),
        )


@dataclass(frozen=True)
class SignatureBank:
    source_sha256: str
    protected_registry_sha256: str
    discovery_folds: Tuple[int, ...]
    calibration_fold: int
    parameters: Mapping[str, Any]
    signatures: Tuple[SignatureSpec, ...]
    bank_hash: str = ""
    version: str = BANK_VERSION

    def __post_init__(self) -> None:
        if self.version != BANK_VERSION:
            raise ValueError(f"unsupported signature bank version: {self.version}")
        for name in ("source_sha256", "protected_registry_sha256"):
            value = getattr(self, name)
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ValueError(f"{name} must be a lowercase SHA-256")
        folds = tuple(sorted(set(self.discovery_folds)))
        if not folds or any(isinstance(fold, bool) or not isinstance(fold, int) or fold < 0 for fold in folds):
            raise ValueError("discovery_folds must contain non-negative integers")
        if isinstance(self.calibration_fold, bool) or not isinstance(self.calibration_fold, int) or self.calibration_fold < 0:
            raise ValueError("calibration_fold must be a non-negative integer")
        if self.calibration_fold in folds:
            raise ValueError("calibration_fold must not be a discovery fold")
        object.__setattr__(self, "discovery_folds", folds)
        signatures = tuple(sorted(self.signatures, key=lambda item: (item.class_id, item.signature_id)))
        if len({item.signature_id for item in signatures}) != len(signatures):
            raise ValueError("signature IDs must be unique")
        object.__setattr__(self, "signatures", signatures)
        params = json.loads(canonical_json(dict(self.parameters)))
        object.__setattr__(self, "parameters", params)
        expected = sha256_json(self._payload())
        if self.bank_hash and self.bank_hash != expected:
            raise ValueError("signature bank hash mismatch")
        object.__setattr__(self, "bank_hash", expected)

    def _payload(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "source_sha256": self.source_sha256,
            "protected_registry_sha256": self.protected_registry_sha256,
            "discovery_folds": list(self.discovery_folds),
            "calibration_fold": self.calibration_fold,
            "parameters": dict(self.parameters),
            "signatures": [item.to_dict() for item in self.signatures],
        }

    def to_dict(self) -> Dict[str, Any]:
        result = self._payload()
        result["bank_hash"] = self.bank_hash
        return result


@dataclass(frozen=True)
class ProtectedRegistry:
    registry_id: str
    identities: Mapping[str, frozenset]
    source_path: Path = field(compare=False)
    sha256: str
    version: str = REGISTRY_VERSION

    @classmethod
    def load(cls, path: Path) -> "ProtectedRegistry":
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("version") != REGISTRY_VERSION:
            raise ValueError(f"protected registry version must be {REGISTRY_VERSION}")
        registry_id = _nonempty("registry_id", data.get("registry_id"))
        raw = data.get("identities")
        if not isinstance(raw, dict):
            raise ValueError("protected registry identities must be an object")
        unknown = set(raw) - set(IDENTITY_FIELDS)
        if unknown:
            raise ValueError(f"unknown protected identity fields: {sorted(unknown)}")
        identities = {
            field_name: frozenset(normalize_identity(field_name, value) for value in raw.get(field_name, []) if normalize_identity(field_name, value))
            for field_name in IDENTITY_FIELDS
        }
        if not any(identities.values()):
            raise ValueError("protected registry must contain at least one protected identity")
        return cls(
            registry_id=registry_id,
            identities=identities,
            source_path=path.resolve(),
            sha256=sha256_file(path),
        )

    def hits(self, record: Mapping[str, Any]) -> Tuple[str, ...]:
        hits = []
        for field_name, protected_values in self.identities.items():
            value = record.get(field_name)
            values = value if isinstance(value, (list, tuple, set)) else (value,)
            if any(normalize_identity(field_name, item) in protected_values for item in values if item not in (None, "")):
                hits.append(field_name)
        return tuple(sorted(hits))


def load_signature_bank(path: Path) -> SignatureBank:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return SignatureBank(
        version=data.get("version", ""),
        source_sha256=data["source_sha256"],
        protected_registry_sha256=data["protected_registry_sha256"],
        discovery_folds=tuple(data["discovery_folds"]),
        calibration_fold=int(data["calibration_fold"]),
        parameters=data.get("parameters") or {},
        signatures=tuple(SignatureSpec.from_dict(item) for item in data.get("signatures") or ()),
        bank_hash=data.get("bank_hash", ""),
    )
