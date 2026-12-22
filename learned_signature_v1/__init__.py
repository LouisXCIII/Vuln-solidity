"""Leakage-safe learned vulnerability signature research package.

The package mines transparent mechanism-feature conjunctions from train families,
validates them on a held-out calibration fold, and emits training-only RuleFact
candidates. It never creates evaluation labels or hard negatives.
"""

from .schema import (
    ALLOWED_CLASSES,
    ProtectedRegistry,
    SignatureBank,
    SignatureSpec,
    load_signature_bank,
)

__all__ = [
    "ALLOWED_CLASSES",
    "ProtectedRegistry",
    "SignatureBank",
    "SignatureSpec",
    "load_signature_bank",
]
