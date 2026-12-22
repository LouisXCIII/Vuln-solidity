import json
from pathlib import Path
import tempfile
import unittest

from learned_signature_v1.matcher import facts_for_record, resolve_record
from learned_signature_v1.registry_builder import build_registry
from learned_signature_v1.schema import ProtectedRegistry, SignatureBank, load_signature_bank
from learned_signature_v1.trainer import safe_atom, train_bank


class LearnedSignatureV1Tests(unittest.TestCase):
    def make_registry(self, root):
        path = Path(root) / "protected.json"
        path.write_text(json.dumps({
            "version": "protected-registry-v1",
            "registry_id": "unit-test",
            "identities": {
                "content_sha256": ["protected-content"],
                "family": ["protected-family"],
            },
        }), encoding="utf-8")
        return ProtectedRegistry.load(path)

    @staticmethod
    def row(row_id, label, fold, family, features, **extra):
        value = {
            "id": row_id,
            "class_id": "Reentrancy",
            "label": label,
            "fold": fold,
            "split": "train",
            "family": family,
            "features": features,
            "content_sha256": "content-" + row_id,
        }
        value.update(extra)
        return value

    def training_rows(self):
        rows = []
        # Discovery: the mechanism appears in many positive families and one
        # negative. Source/length features must never become signature atoms.
        for fold in (0, 1):
            for i in range(12):
                rows.append(self.row(
                    f"d{fold}p{i}", 1, fold, f"dfam-{fold}-{i}",
                    ["R:REEN_CALL_WRITE", "C:valuecall", "C:len_l", "SOURCE:contest"],
                ))
            for i in range(8):
                feats = ["C:valuecall"] + (["R:REEN_CALL_WRITE"] if i == 0 else [])
                rows.append(self.row(f"d{fold}n{i}", 0, fold, f"dnfam-{fold}-{i}", feats))
        # Calibration: 30/30 matches are positive across 30 families. The
        # Wilson lower bound is high enough for target_lcb=0.8.
        for i in range(30):
            rows.append(self.row(
                f"cpos{i}", 1, 2, f"cfam-{i}",
                ["R:REEN_CALL_WRITE", "C:valuecall"],
            ))
        for i in range(12):
            rows.append(self.row(f"cneg{i}", 0, 2, f"cnfam-{i}", ["C:valuecall"]))
        # Hold data must not affect mining or calibration.
        rows.append(self.row("hold-neg", 0, 3, "hold-family", ["R:REEN_CALL_WRITE", "C:valuecall"]))
        # A protected row is rejected before mining.
        rows.append(self.row(
            "protected", 1, 0, "protected-family", ["R:REEN_CALL_WRITE"],
            content_sha256="protected-content",
        ))
        return rows

    def train(self, registry):
        return train_bank(
            self.training_rows(),
            source_sha256="a" * 64,
            registry=registry,
            discovery_folds=(0, 1),
            calibration_fold=2,
            min_discovery_pos=8,
            min_calibration_support=20,
            min_calibration_families=10,
            target_lcb=0.8,
            max_conjunction=2,
        )

    def test_feature_policy_rejects_shortcut_atoms(self):
        self.assertTrue(safe_atom("R:REEN_CALL_WRITE", "Reentrancy"))
        self.assertTrue(safe_atom("C:pre08", "IntegerOU"))
        self.assertFalse(safe_atom("C:pre08", "Reentrancy"))
        self.assertFalse(safe_atom("C:len_l", "Reentrancy"))
        self.assertFalse(safe_atom("S:_covered", "Reentrancy"))
        self.assertFalse(safe_atom("SOURCE:contest", "Reentrancy"))
        self.assertFalse(safe_atom("rawOwnerName", "AccessControl"))

    def test_training_is_train_only_protected_aware_and_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            bank1, report1 = self.train(registry)
            bank2, report2 = self.train(registry)
        self.assertEqual(bank1.to_dict(), bank2.to_dict())
        self.assertEqual(report1, report2)
        self.assertEqual(1, report1["protected_rows_rejected"])
        self.assertGreaterEqual(len(bank1.signatures), 1)
        for signature in bank1.signatures:
            self.assertLess(signature.emitted_confidence, 0.95)
            self.assertFalse(any(atom.startswith(("C:len_", "SOURCE:")) for atom in signature.all_atoms))

    def test_bank_hash_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            bank, _ = self.train(registry)
            path = Path(tmp) / "bank.json"
            data = bank.to_dict()
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(bank.bank_hash, load_signature_bank(path).bank_hash)
            data["parameters"]["target_lcb"] = 0.51
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_signature_bank(path)

    def test_match_emits_only_training_weak_fact(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            bank, _ = self.train(registry)
            record = {
                "id": "target-1",
                "split": "unlabeled",
                "family": "new-family",
                "content_sha256": "new-content",
                "features": ["R:REEN_CALL_WRITE", "C:valuecall"],
                "ls": 10,
                "le": 20,
            }
            facts = facts_for_record(record, bank, registry)
            self.assertTrue(facts)
            self.assertTrue(all(not fact["eval_allowed"] for fact in facts))
            self.assertTrue(all(not fact["analysis_complete"] for fact in facts))
            self.assertTrue(all(fact["confidence"] < 0.95 for fact in facts))
            self.assertTrue(all(fact["vote"] == "POSITIVE" and fact["provenance"] == "learned_signature" for fact in facts))
            resolved = resolve_record(record, bank, registry)
            self.assertEqual(len(facts), len(resolved["facts"]))

    def test_match_abstains_on_protected_and_evaluation_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            bank, _ = self.train(registry)
            base = {
                "id": "target",
                "family": "new-family",
                "content_sha256": "new-content",
                "features": ["R:REEN_CALL_WRITE", "C:valuecall"],
            }
            self.assertFalse(facts_for_record(dict(base, split="test"), bank, registry))
            self.assertFalse(facts_for_record(dict(base, split="sealed"), bank, registry))
            self.assertFalse(facts_for_record(dict(base, split="unlabeled", family="protected-family"), bank, registry))

    def test_match_fails_closed_on_split_variants_hash_case_and_missing_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            bank, _ = self.train(registry)
            base = {"id": "t", "family": "new-family", "content_sha256": "new-content",
                    "features": ["R:REEN_CALL_WRITE", "C:valuecall"]}
            self.assertTrue(facts_for_record(dict(base, split="unlabeled"), bank, registry))
            for split in ("holdout", "TEST ", " Val", "sealed_test_v2", "eval_agent_gold", "cgt_holdout"):
                self.assertFalse(facts_for_record(dict(base, split=split), bank, registry), split)
            self.assertFalse(facts_for_record(dict(base, split="unlabeled", content_sha256=" PROTECTED-CONTENT "), bank, registry))
            no_id = {k: v for k, v in base.items() if k != "content_sha256"}
            self.assertFalse(facts_for_record(dict(no_id, split="unlabeled"), bank, registry))

    def test_trainer_rejects_fold_leaks_and_counts_tp_families(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = self.make_registry(tmp)
            rows = self.training_rows()
            rows.append(self.row("leak", 1, 2, "dfam-0-0", ["R:REEN_CALL_WRITE"]))   # family dfam-0-0 is in fold 0
            with self.assertRaises(ValueError):
                train_bank(rows, source_sha256="a" * 64, registry=registry)
            rows = self.training_rows()
            rows.append(dict(rows[0]))   # duplicate (id, class)
            with self.assertRaises(ValueError):
                train_bank(rows, source_sha256="a" * 64, registry=registry)
            # calibration fires on many families but only 3 of them are TPs -> the family gate must reject
            rows = [r for r in self.training_rows() if r["fold"] != 2]
            for i in range(30):
                rows.append(self.row(f"c{i}", 1 if i < 30 else 0, 2, f"cf-{i % 3}", ["R:REEN_CALL_WRITE", "C:valuecall"]))
            for i in range(20):
                rows.append(self.row(f"cn{i}", 0, 2, f"cnf-{i}", ["C:valuecall"]))
            bank, report = train_bank(rows, source_sha256="a" * 64, registry=registry, min_calibration_support=20,
                                      min_calibration_families=10, target_lcb=0.8)
            self.assertFalse([s for s in bank.signatures if "R:REEN_CALL_WRITE" in s.all_atoms])
            self.assertIn("hold_eval", report["classes"]["Reentrancy"])

    def test_forbidden_atoms_are_case_insensitive(self):
        self.assertFalse(safe_atom("C:LEN_L", "Reentrancy"))
        self.assertFalse(safe_atom("C:NoPragma", "Reentrancy"))

    def test_registry_builder_unions_and_hashes_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first.jsonl"
            second = Path(tmp) / "second.json"
            first.write_text(
                json.dumps({"content_sha256": "a", "family": "fam-a"}) + "\n" +
                json.dumps({"content_sha256": "b", "family": "fam-a"}) + "\n",
                encoding="utf-8",
            )
            second.write_text(json.dumps({
                "identities": {
                    "function_exact_hash": ["fn-1"],
                    "family": ["fam-b"],
                }
            }), encoding="utf-8")
            data = build_registry("combined", [second, first])
            out = Path(tmp) / "registry.json"
            out.write_text(json.dumps(data), encoding="utf-8")
            registry = ProtectedRegistry.load(out)
        self.assertEqual(frozenset({"a", "b"}), registry.identities["content_sha256"])
        self.assertEqual(frozenset({"fam-a", "fam-b"}), registry.identities["family"])
        self.assertEqual(frozenset({"fn-1"}), registry.identities["function_exact_hash"])
        self.assertEqual(2, len(data["sources"]))

    def test_registry_fails_closed_when_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.write_text(json.dumps({
                "version": "protected-registry-v1",
                "registry_id": "empty",
                "identities": {},
            }), encoding="utf-8")
            with self.assertRaises(ValueError):
                ProtectedRegistry.load(path)


if __name__ == "__main__":
    unittest.main()
