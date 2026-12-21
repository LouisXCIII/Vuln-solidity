import unittest

from training_targets_v11 import trainset_unit_targets


CI = {"UncheckedCall": 0, "UnusedReturn": 1, "Reentrancy": 2}
ANY = 3


class TrainingTargetsV11Tests(unittest.TestCase):
    def test_positive_uses_label_weight_for_class_and_any(self):
        targets = trainset_unit_targets(
            [{"cls": "Reentrancy", "label": "POS", "role": "pos", "weight": 0.4}],
            CI, ANY,
        )
        self.assertEqual([(2, 1.0, 0.4), (3, 1.0, 0.4)], targets)

    def test_separates_unchecked_call_by_default(self):
        labels = [{"cls": "UncheckedCall", "label": "POS", "weight": 1.0}]
        self.assertIn((0, 1.0, 1.0), trainset_unit_targets(labels, CI, ANY))
        merged = trainset_unit_targets(labels, CI, ANY, separate_unchecked_call=False)
        self.assertIn((1, 1.0, 1.0), merged)
        self.assertNotIn((0, 1.0, 1.0), merged)

    def test_negative_only_supervises_its_class(self):
        targets = trainset_unit_targets(
            [{"cls": "UnusedReturn", "label": "NEG", "weight": 0.8}], CI, ANY
        )
        self.assertEqual([(1, 0.0, 0.8)], targets)

    def test_hard_negative_supervises_every_head(self):
        targets = trainset_unit_targets(
            [{"cls": "OtherLogic", "label": "HARDNEG", "weight": 0.5}], CI, ANY
        )
        self.assertEqual([(0, 0.0, 0.5), (1, 0.0, 0.5),
                          (2, 0.0, 0.5), (3, 0.0, 0.5)], targets)

    def test_duplicate_cells_use_strongest_weight(self):
        targets = trainset_unit_targets(
            [
                {"cls": "Reentrancy", "label": "POS", "weight": 0.4},
                {"cls": "Reentrancy", "label": "POS", "weight": 0.8},
            ],
            CI, ANY,
        )
        self.assertEqual([(2, 1.0, 0.8), (3, 1.0, 0.8)], targets)

    def test_legacy_weight_mode_forces_one(self):
        targets = trainset_unit_targets(
            [{"cls": "Reentrancy", "label": "POS", "weight": 0.2}],
            CI, ANY, use_label_weights=False,
        )
        self.assertEqual([(2, 1.0, 1.0), (3, 1.0, 1.0)], targets)


if __name__ == "__main__":
    unittest.main()
