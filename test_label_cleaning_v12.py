import unittest

from label_cleaning_v12 import CL, clean_row


class LabelCleaningV12Tests(unittest.TestCase):
    @staticmethod
    def row(**updates):
        row = {
            "y": [0] * 10,
            "w": [0.0] * 10,
            "y_weak": [0] * 10,
            "w_weak": [0.0] * 10,
            "prov": {},
            "pragma_era": "0.7",
        }
        row.update(updates)
        return row

    def test_explicit_negative_keeps_identity_multiplier(self):
        row = self.row()
        row["w"][3] = 0.7
        cy, tierw, flags = clean_row(row)
        self.assertEqual([0] * 10, cy)
        self.assertEqual(1.0, tierw[3])
        self.assertEqual(0.7, row["w"][3] * tierw[3])
        self.assertEqual(0.0, tierw[4])
        self.assertEqual([], flags)

    def test_integerou_era_categories_are_not_compared_lexically(self):
        zeroed_eras = {"0.8", ">0.8"}
        all_eras = ["<0.4", "0.4", "0.5", "0.6", "0.7", "0.8", ">0.8", "none", "other", ""]
        for era in all_eras:
            with self.subTest(era=era):
                row = self.row(pragma_era=era)
                row["y"][0] = 1
                row["w"][0] = 1.0
                row["prov"] = {CL[0]: ["definition:test"]}
                cy, tierw, flags = clean_row(row)
                if era in zeroed_eras:
                    self.assertEqual(0, cy[0])
                    self.assertEqual(0.0, tierw[0])
                    self.assertIn("IntegerOU_safemath_zeroed", flags)
                else:
                    self.assertEqual(1, cy[0])
                    self.assertEqual(0.5, tierw[0])
                    self.assertNotIn("IntegerOU_safemath_zeroed", flags)

    def test_trusted_integerou_positive_is_not_zeroed(self):
        for era in ("0.8", ">0.8"):
            with self.subTest(era=era):
                row = self.row(pragma_era=era)
                row["y"][0] = 1
                row["w"][0] = 1.0
                row["prov"] = {CL[0]: ["gold:test"]}
                cy, tierw, flags = clean_row(row)
                self.assertEqual(1, cy[0])
                self.assertEqual(1.0, tierw[0])
                self.assertNotIn("IntegerOU_safemath_zeroed", flags)

    def test_existing_source_tiers_remain_stable(self):
        cases = [
            ("gold:test", 1.0),
            ("consensus:test", 0.9),
            ("definition:test", 0.5),
            ("synthetic:test", 0.25),
        ]
        for provenance, expected in cases:
            with self.subTest(provenance=provenance):
                row = self.row()
                row["y"][1] = 1
                row["w"][1] = 1.0
                row["prov"] = {CL[1]: [provenance]}
                _, tierw, _ = clean_row(row)
                self.assertEqual(expected, tierw[1])

        row = self.row()
        row["y"][1] = 1
        row["w"][1] = 1.0
        _, tierw, _ = clean_row(row)
        self.assertEqual(0.3, tierw[1])

    def test_weak_source_in_confident_column_is_demoted(self):
        row = self.row()
        row["y"][2] = 1
        row["w"][2] = 1.0
        row["prov"] = {CL[2]: ["def_weak:test"]}
        _, tierw, flags = clean_row(row)
        self.assertEqual(0.35, tierw[2])
        self.assertIn("Reentrancy_weak_in_confident_demoted", flags)


if __name__ == "__main__":
    unittest.main()
