import math
from pathlib import Path
import sys
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cloud_train"))

from train_cloud_v9 import CL10, best_thresholds, metrics


class CloudMetricsEvalMaskTests(unittest.TestCase):
    @staticmethod
    def arrays(rows):
        return (
            np.zeros((rows, len(CL10)), dtype=np.float32),
            np.zeros((rows, len(CL10)), dtype=np.float32),
            np.zeros((rows, len(CL10)), dtype=np.int8),
        )

    def test_threshold_ignores_masked_cells(self):
        prob, y, ev = self.arrays(13)
        prob[:3, 0] = [0.8, 0.6, 0.4]
        y[:3, 0] = [1, 1, 0]
        ev[:3, 0] = 1
        prob[3:, 0] = 0.7
        threshold = best_thresholds(prob, y, ev)[0]
        self.assertAlmostEqual(0.6, threshold, places=6)

    def test_metrics_ignore_masked_false_positive(self):
        prob, y, ev = self.arrays(3)
        prob[:, 0] = [0.8, 0.2, 0.99]
        y[:, 0] = [1, 0, 0]
        ev[:, 0] = [1, 1, 0]
        result = metrics(prob, y, np.full(len(CL10), 0.5), ev)[CL10[0]]
        self.assertEqual(1, result["tp"])
        self.assertEqual(1, result["tn"])
        self.assertEqual(0, result["fp"])
        self.assertEqual(0, result["fn"])
        self.assertEqual(2, result["support_labeled"])
        self.assertEqual(2, result["tp"] + result["fp"] + result["fn"] + result["tn"])

    def test_changes_outside_eval_mask_do_not_change_results(self):
        prob, y, ev = self.arrays(4)
        prob[:2, 0] = [0.8, 0.2]
        y[:2, 0] = [1, 0]
        ev[:2, 0] = 1
        th1 = best_thresholds(prob, y, ev)
        result1 = metrics(prob, y, th1, ev)

        prob2 = prob.copy(); y2 = y.copy()
        prob2[2:, :] = 0.999
        y2[2:, :] = 1
        th2 = best_thresholds(prob2, y2, ev)
        result2 = metrics(prob2, y2, th2, ev)
        np.testing.assert_allclose(th1, th2)
        self.assertEqual(result1[CL10[0]], result2[CL10[0]])
        self.assertEqual(result1["macro_f1_9"], result2["macro_f1_9"])
        self.assertEqual(result1["macro_ap_9"], result2["macro_ap_9"])

    def test_one_outcome_classes_keep_default_threshold(self):
        prob, y, ev = self.arrays(4)
        prob[:2, 0] = [0.9, 0.1]
        y[:2, 0] = [0, 0]
        ev[:2, 0] = 1
        prob[2:, 1] = [0.9, 0.4]
        y[2:, 1] = [1, 1]
        ev[2:, 1] = 1
        thresholds = best_thresholds(prob, y, ev)
        self.assertEqual(0.5, thresholds[0])
        self.assertEqual(0.5, thresholds[1])
        result = metrics(prob, y, thresholds, ev)
        self.assertTrue(math.isnan(result[CL10[0]]["ap"]))
        self.assertTrue(math.isnan(result[CL10[1]]["ap"]))
        self.assertEqual(1, result[CL10[0]]["fp"])
        self.assertEqual(1, result[CL10[0]]["tn"])
        self.assertEqual(1, result[CL10[1]]["tp"])
        self.assertEqual(1, result[CL10[1]]["fn"])

    def test_class_without_eval_cells_does_not_enter_macro(self):
        prob, y, ev = self.arrays(2)
        result = metrics(prob, y, np.full(len(CL10), 0.5), ev)
        self.assertTrue(math.isnan(result["macro_f1_9"]))
        self.assertEqual(0, result[CL10[0]]["support_labeled"])
        self.assertEqual(0, result[CL10[0]]["tp"] + result[CL10[0]]["fp"] + result[CL10[0]]["fn"] + result[CL10[0]]["tn"])

    def test_invalid_shapes_and_mask_values_fail(self):
        prob, y, ev = self.arrays(2)
        with self.assertRaises(ValueError):
            best_thresholds(prob, y[:, :9], ev)
        ev[0, 0] = 2
        with self.assertRaises(ValueError):
            metrics(prob, y, np.full(len(CL10), 0.5), ev)


if __name__ == "__main__":
    unittest.main()
