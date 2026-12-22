from pathlib import Path
import sys
import unittest

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parent / "cloud_train"))
from train_cloud_v9 import CL10, best_thresholds, metrics, select_ap, targets_weights


class EpochSelectionTests(unittest.TestCase):
    def setUp(self):
        rng = np.random.default_rng(0)
        self.t = np.zeros((2000, 10), np.float32); self.t[:200] = 1
        self.w = np.ones_like(self.t)
        self.ev = np.zeros((2000, 10), np.int8); self.ev[:12] = 1            # flags on 12 positives, no negative (release_weak_v1 val)
        self.good = np.where(self.t == 1, 0.45, 0.05) + rng.normal(0, 0.02, self.t.shape)
        self.all_vulnerable = 0.9 + rng.normal(0, 0.01, self.t.shape)

    def old(self, p):
        return metrics(p, self.t, best_thresholds(p, self.t, self.ev), self.ev)["macro_f1_9"]

    def test_new_score_prefers_the_model_that_separates(self):
        self.assertGreater(self.old(self.all_vulnerable), self.old(self.good))          # the defect
        self.assertGreater(select_ap(self.good, self.t, self.w)["score"], 0.99)
        self.assertLess(select_ap(self.all_vulnerable, self.t, self.w)["score"], 0.2)

    def test_eval_flags_on_positives_only_qualify_no_class(self):
        r = select_ap(self.good, self.t, self.ev.astype(np.float32))
        self.assertEqual(r["unused"], CL10); self.assertTrue(np.isnan(r["score"]))
        self.ev[200:215, :3] = 1                                                         # flagged negatives for three classes
        r = select_ap(self.good, self.t, self.ev.astype(np.float32))
        self.assertEqual(r["unused"], CL10[3:]); self.assertGreater(r["score"], 0.99)

    def test_one_sided_and_tiny_classes_are_not_used(self):
        self.w[200:, 0] = 0                                                              # positives only
        self.w[15:200, 1] = 0                                                            # 15 positives
        r = select_ap(self.good, self.t, self.w, 20)
        self.assertEqual(r["unused"], CL10[:2]); self.assertEqual(r["per_class"][CL10[1]]["pos"], 15)
        self.assertTrue(np.isfinite(r["score"]))
        self.assertTrue(np.isnan(select_ap(self.good, self.t, np.zeros_like(self.w))["score"]))

    def test_zero_weight_cells_do_not_matter(self):
        self.w[500:900] = 0; p = self.good.copy(); a = select_ap(p, self.t, self.w)
        p[500:900] = 1.0
        self.assertEqual(a, select_ap(p, self.t, self.w))

    def test_targets_follow_the_loss(self):
        y, w, yw, ww = (torch.tensor([v]) for v in ([1., 0., 0.], [0.5, 0.8, 0.], [0., 1., 1.], [0.9, 0.9, 0.6]))
        t, om = targets_weights(y, w, yw, ww, 0.3)
        self.assertEqual(t.tolist(), [[1., 0., 1.]]); np.testing.assert_allclose(om.numpy(), [[0.5, 0.8, 0.18]], rtol=1e-6)


if __name__ == "__main__":
    unittest.main()
