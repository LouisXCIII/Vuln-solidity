from pathlib import Path
import contextlib
import gzip
import io
import json
import sys
import tempfile
import unittest

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parent / "cloud_train"))
import compare_epochs_v9 as C
import train_cloud_v9 as T

N = 48


class CompareTests(unittest.TestCase):
    def setUp(self):
        rng = np.random.default_rng(0); n = 400
        self.era = np.where(np.arange(n) < 200, "0.4", "0.8"); self.ast = np.full(n, "full")
        self.y = (rng.random(n) < np.where(self.era == "0.4", 0.5, 0.05)).astype(float)
        self.group = np.array(["g%d" % (i // 2) for i in range(n)])
        self.era_only = (self.era == "0.4") + rng.normal(0, 1e-3, n)
        self.good = self.y + rng.normal(0, 0.5, n)

    def run_(self, a, b):
        return C.compare(self.y, a, b, self.era, self.ast, self.group, boot=200)

    def test_a_better_model_is_found_better(self):
        r = self.run_(self.era_only, self.good)
        self.assertGreater(r["ap_diff_ci"][0], 0); self.assertGreater(r["era_ap_diff_ci"][0], 0); self.assertGreater(r["ap_b"], r["metadata_ap"] + 0.1)

    def test_a_model_that_knows_only_the_era_does_not_beat_the_metadata(self):
        r = self.run_(self.era_only, self.era_only)
        self.assertLess(abs(r["ap_a"] - r["metadata_ap"]), 0.08)
        self.assertEqual(r["ap_diff_ci"], [0, 0])
        rates = [self.y[self.era == e].mean() for e in ("0.4", "0.8")]
        self.assertLess(r["era_ap_a"], max(rates) + 0.1); self.assertGreater(r["ap_a"], r["chance"] + 0.1)

    def test_end_to_end_and_refusals(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d); torch.manual_seed(0); cfg = vars(T.graph_cfg(N)); paths = []
            for name, ep in (("a", 2), ("b", 2), ("c", 1)):
                paths.append(str(d / (name + ".pt")))
                torch.save(dict(state_dict=T.GraphBilinearVulnModel(T.graph_cfg(N)).state_dict(), cfg=cfg, epoch=ep, seed=0), paths[-1])
            with gzip.open(d / "val.jsonl.gz", "wt") as f:
                for i in range(40):
                    f.write(json.dumps(dict(indices=[2, 29, 100 + i, 101, 4531, 200, 30, 102, 4531, 3], token_lines=[0, 1, 1, 1, 1, 2, 2, 2, 2, 0],
                                            edges=[[1, 2, "data"]], line_order=[1, 2], slice_lines=[1, 2], group_id="g%d" % i, pragma_era="0.%d" % (4 + i % 4 // 2),
                                            ast_mode="full", y=[i % 2] * 10, eval=[1] + [0] * 9, w=[1.0] * 10, y_weak=[0] * 10, w_weak=[0.0] * 10)) + "\n")
            go = lambda a, b, v="val.jsonl.gz": C.main(["--a", a, "--b", b, "--val", str(d / v), "--out", str(d / "o.json"), "--device", "cpu", "--boot", "20"])
            with contextlib.redirect_stdout(io.StringIO()):
                go(paths[0], paths[1])
            r = json.loads((d / "o.json").read_text())
            self.assertEqual(list(r["classes"]), ["IntegerOU"]); self.assertEqual(len(r["not_judged"]), 9); self.assertEqual(r["classes"]["IntegerOU"]["pos"], 20)
            with self.assertRaisesRegex(SystemExit, "different epochs"):
                go(paths[0], paths[2])
            with self.assertRaisesRegex(SystemExit, "protected"):
                go(paths[0], paths[1], "holdout.jsonl.gz")


if __name__ == "__main__":
    unittest.main()
