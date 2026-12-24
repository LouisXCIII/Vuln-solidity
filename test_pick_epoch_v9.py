from pathlib import Path
from types import SimpleNamespace
from unittest import mock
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
import pick_epoch_v9 as P
import train_cloud_v9 as T

N = 48


def row(i, y, ev):
    ids = [2, 29, 100 + i, 101, 4531, 200 + 50 * y, 30, 102, 4531, 3]
    return dict(indices=ids, token_lines=[0, 1, 1, 1, 1, 2, 2, 2, 2, 0], edges=[[1, 2, "data"]], line_order=[1, 2], slice_lines=[1, 2],
                group_id="g%d" % i, y=[y] * 10, eval=ev, w=[1.0] * 10, y_weak=[0] * 10, w_weak=[0.0] * 10)


def write(path, classes, n=24):
    with gzip.open(path, "wt") as f:
        f.writelines(json.dumps(row(i, i % 2, [int(c < classes) for c in range(10)])) + "\n" for i in range(n))
    return str(path)


def quiet(f, *a):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        r = f(*a)
    return r, out.getvalue()


class KeepEpochsTests(unittest.TestCase):
    """The real training loop on toy rows, on the CPU."""

    @classmethod
    def setUpClass(cls):
        torch.set_num_threads(2)
        cls.tmp = tempfile.TemporaryDirectory(); cls.d = Path(cls.tmp.name)
        cls.val2, cls.val3 = write(cls.d / "val2.jsonl.gz", 2), write(cls.d / "val3.jsonl.gz", 3)
        cls.run2 = cls.train("run2", cls.val2, True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def train(cls, name, val, keep):
        out = str(cls.d / name)
        args = SimpleNamespace(out=out, max_len=N, batch_size=8, workers=0, lr=3e-3, epochs=3, weak_lambda=0.3, loss="bce", focal_gamma=2.0,
                               class_balanced=False, compile=False, log_every=100, select="eval-ap", select_min_cells=10, select_min_classes=3,
                               patience=1, keep_epochs=keep)
        data = T.V9Data(val, N), T.V9Data(val, N), None
        to = torch.nn.Module.to                                       # the trainer always asks for 'cuda'
        cpu = lambda self, *a, **k: self if a == ("cuda",) else to(self, *a, **k)
        tensor_to = torch.Tensor.to
        cpu_t = lambda self, *a, **k: self if a == ("cuda",) else tensor_to(self, *a, **k)
        zeros = torch.zeros
        cpu_z = lambda *a, **k: zeros(*a, **{x: v for x, v in k.items() if x != "device"})
        with mock.patch.object(torch.nn.Module, "to", cpu), mock.patch.object(torch.Tensor, "to", cpu_t), mock.patch.object(T.torch, "zeros", cpu_z):
            quiet(T.train_seed, args, 0, data)
        return out

    def test_without_the_flag_two_classes_still_stop_the_run(self):
        with self.assertRaisesRegex(RuntimeError, "2 classes have"):
            self.train("stop", self.val2, False)
        self.assertFalse((self.d / "stop" / "epochs").exists())

    def test_every_epoch_is_kept_and_none_is_chosen_on_two_classes(self):
        self.assertEqual([e for e, _ in P.find_epochs(self.run2)[0]], [0, 1, 2])          # patience 1 does not cut the run
        self.assertFalse((Path(self.run2) / "best_graph_seed0.pt").exists())

    def test_same_choice_as_a_trainer_that_had_the_cells_from_the_start(self):
        direct = self.train("run3", self.val3, True)
        quiet(P.main, ["--run", self.run2, "--val", self.val3, "--out", str(self.d / "picked"), "--device", "cpu"])
        a = torch.load(self.d / "picked" / "best_graph_seed0.pt", weights_only=False)
        b = torch.load(Path(direct) / "best_graph_seed0.pt", weights_only=False)
        self.assertEqual(a["epoch"], b["epoch"]); self.assertAlmostEqual(a["select_score"], b["select_score"], places=5)
        np.testing.assert_allclose(a["thresholds"], b["thresholds"], rtol=1e-4)
        for k, v in b["state_dict"].items():
            torch.testing.assert_close(a["state_dict"][k], v)

    def test_the_best_epoch_wins_and_a_tie_keeps_the_earlier(self):
        def fake(path, val, args):
            ep = int(path[-5:-3]); y = np.tile([[0.0], [1.0]], (12, 10)); ev = np.ones((24, 10), np.int8)
            p = np.where(y == 1, 0.9, 0.1) if ep >= 1 else np.full(y.shape, 0.5)
            return dict(epoch=ep), p, y, ev, T.select_ap(p, y, ev.astype("float32"), args.select_min_cells)
        with mock.patch.object(P, "score_epoch", fake):
            quiet(P.main, ["--run", self.run2, "--val", self.val3, "--out", str(self.d / "tie"), "--device", "cpu"])
        self.assertEqual(json.loads((self.d / "tie" / "PICK_EPOCH.json").read_text())["seeds"]["0"]["epoch"], 1)

    def test_refusals(self):
        for extra, text in ((["--val", self.val2, "--out", str(self.d / "x")], "2 classes have"),
                            (["--val", str(self.d / "sealed_val.jsonl.gz"), "--out", str(self.d / "x")], "protected"),
                            (["--val", self.val3, "--out", str(self.d / "full")], "already holds")):
            (self.d / "full").mkdir(exist_ok=True); (self.d / "full" / "best_graph_seed0.pt").touch()
            with self.assertRaisesRegex(SystemExit, text):
                quiet(P.main, ["--run", self.run2, "--device", "cpu"] + extra)

    def test_keep_epochs_needs_no_test(self):
        with mock.patch.object(sys, "argv", ["t", "--data", "d", "--out", "o", "--keep-epochs"]), contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                T.main()
        self.assertIn("needs --no-test", err.getvalue())


if __name__ == "__main__":
    unittest.main()
