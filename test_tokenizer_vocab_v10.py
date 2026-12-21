import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
V10_DIR = ROOT / "vocab_v10"
VOCAB_V9 = ROOT / "external_benchmarks" / "vocab_v9" / "vocab_v9.json"

# tokenizer.py reads these at import time.
os.environ.update({
    "PIPELINE_FIX_V3": "1",
    "PIPELINE_FIX_V4": "1",
    "TOKENIZER_KEEP_OPS": "1",
    "TOKENIZER_KEEP_UNITS": "1",
    "TOKENIZER_V9_SPLIT_PUNCT": "1",
    "TOKENIZER_V9_RESERVED_EXT": "1",
    "TOKENIZER_V9_NUM_BUCKETS": "0",
    "TOKENIZER_V9_PRESERVED_CANON": "0",
    "TOKENIZER_V9_SEMANTIC_IDS": "0",
    "TOKENIZER_V9_MARKERS": "0",
    "VOCAB_V9_FROZEN": "1",
    "V10_LITERALS": "1",
    "V10_ROLES": "1",
    "V10_NAMECLASS": "1",
    "V10_KEEPNAMES": "0",
})
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(V10_DIR))

import tokenizer as base_tokenizer
import tokenizer_v10_1 as v10
from VocabUpdater_v2 import VocabUpdater


class BaseTokenizerCorrectnessTests(unittest.TestCase):
    def make_tokenizer(self, max_length=104, canonical=True):
        tok = base_tokenizer.SolidityTokenizer(base_tokenizer.Config(
            vocab_file=str(VOCAB_V9),
            max_length=max_length,
            use_vocab_updater=False,
            enable_identifier_canonicalization=canonical,
        ))
        tok.vocab_readonly = True
        return tok

    @staticmethod
    def long_contract(statements=80):
        body = "\n".join("uint value%d = %d;" % (i, i + 2) for i in range(statements))
        return "pragma solidity ^0.8.20; contract C { function f() external {\n%s\n} }" % body

    def test_cache_key_includes_max_length_and_returns_lists(self):
        tok = self.make_tokenizer()
        code = self.long_contract(statements=10)
        short = tok.tokenize(code, max_length=12)
        long = tok.tokenize(code, max_length=40)
        short_again = tok.tokenize(code, max_length=12)
        self.assertEqual(12, len(short))
        self.assertEqual(40, len(long))
        self.assertEqual(short, short_again)
        self.assertIsInstance(short_again, list)
        self.assertGreaterEqual(tok.get_cache_stats()["cache_hits"], 1)

    @unittest.skipUnless(os.environ.get("TOKENIZER_CAP_V2") == "1", "length cap is opt-in (TOKENIZER_CAP_V2=1)")
    def test_max_length_includes_special_tokens_on_both_paths(self):
        tok = self.make_tokenizer(max_length=104)
        code = self.long_contract()
        direct = tok.encode(code)
        split = tok.encode_tokens(tok.tokenize(code))
        self.assertEqual(104, len(direct))
        self.assertEqual(104, len(split))
        self.assertEqual(tok.vocab["<sos>"], direct[0])
        self.assertEqual(tok.vocab["<eos>"], direct[-1])
        self.assertEqual(direct, split)

    def test_comment_removal_is_string_aware(self):
        tok = self.make_tokenizer(canonical=False)
        code = '''contract C {
 string constant URL = "https://host/x/*not-comment*/";
 // uint removed = 9;
 uint afterComment = 8;
}'''
        tokens = tok.tokenize(code, max_length=1000)
        self.assertIn("<STR>", tokens)
        self.assertIn("afterComment", tokens)
        self.assertNotIn("removed", tokens)
        self.assertEqual(1, tokens.count("<NUM>"))

    def test_identifier_rename_invariance(self):
        tok = self.make_tokenizer()
        left = "function f(uint amount) external returns(uint) { uint fee = amount / 10; return fee; }"
        right = "function f(uint quantity) external returns(uint) { uint charge = quantity / 10; return charge; }"
        self.assertEqual(tok.encode(left), tok.encode(right))

    def test_coverage_counts_unknown_ids_after_encoding(self):
        tok = self.make_tokenizer(canonical=False)
        result = tok.analyze_coverage(["contract C { uint neverSeenIdentifierXYZ; }"])
        self.assertGreater(result["unk_tokens"], 0)
        self.assertGreater(result["unknown_token_types"], 0)


class V10CorrectnessTests(unittest.TestCase):
    SOURCE = """pragma solidity ^0.8.20;
contract Vault {
 uint256 public lastDepositBlock;
 function set(uint256 amount) external { uint256 localValue = amount * 1e18; lastDepositBlock = block.number; }
}
"""

    def test_line_numbers_are_sorted_and_deduplicated(self):
        enc = v10.V10Encoder(self.SOURCE)
        unsorted_duplicate = enc.encode_lines([4, 2, 4])
        canonical = enc.encode_lines([2, 4])
        self.assertEqual(canonical, unsorted_duplicate)

    def test_invalid_line_numbers_are_rejected(self):
        enc = v10.V10Encoder(self.SOURCE)
        for lines in ([0], [-1], [99], [True], [1.5], ["2"]):
            with self.subTest(lines=lines):
                with self.assertRaises(ValueError):
                    enc.encode_lines(lines)
        with self.assertRaises(ValueError):
            enc.encode_text_span(4, 2)

    def test_channels_align_and_fit_embedding_ranges(self):
        encoded = v10.V10Encoder(self.SOURCE).encode(range(1, 6))
        n = len(encoded["ids"])
        self.assertEqual(n, len(encoded["roles"]))
        self.assertEqual(n, len(encoded["names"]))
        self.assertEqual(n, len(encoded["keep"]))
        self.assertTrue(all(0 <= value < 4616 for value in encoded["ids"]))
        self.assertTrue(all(0 <= value < len(v10.ROLES) for value in encoded["roles"]))
        self.assertTrue(all(0 <= value < len(v10.NAMECLASSES) for value in encoded["names"]))

    def test_scientific_literal_lexing_matches_value(self):
        self.assertEqual(v10.literal_token("1e18"), v10.literal_token("1E18"))
        self.assertEqual(v10.literal_token("1e18"), v10.literal_token("1000000000000000000"))
        self.assertEqual(v10.literal_token("1e18"), v10.literal_token("1_000_000_000_000_000_000"))
        lexed = [token for _, token in v10.lex("uint x = 2.5E-3;")]
        self.assertIn("2.5E-3", lexed)

    def test_written_vocab_metadata_matches_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vocab_v10_1.json"
            v10.write_vocab(path)
            data = json.loads(path.read_text(encoding="utf-8"))
        meta = data["metadata"]
        self.assertEqual(len(data["TOKEN"]), meta["token_count"])
        self.assertEqual(len(data["TOKEN"]), meta["total_tokens"])
        self.assertEqual(len(data["WAITING"]), meta["waiting_count"])
        self.assertEqual(max(data["TOKEN"].values()), meta["max_index"])
        self.assertEqual(meta["max_index"] + 1, meta["v10"]["embedding_rows_needed"])

    @unittest.skipIf(subprocess.run([sys.executable, "-I", "-c", "import pandas"], capture_output=True).returncode != 0,
                     "python -I cannot import pandas in this environment")
    def test_stale_import_order_fails_fast(self):
        script = r'''
import os, sys
root, v10_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, root)
os.environ['PIPELINE_FIX_V3'] = '0'
import tokenizer
sys.path.insert(0, v10_dir)
try:
    import load_tok
except RuntimeError as exc:
    print(exc)
    raise SystemExit(0)
raise SystemExit(3)
'''
        proc = subprocess.run(
            [sys.executable, "-I", "-c", script, str(ROOT), str(V10_DIR)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertIn("incompatible", proc.stdout + proc.stderr)


class VocabUpdaterCorrectnessTests(unittest.TestCase):
    @staticmethod
    def write_seed(path):
        data = {
            "metadata": {
                "token_count": 2,
                "total_tokens": 2,
                "waiting_count": 2,
                "updater_stats": {
                    "tokens_promoted": 5,
                    "waiting_consumed": 5,
                    "update_count": 2,
                    "saves_performed": 2,
                },
            },
            "TOKEN": {"<pad>": 0, "<unk>": 1},
            "WAITING": {"<WAIT_B>": 11, "<WAIT_A>": 10},
        }
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_equal_frequency_promotions_are_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vocab.json"
            self.write_seed(path)
            updater = VocabUpdater(str(path), min_freq=1, auto_save=False, backup_on_update=False)
            updater.track_token("beta")
            updater.track_token("alpha")
            promoted = updater.batch_promote_pending()
        self.assertEqual(10, promoted["alpha"])
        self.assertEqual(11, promoted["beta"])

    def test_atomic_save_preserves_cumulative_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vocab.json"
            self.write_seed(path)
            updater = VocabUpdater(str(path), min_freq=1, auto_save=False, backup_on_update=False)
            updater.track_token("alpha")
            updater.batch_promote_pending(max_promotions=1)
            updater.save()
            updater.save()
            saved = json.loads(path.read_text(encoding="utf-8"))
        stats = saved["metadata"]["updater_stats"]
        self.assertEqual(6, stats["tokens_promoted"])
        self.assertEqual(6, stats["waiting_consumed"])
        self.assertEqual(4, stats["update_count"])
        self.assertEqual(4, stats["saves_performed"])


if __name__ == "__main__":
    unittest.main()
