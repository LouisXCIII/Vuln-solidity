"""Load the project's own tokenizer.py UNCHANGED, with the v11 / GD4 recipe flags and the frozen vocab_v9 (read-only).
Works in two places:
  * on the project machine: this folder is <dataset>/vocab_v10/, tokenizer.py is <dataset>/tokenizer.py,
    vocab is <dataset>/external_benchmarks/vocab_v9/vocab_v9.json (real torch / nltk are used);
  * in a sandbox: ./src/tokenizer.py + ./src/vocab_v9.json, with ./stubs for torch / nltk / tqdm if they are not installed."""
import os, sys, logging, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
FLAGS = dict(PIPELINE_FIX_V3='1', PIPELINE_FIX_V3_PARSEONLY='1', PIPELINE_SLICE_TRIM='1', PIPELINE_INTERPROC_BUDGET='160',
             TOKENIZER_KEEP_OPS='1', TOKENIZER_KEEP_UNITS='1', TOKENIZER_V9_SPLIT_PUNCT='1', TOKENIZER_V9_RESERVED_EXT='1',
             TOKENIZER_V9_NUM_BUCKETS='0', TOKENIZER_V9_PRESERVED_CANON='0', TOKENIZER_V9_SEMANTIC_IDS='0', TOKENIZER_V9_MARKERS='0',
             VOCAB_V9_FROZEN='1', PYTHONHASHSEED='0')
os.environ.update(FLAGS)
if os.path.exists(os.path.join(HERE, 'src', 'tokenizer.py')):
    TOKDIR, VOCAB_V9 = os.path.join(HERE, 'src'), os.path.join(HERE, 'src', 'vocab_v9.json')
else:
    TOKDIR = os.path.dirname(HERE)
    VOCAB_V9 = os.path.join(TOKDIR, 'external_benchmarks', 'vocab_v9', 'vocab_v9.json')
missing = [m for m in ('torch', 'nltk', 'tqdm') if importlib.util.find_spec(m) is None]
if missing and os.path.isdir(os.path.join(HERE, 'stubs')):
    sys.path.insert(0, os.path.join(HERE, 'stubs'))
sys.path.insert(0, TOKDIR)
logging.disable(logging.WARNING)
import tokenizer as TK


def make(canon=True):
    t = TK.SolidityTokenizer(TK.Config(vocab_file=VOCAB_V9, max_length=10 ** 9, use_vocab_updater=False,
                                       enable_identifier_canonicalization=canon))
    t.vocab_readonly = True
    return t
