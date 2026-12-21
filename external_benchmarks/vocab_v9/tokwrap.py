# Nap tokenizer cua dev_slicefix o che do CHI DOC (khong VocabUpdater, khong ghi vocab).
import sys, os, logging
SP=os.environ.get('SCRATCH', '/tmp/scratchpad')
from pathlib import Path
ROOT = str(Path(__file__).resolve().parents[2])   # dataset dir (has tokenizer.py)
_dev = SP + '/dev_slicefix'
sys.path.insert(0, os.environ.get('TOKDIR', _dev if os.access(_dev, os.R_OK) else ROOT))
logging.disable(logging.CRITICAL)
import tokenizer as tk
def make(vocab=SP + '/vocab_agent/fixv3b_vocab_copy.json', canon=True):
    cfg = tk.Config(vocab_file=vocab, max_length=10**9, use_vocab_updater=False, enable_identifier_canonicalization=canon)
    return tk.SolidityTokenizer(cfg)
def stages(t, code):
    pre = t.preprocessor.preprocess(code)
    raw = t.primary_tokenizer.tokenize(pre)
    can = t._canonicalize_identifiers(raw) if t.config.enable_identifier_canonicalization else raw
    pairs = [(r, c, t.normalize_token(c)) for r, c in zip(raw, can) if r.strip()]
    return pairs
