# Nap tokenizer cua dev_slicefix o che do CHI DOC (khong VocabUpdater, khong ghi vocab).
import sys, os, logging
SP='/tmp/claude-1000/-home-deployer-Desktop-projectAI/96ac4e87-e2a1-4056-af30-4ff72f0d6643/scratchpad'
sys.path.insert(0, os.environ.get('TOKDIR', SP + '/dev_slicefix'))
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
