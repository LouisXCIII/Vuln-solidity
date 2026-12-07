# Smoke: VocabUpdater BAT + VOCAB_V9_FROZEN=1 -> token la gap 25 lan van <unk>, file vocab khong doi md5.
import sys, os, hashlib, logging
D = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/tok_v9'); sys.path.insert(1, D + '/../dev_slicefix')   # VocabUpdater_v2 tu dev_slicefix
logging.disable(logging.CRITICAL)
import tokenizer as tk
v = D + '/frozen_test_vocab.json'; m0 = hashlib.md5(open(v, 'rb').read()).hexdigest()
t = tk.SolidityTokenizer(tk.Config(vocab_file=v, max_length=10**6, use_vocab_updater=True, vocab_backup_on_update=False))
print('updater', t.use_vocab_updater, 'readonly', getattr(t, 'vocab_readonly', False))
ids = [t.encode_tokens(['zzNeverSeenToken'], add_special_tokens=False)[0] for _ in range(25)]
t.finalize()
print('ids', set(ids), 'md5 unchanged', m0 == hashlib.md5(open(v, 'rb').read()).hexdigest())
