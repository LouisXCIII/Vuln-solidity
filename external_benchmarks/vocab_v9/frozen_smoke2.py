# T003 MINOR: FROZEN=1 -> update_vocab()/save_vocab()/finalize() khong doi md5 vocab.
import sys, os, hashlib, logging
D = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/tok_v9'); sys.path.insert(1, D + '/../dev_slicefix'); logging.disable(logging.CRITICAL)
import tokenizer as tk
v = D + '/frozen_test_vocab.json'; m0 = hashlib.md5(open(v, 'rb').read()).hexdigest()
t = tk.SolidityTokenizer(tk.Config(vocab_file=v, max_length=10**6, use_vocab_updater=True, vocab_backup_on_update=False))
for _ in range(25): t.encode_tokens(['zzNeverSeen'], add_special_tokens=False)
t.update_vocab(); t.save_vocab(); t.finalize()
print('md5 unchanged', m0 == hashlib.md5(open(v, 'rb').read()).hexdigest())
