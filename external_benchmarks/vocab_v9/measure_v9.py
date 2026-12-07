# Do anh huong cac co V9: chay 1 cau hinh co (env) -> json. Dung: measure_v9.py <fixv3b|pool> <vocab.json> <out.json>
import sys, os, re, json, csv, collections, hashlib, math
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokwrap
csv.field_size_limit(10**9)
SP = tokwrap.SP
mode, vocab_path, out = sys.argv[1:4]
V = json.load(open(vocab_path))['TOKEN']
t = tokwrap.make(vocab=vocab_path)
DS = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks/handlabel_slices_fixv3b'
def read(p):
    b = open(p, 'rb').read()
    try: return b.decode('utf-8')
    except UnicodeDecodeError: return b.decode('latin-1')
def items():
    if mode == 'fixv3b':
        cache = {}
        for r in csv.DictReader(open(DS + '/handlabel_slices.csv')):
            p = DS + '/src/NonVulnerable/' + r['file_name']
            if p not in cache:
                cache.clear(); cache[p] = read(p).split('\n') if os.path.exists(p) else None
            L = cache[p]
            if L is None or not r['slice_lines']: continue
            ln = [int(x) for x in r['slice_lines'].split(',') if x]; a = int(r['anchor_line'] or 0)
            yield r['file_name'] + ':' + r['anchor_line'], '\n'.join(('<VULN_START> ' + L[i-1] + ' <VULN_END>') if i == a else L[i-1] for i in ln if 0 < i <= len(L))
    else:
        pool = json.load(open(SP + '/inventory_agent/clean_pool.json'))['clean']
        held = {hashlib.md5(open(DS + '/src/NonVulnerable/' + f, 'rb').read()).hexdigest() for f in os.listdir(DS + '/src/NonVulnerable') if f.endswith('.sol')}
        keys = sorted(k for k in pool if k not in held); step = max(1, len(keys) // 1000)
        off = int(os.environ.get('POOL_OFFSET', '0'))
        for k in keys[off::step][:1000]:
            if os.path.exists(pool[k]): yield k, read(pool[k])
cnt = collections.Counter(); oov = collections.Counter(); n_items = 0; seq_md5 = hashlib.md5()
for name, txt in items():
    n_items += 1
    toks = t.tokenize(txt, max_length=10**9)
    seq_md5.update(('\x01'.join(toks) + '\x02').encode())
    cnt.update(toks)
    for x in toks:
        if x not in V: oov[x] += 1
N = sum(cnt.values())
H = -sum(c / N * math.log2(c / N) for c in cnt.values())
sh = lambda f: sum(c for k, c in cnt.items() if f(k)) / N
res = dict(mode=mode, flags={k: v for k, v in os.environ.items() if k.startswith(('TOKENIZER_', 'PIPELINE_', 'VOCAB_V9'))},
           items=n_items, tokens=N, mean_len=N / max(n_items, 1), entropy_bits=H, types=len(cnt),
           oov_rate=sum(oov.values()) / N, oov_top=oov.most_common(30), seq_md5=seq_md5.hexdigest(),
           var_share=sh(lambda k: k.startswith('VAR_') or k == '<VAR_OVF>'), func_share=sh(lambda k: k.startswith('FUNC_') or k == '<FUNC_OVF>'),
           sem_share={k: cnt[k] / N for k in cnt if k.startswith('<SEM_')},
           grouped_share={k: cnt[k] / N for k in ['<PAREN>', '<PUNC>', '<BLOCK>', '(', ')', '{', '}', '.', ';', ',']},
           num_share={k: cnt[k] / N for k in cnt if k.startswith('<NUM')},
           reserved_ext={k: cnt[k] for k in tokwrap.tk.V9_RESERVED_EXT_WORDS if cnt[k]} if hasattr(tokwrap.tk, 'V9_RESERVED_EXT_WORDS') else {})
json.dump(res, open(out, 'w'), indent=1)
print(out, {k: res[k] for k in ['items', 'tokens', 'mean_len', 'entropy_bits', 'oov_rate', 'var_share', 'func_share', 'seq_md5']})
