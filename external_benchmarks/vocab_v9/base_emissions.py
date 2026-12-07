# Dem so lan SINH RA cua 30 token base id 426..455 tren pool (A: offset 0, B: offset 27), 1 tien trinh.
import sys, os, json, collections, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokwrap
SP = tokwrap.SP
V = json.load(open(sys.argv[1]))['TOKEN']
tgt = {k for k, v in V.items() if 426 <= v <= 455}
t = tokwrap.make(vocab=sys.argv[1])
DS = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks/handlabel_slices_fixv3b/src/NonVulnerable'
pool = json.load(open(SP + '/inventory_agent/clean_pool.json'))['clean']
held = {hashlib.md5(open(DS + '/' + f, 'rb').read()).hexdigest() for f in os.listdir(DS) if f.endswith('.sol')}
keys = sorted(k for k in pool if k not in held); step = max(1, len(keys) // 1000)
cnt = collections.Counter(); nfile = 0; ntok = 0
for off in (0, 27):
    for k in keys[off::step][:1000]:
        if not os.path.exists(pool[k]): continue
        b = open(pool[k], 'rb').read()
        try: txt = b.decode('utf-8')
        except UnicodeDecodeError: txt = b.decode('latin-1')
        toks = t.tokenize(txt, max_length=10**9); nfile += 1; ntok += len(toks)
        cnt.update(x for x in toks if x in tgt)
out = dict(files=nfile, tokens=ntok, flags={k: v for k, v in os.environ.items() if k.startswith(('TOKENIZER_', 'PIPELINE_'))},
           counts={k: cnt[k] for k in sorted(tgt, key=lambda k: V[k])})
json.dump(out, open(sys.argv[2], 'w'), indent=1); print(json.dumps(out))
