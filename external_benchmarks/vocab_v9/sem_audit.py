# Kiem tra nham lan cua SEMANTIC_IDS: ten tho nao bi gan vai tro nao (pool, 300 file).
import sys, os, json, collections, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tokwrap
t = tokwrap.make(vocab=sys.argv[1])
pool = json.load(open(tokwrap.SP + '/inventory_agent/clean_pool.json'))['clean']
keys = sorted(pool); step = len(keys) // 300
m = collections.defaultdict(collections.Counter)
for k in keys[5::step][:300]:
    if not os.path.exists(pool[k]): continue
    txt = open(pool[k], 'rb').read().decode('utf-8', 'replace')
    for r, c, n in tokwrap.stages(t, txt):
        if c.startswith('<SEM_'): m[c][r] += 1
for s, c in m.items(): print(s, sum(c.values()), c.most_common(25))
