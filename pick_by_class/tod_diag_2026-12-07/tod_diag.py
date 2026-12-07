import os, sys, json, gzip, collections
D='/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; sys.path.insert(0,D); sys.path.insert(0,D+'/pick_by_class'); os.chdir(D)
os.environ.update(dict(ANALYZER_RULES_V4='1', RULES_TOD_V2='1', TOD_T401='1', TOD_G4_COLS='1'))
import build_pick_v1 as BP, tod_v2
T=[json.loads(l) for l in gzip.open('pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz','rt')]
X={l.split('\t')[0] for l in open('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv')}
P={t['h'] if 'h' in t else BP.exact_hash(t['code']):t for t in T if t['cls']=='TOD' and t['role']=='pos' and t['id'] not in X}
SRC={}
def cap(source, tier, cls, label, code, family, **kw):
    if cls=='TOD' and label==1 and kw.get('ctx'):
        h=BP.exact_hash(code)
        if h in P and h not in SRC: SRC[h]=kw['ctx'][0]
BP.add=cap
for f in (BP.src_pairs, BP.src_audit, BP.src_forge, BP.src_erebus):
    try: f()
    except Exception as e: print('loader', f.__name__, 'error', e)
print('TOD pos', len(P), 'source recovered', len(SRC))
R=collections.Counter(); PID=collections.Counter(); ex=collections.defaultdict(list)
for h,t in P.items():
    s=SRC.get(h)
    if s is None: R[(t['source'],'no_src')]+=1; continue
    try: hits=tod_v2.detect_file(s)
    except Exception as e: R[(t['source'],'tod_v2_error')]+=1; continue
    ins=[x for x in hits if t['ls']-1<=x['line0']<=t['le']-1]
    k='inside' if ins else ('elsewhere' if hits else 'none_in_file'); R[(t['source'],k)]+=1
    for x in ins: PID[(x['pid'],x['tier'])]+=1
    ex[(t['source'],k)].append(t['func'])
for k,v in sorted(R.items()): print(k,v)
print('fired pids inside:', dict(PID))
for k in ex: print(k, collections.Counter(ex[k]).most_common(8))
