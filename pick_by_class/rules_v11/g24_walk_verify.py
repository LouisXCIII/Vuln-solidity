import sys, os, glob, time, signal, importlib.util
HERE='/home/user/Vuln-solidity/pick_by_class/rules_v11'
sys.path.insert(0, HERE)

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); sys.modules[name]=m
    spec.loader.exec_module(m); return m

NEW = load('em_new', os.path.join(HERE,'ext_measure.py'))
OLD = load('em_old', '/tmp/claude-0/s/831440846204/scratchpad/em_pre_g24.py')
NEW._init('/home/user/Vuln-solidity')

class Hang(Exception): pass
def _h(*a): raise Hang()

CAP=[]
_real_new = NEW.func_spans
def cap(ast, starts):
    CAP.append((ast, starts)); return _real_new(ast, starts)
NEW.func_spans = cap

root, n = sys.argv[1], int(sys.argv[2])
files = sorted(glob.glob(root + '/**/*.sol', recursive=True))
import random; random.seed(0); random.shuffle(files)
files = files[:n]

same=diff=noast=oldhang=0; tn=to=0.0; worst=(0.0,'')
for j,p in enumerate(files,1):
    CAP.clear()
    text = open(p, encoding='utf-8', errors='replace').read()
    try:
        NEW.job((os.path.basename(p), text))
    except Exception as e:
        print('%3d job_fail %-40s %s' % (j, os.path.basename(p)[:40], repr(e)[:50]), flush=True); continue
    if not CAP:
        noast += 1; print('%3d no_ast   %s' % (j, os.path.basename(p)[:40]), flush=True); continue
    ast, starts = CAP[-1]
    t0=time.time(); sn = _real_new(ast, starts); t1=time.time(); tn += t1-t0
    signal.signal(signal.SIGALRM, _h); signal.alarm(20)
    try:
        so = OLD.func_spans(ast, starts); dt=time.time()-t1; to += dt
        if dt > worst[0]: worst=(dt, os.path.basename(p))
        ok = sorted(sn)==sorted(so)
        same += ok; diff += (not ok)
        print('%3d %-9s %-40s spans=%d  new=%.3fs old=%.3fs' %
              (j, 'IDENTICAL' if ok else 'DIFF', os.path.basename(p)[:40], len(sn), t1-t0, dt), flush=True)
        if not ok:
            a=set(map(tuple,sn)); b=set(map(tuple,so))
            print('     only_new:', sorted(a-b)[:4], flush=True)
            print('     only_old:', sorted(b-a)[:4], flush=True)
    except (Hang, RecursionError) as e:
        oldhang += 1
        print('%3d OLD_HANG  %-40s spans=%d  new=%.3fs  old>20s (%s)' %
              (j, os.path.basename(p)[:40], len(sn), t1-t0, type(e).__name__), flush=True)
    finally:
        signal.alarm(0)

print()
print('identical %d   different %d   old_hang %d   no_ast %d' % (same, diff, oldhang, noast))
print('func_spans on the comparable files: new %.3fs   old %.3fs   speedup %.1fx'
      % (tn, to, (to/tn if tn else 0)))
print('slowest old: %.2fs  %s' % worst)
