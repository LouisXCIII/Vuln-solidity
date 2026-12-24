"""symwalk.py (PR 26) stops after 24 paths, 30,000 nodes or 400 open branches and says nothing. That is fine for an alert, but a "no path can wrap" label needs every path.
load(DIR) puts a copy into sys.modules that walks up to 1,500 paths and sets, on each Exec, cut (paths left over) and loopcut (a loop needs more than two rounds). Call it before int_dos is imported."""
import sys,types
EDITS=[('MAX_TOTAL, MAX_DEPTH, UNROLL = 24, 20000, 30000, 12, 2','MAX_TOTAL, MAX_DEPTH, UNROLL = 1500, 20000, 1500000, 12, 2'),
 ('            if len(todo) > 400:\n                break\n','            if len(todo) > 20000 or time.time() > self.end:\n                break\n        self.cut = bool(todo)\n'),
 ('        todo, total = [[]], 0\n','        todo, total = [[]], 0; self.loopcut = False; self.end = time.time() + 40\n'),
 ('                        if ran >= UNROLL:\n                            return','                        if ran >= UNROLL:\n                            self.loopcut = True\n                            return'),
 ('                elif ran >= UNROLL:\n                    return','                elif ran >= UNROLL:\n                    self.loopcut = True\n                    return'),
 ('import re\n','import re\nimport time\n')]
def load(d):
    p=d.rstrip('/')+'/symwalk.py'; s=open(p,encoding='utf-8').read()
    for a,b in EDITS:
        if s.count(a)!=1: raise SystemExit('symwalk.py changed, edit does not apply: '+a[:60])
        s=s.replace(a,b)
    m=types.ModuleType('symwalk'); m.__file__=p; sys.modules['symwalk']=m; exec(compile(s,p,'exec'),m.__dict__); return m
