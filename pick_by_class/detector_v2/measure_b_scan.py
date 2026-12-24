# detector v2 with the UnusedReturn part not run (for claim B only). Same frozen files; the other rules and checks are untouched.
import sys
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import detector2 as D
assert D.frozen()==[]
for k in [k for k in D.V1.shapes.ALERT if k.startswith('RET_')]: D.V1.shapes.ALERT.pop(k)
D.V1.U.findings=lambda *a,**k: []
if __name__=='__main__': D.V1.main()
