import sys,json,collections; sys.path[:0]=['/home/user/s','/home/user/Vuln-solidity/pick_by_class/alert_filter_v1']
import flow_exec as F, comp
from norm import rows; from getsrc import loc
from multiprocessing import Pool
R={r['raw']['id']:r for r in rows if r['set']=='tod'}
def sh(x): return hex(x) if x<1<<40 or x>1<<250 else '%#x~%dbit'%(x>>max(0,x.bit_length()-16),x.bit_length())
def one(id):
    r=R[id]; c,f=r['fn'].split('.',1); a=comp.build(*loc(r['addr']),c); B=collections.Counter(); o=F.Run.go
    def go(self):
        o(self); b=self.branches
        if not self.ok and b:
            t=[i for i,y in enumerate(b) if y[3]]; l=b[t[-1]] if t else None
            B[len(b)-(t[-1] if t else 0)-1, l and l[1], l and l[4] and (hex(l[4][4]),sh(l[4][0]),sh(l[4][2])), l and str([(k[0],)+tuple(hex(z) if isinstance(z,int) else z for z in k[1:]) for k in l[3]])[:160], self.why]+=1
        return self
    F.Run.go=go; a['venues']=comp.venues(*loc(r['addr'])); v=F.confirm(a,f,'TOD',int(__import__('os').environ.get('N','400')),role=True); F.Run.go=o
    return id,r['fn'],r['pid'],v,B.most_common(4)
with Pool(4) as p:
    for x in p.imap(one,sys.argv[1:]):
        print('==',*x[:4]); [print('   ',n,k) for k,n in x[4]]
