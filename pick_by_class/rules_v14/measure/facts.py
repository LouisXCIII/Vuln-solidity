# calls to other contracts on the walked path of an alerted function (not the receiver hook, not the paid-out address): what the alert assumes about them
import ctx as C;R=C.R
class Ext(C.Rec):
    def __init__(s,*a): s.ext=[]; super().__init__(*a)
    def call(s,e):
        c,_,_=R._callee(e); t=R._tid(c); n=c.get('memberName') or c.get('name')
        if t.startswith('t_function_external') and n not in R._HOOKS and n not in('supportsInterface',):
            view=R.re.search(r'\b(view|pure|constant)\b',R._type(c)) is not None
            s.ext.append(('view ' if view else 'call ')+str(n))
        return super().call(e)
def ext(F,con,fn): return sorted(set(Ext(F,con,fn).ext))
