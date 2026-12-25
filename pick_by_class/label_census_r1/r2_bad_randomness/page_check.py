"""Page sufficiency (rule P): if the file has external/public state-changing functions of the deployed contract that reach the judged function, the page shows at least
one of them; if there is none, the judged function must itself be external or public. A page built for a library or helper contract alone never passes."""
exec(open('/home/user/w/jobs.py').read().split("if __name__=='__main__':")[0])
def deployed(raw,ct,fn):
    U=CP.units(flat(raw));c=ct if ct in U else owner_of(raw,fn)
    return c if c and U[c]['kind']=='contract' else None
def P(raw,ct,fn,nm,p):
    c=deployed(raw,ct,fn)
    if not c: return 'no deployed contract'
    if not re.search(r'// contract %s, most derived'%re.escape(c),p['context']): return 'page built for another contract'
    e=ents(raw,c,fn,nm);t=p['code']+p['context']
    if e: return '' if any(re.search(r'function\s+%s\b'%re.escape(x),t) for x in e) else 'user of the number not on page'
    H=C.blank(fn).split('{')[0];return '' if re.search(r'\b(external|public)\b',H) and fn.strip().startswith('function') else 'no user of the number in file'
