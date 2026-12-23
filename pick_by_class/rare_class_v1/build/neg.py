"""neg.py : DoSGas SAFE candidates. The run showed gas flat after 45 strangers joined; the text shows every loop bound is constant, owner-grown or the caller's own list."""
import re
from fn import funcs,strip
G=re.compile(r'\bonly(?!NotBlack|Human|EOA|Holder|When|Once)\w*|require\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*==\s*_?\w*(?:owner|admin|gov|dev|dao)\w*|\brequiresAuth\b|\bauth\b|\bis(?:Owner|Admin)\b',re.I)
OWN=re.compile(r'(\w+)\s*\[\s*(?:msg\.sender|_msgSender\(\))\s*\]')
def loops(t):
    out=[]
    for m in re.finditer(r'\b(for|while)\s*\(',t):
        d=1;j=m.end()
        while d and j<len(t): d+={'(':1,')':-1}.get(t[j],0); j+=1
        h=t[m.end():j-1]
        if m[1]=='while': return None
        p=h.split(';')
        if len(p)!=3: return None
        out.append(p[1])
    return out
def safe(srcs,f,cal):
    s=strip(srcs); fs=[x for x in funcs(srcs) if '{' in x['code']]; why=set()
    for x in [f]+cal:
        L=loops(x['s'])
        if L is None: return None
        for c in L:
            m=re.fullmatch(r'\s*\w+\s*(?:<|<=|!=)\s*(.+?)\s*',c)
            if not m: return None
            b=m[1].strip('() ')
            if re.fullmatch(r'\d+',b) or re.search(r'\bconstant\b[^;=]*\b%s\s*='%re.escape(b),s): why.add('constant'); continue
            q=re.fullmatch(r'(\w+)\.length',b)
            if q:
                a=q[1]
                if not re.search(r'\]\s*(?:public|private|internal|override|\s)*\s*%s\s*(?:;|=)'%a,s): return None
                if re.search(r'\b%s\s*(?:,|\))'%a,x['s'].split('{')[0]): return None
                pat=re.compile(r'\b%s\s*(?:\.push\b|\.length\s*(?:\+\+|\+=|=[^=])|\.length\+\+|=[^=])'%a)
                w=[g for g in fs if pat.search(g['s'])]
                if any(not G.search(g['s']) for g in w): return None
                if len(re.findall(pat,s))>len(w)+sum(len(re.findall(pat,g['s']))-1 for g in w)+1: pass
                why.add('owner-grown list' if w else 'list set once'); continue
            q=re.fullmatch(r'(\w+)\s*\[\s*(?:msg\.sender|_msgSender\(\))\s*\]\.length',b)
            if q:
                w=[g for g in fs if re.search(r'\b%s\s*\[[^\]]*\]\s*\.push'%q[1],g['s'])]
                if not w or any(not re.search(r'\b%s\s*\[\s*(?:msg\.sender|_msgSender\(\))\s*\]\s*\.push'%q[1],g['s']) for g in w): return None
                why.add("caller's own list"); continue
            return None
    return sorted(why) or None
