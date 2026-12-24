"""Build the page a blind grader must see for one function. Standard library only.

  python3 context_page.py functions.jsonl pages.jsonl

functions.jsonl: {"id", "class", "path", "contract", "function", "code"}
  path     = the whole published source file (never the slice)
  contract = the deployed contract, not the base that defines the function
  function = its name; "" for a fallback / receive function
  code     = text of the function, to tell overloads apart
pages.jsonl: {"id", "class", "code", "context", "complete", "missing"}: `code` and `context` go straight into ai_grading_kit/kit.py.
A row with "complete": false must not be graded, and its label counts for nothing, until somebody adds what `missing` names.

Shown: pragma; inheritance; every function, modifier and library function it reaches by name, super and overridden versions included;
the state variables, structs and constants these read; constructors; every other function that writes that state; the callers of the
function and of those writers when they are internal; interfaces that are called. Nothing is cut: a page over MAX characters is marked
incomplete. Names are matched, not types, so a page can show a function that is not reached, and assembly reads are not followed.
Other contracts of the protocol are not in the file and never shown: a grader who needs one has to answer UNSURE.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flat import _MASK, _NAME, _UNIT, flat

MAX = 60000
ID = re.compile(r'[A-Za-z_$][\w$]*')
HEAD = re.compile(r'(function|modifier|constructor|receive|fallback)\b\s*([A-Za-z_$][\w$]*)?')
TOKEN = re.compile(r'(?:safe)?(?:batch)?transfer(?:From)?|safeBatchTransferFrom|approve|permit|(?:in|de)creaseAllowance|setApprovalForAll', re.I)


def units(s):
    m=_MASK.sub(lambda x:re.sub(r'[^\n]',' ',x[0]) if x[0][0]=='/' else x[0][0]+re.sub(r'[^\n]','_',x[0][1:-1])+x[0][-1],s); U={}; pos=0
    while True:
        x=_UNIT.search(m,pos)
        if not x: break
        d,e=1,x.end()
        while d and e<len(m): d+=(m[e]=='{')-(m[e]=='}'); e+=1
        her=x.group(2) or ''
        while '(' in her:
            l=re.sub(r'\([^()]*\)','',her)
            if l==her: break
            her=l
        body=[]; i=x.end(); st=i; dep=0; par=0
        while i<e-1:
            c=m[i]
            if c=='{': dep+=1
            elif c=='}':
                dep-=1
                if dep==0 and not re.match(r'\s*[;,)]',m[i+1:i+20]): body.append((m[st:i+1],s[st:i+1])); st=i+1
            elif c==';' and dep==0: body.append((m[st:i+1],s[st:i+1])); st=i+1
            i+=1
        U.setdefault(x[1],dict(kind=m[x.start():x.end()].split()[0],bases=_NAME.findall(her.strip()),mem=[(a.strip(),b.strip()) for a,b in body])); pos=e
    return U
clean=lambda t:re.sub(r'\n[ \t]+',lambda m:'\n'+' '*((len(m[0])-1)//4),re.sub(r'\n\s*\n+','\n',re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*[\s\S]*?\*/',lambda x:x[0] if x[0][0] in '"\'' else ' ',t)))


def clean(text):
    """Drop comments and blank lines, shrink the indent, leave strings alone."""
    text = re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m[0] if m[0][0] in '"\'' else ' ', text)
    return re.sub(r'\n[ \t]+', lambda m: '\n' + ' ' * ((len(m[0]) - 1) // 4), re.sub(r'\n\s*\n+', '\n', text))


def squeeze(text):
    return re.sub(r'\s+', '', clean(text))


def writes(masked, name):
    n = re.escape(name)
    return re.search(r'\b%s\b\s*(?:\[[^;=]*\]|\.\w+)*\s*(?:(?:[-+*/|&^%%]|<<|>>)?=(?!=)|\+\+|--|\.\s*(?:push|pop|add|remove|set|increment|decrement)\b)|(?:delete|\+\+|--)\s*%s\b' % (n, n), masked)


def page(source, contract, function, code):
    """-> dict(code, context, missing); code is None when the function was not found."""
    U = units(flat(source))
    line = []                                                              # the contract and its bases, most derived first

    def go(name):
        if name in line or name not in U:
            return
        line.append(name)
        for base in reversed(U[name]['bases']):
            go(base)
    go(contract)
    missing = ['base contract %s' % b for n in line for b in U[n]['bases'] if b not in U]
    F, V, types = [], [], []                                               # F: (name, kind, unit, masked text, text)
    for n in line + [k for k in U if U[k]['kind'] == 'library']:
        for a, b in U[n]['mem']:
            h = HEAD.match(a)
            if h:
                kind = 'constructor' if h[1] == 'function' and h[2] == n else h[1]
                F.append((h[2] or h[1], kind, n, a, b))
            elif re.match(r'(struct|enum)\b', a):
                types.append((ID.findall(a)[1], a, b))
            elif not re.match(r'(event|error|using)\b', a):
                left = re.split(r'(?<![=<>!])=(?!=|>)', a.rstrip(';'))[0]
                names = ID.findall(re.sub(r'mapping\s*\(.*\)', '', left, flags=re.S))
                if names:
                    V.append((names[-1], a, b))
    body = [f for f in F if '{' in f[3]]
    want = {function} if function else {'fallback', 'receive', 'function'}
    named = [f for f in body if f[0] in want and f[2] in line]
    same = [f for f in named if squeeze(f[4]) in squeeze(code) or squeeze(code) in squeeze(f[4])]
    if not (same or len(named) == 1):
        return dict(code=None, context='', missing=['the function itself'])
    entry = (same or named)[0]
    words = lambda f: set(ID.findall(f[3]))
    use, todo, names = [entry], [entry], set()
    while todo:                                                            # everything it reaches, overridden versions included
        w = words(todo.pop(0))
        names |= w
        for g in body:
            if g not in use and g[1] != 'constructor' and g[0] in w and (g[0] != entry[0] or 'super' in w or g[2] not in line):
                use.append(g)
                todo.append(g)
    state = [v for v in V if v[0] in names]
    others = [f for f in body if f not in use and f[2] in line and f[1] != 'constructor']
    writers = [f for f in others if any(writes(f[3], v[0]) for v in state)]
    token = [f for f in writers if TOKEN.fullmatch(f[0])]
    writers = [f for f in writers if f not in token]
    callers, todo = [], [f for f in [entry] + writers if re.search(r'\b(internal|private)\b', f[3].split('{')[0])]
    while todo:
        g = todo.pop(0)
        for f in others:
            if f not in callers and f not in writers and re.search(r'\b%s\s*\(' % re.escape(g[0]), f[3].partition('{')[2]):
                callers.append(f)
                if re.search(r'\b(internal|private)\b', f[3].split('{')[0]):
                    todo.append(f)
    extra, todo = [], writers + callers                                    # modifiers of the writers and callers: who may call them
    for f in todo:
        extra += [g for g in body if g[1] == 'modifier' and g[0] in words((0, 0, 0, f[3].split('{')[0])) and g not in use + extra]
    kinds = [t for t in types if t[0] in names or any(re.search(r'\b%s\b' % re.escape(t[0]), v[1]) for v in state)]
    shown = {f[0] for f in use}
    calls = set(re.findall(r'(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(', ' '.join(f[3].partition('{')[2] for f in use)))
    calls |= {x for f in use for x in ID.findall(re.sub(r'\([^()]*\)', '', f[3].split('{')[0]))[2:]} & {f[0] for f in F if f[1] == 'modifier'}
    for x in sorted(calls & {f[0] for f in F if f[2] in line} - shown - {entry[0]}):
        missing.append('body of %s' % x)
    faces = [clean(b) for n in U if n not in line and n in names and U[n]['kind'] != 'library' for a, b in U[n]['mem'] if HEAD.match(a) and HEAD.match(a)[2] in names]
    text = lambda items: '\n'.join(dict.fromkeys(clean(i[-1]) for i in items))
    parts = [('pragma', '\n'.join(sorted(set(re.findall(r'pragma\s+solidity[^;]*;', source))))),
             ('contract %s, most derived first: %s; the function is defined in %s' % (contract, ', '.join(line), entry[2]), ''),
             ('types and state it reads or writes', text(kinds + state)), ('constructors', text([f for f in F if f[1] == 'constructor' and f[2] in line])),
             ('functions of other contracts that are called', '\n'.join(dict.fromkeys(faces))), ('functions and modifiers it uses', text(use[1:])),
             ('other functions that write the same state', text(writers)), ('callers of the internal functions above', text(callers)),
             ('modifiers of these writers and callers', text(extra)),
             ('token functions that also write this state, bodies not shown: ' + ', '.join(sorted({f[0] for f in token})) if token else '', '')]
    context = '\n'.join('// %s\n%s' % (t, b or '// (none)' if not t.startswith(('contract ', 'token ')) else '') for t, b in parts if t)
    if not re.search(r'pragma\s+solidity', source):
        missing.append('pragma')
    if len(context) > MAX:
        missing.append('page of %d characters is over %d' % (len(context), MAX))
    return dict(code=clean(entry[4]), context='\n```solidity\n%s\n```\nThe function to judge:' % context, missing=missing)


def main(inp, out):
    n = bad = 0
    with open(inp, encoding='utf-8') as f, open(out, 'w', encoding='utf-8') as g:
        for r in (json.loads(l) for l in f if l.strip()):
            with open(r['path'], encoding='utf-8', errors='replace') as s:
                p = page(s.read(), r['contract'], r.get('function') or '', r['code'])
            n += 1
            bad += bool(p['missing'])
            g.write(json.dumps(dict(p, id=r['id'], complete=not p['missing'], **{'class': r['class']}), ensure_ascii=False) + '\n')
    print('%d pages, %d complete, %d incomplete (do not grade these)' % (n, n - bad, bad))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
