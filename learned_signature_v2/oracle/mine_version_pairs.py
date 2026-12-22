"""Find functions that gained a protection between two published versions of the same npm package.

The older text is a candidate positive, the newer one its twin without the flaw. It is only a candidate: when 125 AccessControl and Reentrancy
pairs were read, 26 were real flaws (RESULT_version_pairs.json); the rest were redesigns or locks added as a precaution.

usage: mine_version_pairs.py FOLDER OUT.json      FOLDER holds NAME@VERSION.json.gz = {"name", "version", "deps", "sol": {path: source}}
"""
import collections, glob, gzip, json, os, re, sys
from multiprocessing import Pool
from urllib.parse import unquote

TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|\d[\d_.e]*|=>|==|!=|<=|>=|&&|\|\||\+\+|--|[-+*/%|&^]=|<<|>>|\S')
COMMENT = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/', re.S)
NOT_PRODUCT = re.compile(r'(^|/)(tests?|mocks?|artifacts|node_modules|dist|flat\w*)/|\.t\.sol$|mock|test', re.I)
KEYWORDS = {'external', 'public', 'internal', 'private', 'view', 'pure', 'payable', 'virtual', 'override', 'returns', 'memory', 'calldata', 'storage'}
GUARD = re.compile(r'^(only[A-Z]\w*|auth\w*|requiresAuth|requireRole|restricted|isOwner|isAdmin|onlyowner|governance|ifAdmin|hasRole)$', re.I)
GUARD_WORD = re.compile(r'only|auth|check|owner|role', re.I)
LOCK = re.compile(r'^(non_?reentran\w*|no_?reentran\w*|lock|reentrancy\w*|mutex|global_?lock)$', re.I)
GIVES_CONTROL = re.compile(r'^(call|send|transfer|transferFrom|safeTransfer|safeTransferFrom|safeTransferETH|sendValue|functionCall|mint|onFlashLoan|_safeMint)$')
SAFE, PLAIN = ('safeTransfer', 'safeTransferFrom', 'safeApprove', 'forceApprove', 'functionCall'), ('transfer', 'transferFrom', 'approve', 'call')

Function = collections.namedtuple('Function', 'params header body line')


def strip(source):
    return COMMENT.sub(lambda m: m[0] if m[0][0] in '"\'' else re.sub(r'[^\n]', '', m[0]) or ' ', source)


def functions(source):
    """{(contract, name, parameter count): Function} of every function with a body."""
    source = strip(source)
    found = [(m[0], m.start()) for m in TOKEN.finditer(source)]
    toks, out, contract, depth, i = [t for t, _ in found], {}, None, 0, 0
    while i < len(toks):
        if toks[i] in ('contract', 'library', 'interface') and depth == 0 and i + 1 < len(toks) and re.match(r'[A-Za-z_$]', toks[i + 1]):
            contract = toks[i + 1]
        if toks[i] == 'function' and contract and i + 1 < len(toks):
            j, round_ = i, 0
            while j < len(toks) and not (round_ == 0 and toks[j] in ('{', ';')):
                round_ += (toks[j] == '(') - (toks[j] == ')'); j += 1
            if j < len(toks) and toks[j] == '{':
                k, curly = j, 0
                while k < len(toks):
                    curly += (toks[k] == '{') - (toks[k] == '}')
                    if curly == 0: break
                    k += 1
                head = toks[i:j]; start = head.index('(') if '(' in head else 0; end, round_ = start, 0
                for end in range(start, len(head)):
                    round_ += (head[end] == '(') - (head[end] == ')')
                    if round_ == 0: break
                params = head[start:end + 1]
                out[contract, head[1], params.count(',') + (len(params) > 2)] = Function(params, head[end + 1:], toks[j + 1:k], source.count('\n', 0, found[i][1]) + 1)
                i = k + 1; continue
            i = j; continue
        depth += (toks[i] == '{') - (toks[i] == '}'); i += 1
    return out


def similarity(a, b):
    grams = lambda t: {tuple(t[i:i + 4]) for i in range(max(1, len(t) - 3))}
    x, y = grams(a), grams(b)
    return len(x & y) / max(1, len(x | y))


def looks_at_sender(body):
    return any(body[i:i + 3] == ['msg', '.', 'sender'] or re.match(r'_*msgSender$', body[i]) for i in range(len(body)))


def tests_sender(body):
    for i, t in enumerate(body):
        if t in ('require', 'if'):
            end = next((k for k in range(i + 2, min(i + 40, len(body))) if body[k] in (';', '{')), i + 40)
            if looks_at_sender(body[i:end]): return True
    return False


def protections(old, new):
    """[(class, what was added, similarity)] for two versions of one entry function."""
    entry = lambda h: 'external' in h or 'public' in h
    if not (entry(old.header) and entry(new.header)) or {'view', 'pure'} & set(old.header) or len(old.body) < 4: return []
    alike, out = similarity(old.body, new.body), []
    before, after = set(old.header) - KEYWORDS, set(new.header) - KEYWORDS
    has = lambda pattern, words: any(pattern.match(w) for w in words)
    count = lambda body, names: sum(body[i] in names and body[i - 1] == '.' for i in range(1, len(body)))
    if alike >= .5:
        if has(LOCK, after) and not has(LOCK, before) and has(GIVES_CONTROL, old.body): out.append(('Reentrancy', 'lock_added', alike))
        open_before = not looks_at_sender(old.body) and not any(GUARD_WORD.search(w) for w in before | set(old.body))
        if open_before and has(GUARD, after) and not has(GUARD, before): out.append(('AccessControl', 'modifier_added', alike))
        elif open_before and tests_sender(new.body): out.append(('AccessControl', 'check_added', alike))
    if alike >= .4 and count(new.body, SAFE) > count(old.body, SAFE) and count(old.body, PLAIN) > count(new.body, PLAIN):
        out.append(('UnusedReturn', 'safe_wrapper', alike))
    return out


def mine_package(versions):
    out, previous = [], None
    for name, version, path in versions:
        with gzip.open(path, 'rt') as f: package, now = json.load(f), {}
        for file, source in package['sol'].items():
            if NOT_PRODUCT.search(file): continue
            for key, fn in functions(source).items(): now.setdefault(key, (fn, file))
        for key, (fn, file) in now.items():
            if previous and key in previous[1]:
                old, old_file = previous[1][key]
                if (old.header, old.body) != (fn.header, fn.body):
                    out += [dict(package=name, old=previous[0], new=version, contract=key[0], function=key[1], old_path=old_file, new_path=file, old_line=old.line, new_line=fn.line,
                                 class_id=c, how=how, similarity=round(s, 2), old_text=' '.join(old.header + ['{'] + old.body), new_text=' '.join(fn.header + ['{'] + fn.body))
                            for c, how, s in protections(old, fn)]
        previous = version, now
    return out


def main():
    folder, target = sys.argv[1:3]
    packages = collections.defaultdict(list)
    for path in glob.glob(os.path.join(folder, '*.json.gz')):
        name, version = unquote(os.path.basename(path))[:-len('.json.gz')].rsplit('@', 1); packages[name].append((name, version, path))
    number = lambda v: tuple(int(x) for x in re.findall(r'\d+', v)[:3]) + (v,)
    jobs = [sorted(v, key=lambda x: number(x[1])) for _, v in sorted(packages.items()) if len(v) > 1]
    with Pool() as pool: found = [r for rows in pool.imap(mine_package, jobs, chunksize=4) for r in rows]
    unique = {}
    for r in found: unique.setdefault((r['class_id'], r['old_text']), r)
    with open(target, 'w') as f: json.dump(list(unique.values()), f, indent=1)
    print(len(jobs), 'packages', dict(collections.Counter(r['class_id'] for r in unique.values())))


if __name__ == '__main__': main()
