"""project_context_v10.py (2026-12-08, user: "sửa luôn") - analyse a contest file together with the files it imports.

Bottleneck it fixes: the analyzer compiles each .sol file alone. 77% of the files behind positives import other files, so solc only
parses them: no types, no inherited modifiers (onlyOwner / nonReentrant bodies), no interfaces. The 321 audit-contest repositories are
on disk (external_benchmarks/raw_downloads/audit_contests/{sherlock,code4rena}/<contest>@<commit>/code), and ~69% of the imports of a
sample resolve inside them.

flatten(path, root) -> dict(text, offset, n_files, resolved, missing)
  text   = every transitively imported file (dependency order, each once, its own import lines blanked, pragma/SPDX lines removed),
           then the TARGET file with only its import lines and pragma blanked (line count kept). One `pragma solidity` line (the
           target's) is put first.
  offset = number of lines before the target's first line: a finding at line L of `text` is line L - offset of the original file;
           findings with L <= offset are inside dependencies and are dropped by the caller.
Import resolution, in order: relative path; remappings (remappings.txt, foundry.toml `remappings = [...]`) of the enclosing
sub-projects; node_modules/<import>; <dir>/<import>; @openzeppelin/ -> lib/openzeppelin-contracts*/; last resort, the shortest file whose
path ends with the longest suffix of the import path. Unresolved imports are only counted.
"""
import os
import re
import glob
import functools

AUDIT_ROOT = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks/raw_downloads/audit_contests'
# Shared dependency libraries (official releases, shallow clones 2026-12-08, user OK): contest snapshots usually contain only src/.
LIBS = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks/dep_libs'
_LIB_MAP = [   # (import prefix, library folder or OZ family, sub-folder inside the library)
    (('@openzeppelin/contracts-upgradeable/', 'openzeppelin-contracts-upgradeable/contracts/', 'openzeppelin-contracts-upgradeable/',
      '@openzeppelin-upgradeable/contracts/'), 'ozu', 'contracts'),
    (('@openzeppelin/contracts/', 'openzeppelin-contracts/contracts/', 'openzeppelin-contracts/', 'openzeppelin-solidity/contracts/',
      '@openzeppelin/'), 'oz', 'contracts'),
    (('solmate/src/', 'solmate/'), 'solmate', 'src'), (('solady/src/', 'solady/'), 'solady', 'src'),
    (('@uniswap/v3-core/',), 'uniswap_v3_core', ''), (('@uniswap/v3-periphery/',), 'uniswap_v3_periphery', ''),
    (('@uniswap/v2-core/',), 'uniswap_v2_core', ''), (('@uniswap/v2-periphery/',), 'uniswap_v2_periphery', ''),
    (('@chainlink/contracts/', '@chainlink/'), 'chainlink', 'contracts')]


def _oz_versions(pragma):
    """preferred OpenZeppelin release order for a target pragma (0.8.20+ -> 5.0; 0.8.x -> 4.9, 4.4; 0.6/0.7 -> 3.4)."""
    m = re.search(r'0\.(\d+)\.(\d+)', pragma or '') or re.search(r'0\.(\d+)', pragma or '')
    minor = int(m.group(1)) if m else 8
    patch = int(m.group(2)) if m and m.lastindex and m.lastindex >= 2 else 0
    if minor >= 8:
        return ['5.0', '4.9', '4.4'] if patch >= 20 else ['4.9', '4.4', '5.0']
    return ['3.4', '4.4']


def _lib_resolve(imp, pragma):
    pin = re.match(r'^(@?[\w.-]+(?:/[\w.-]+)?)@(\d+)\.(\d+)(?:\.\d+)?/', imp)    # @openzeppelin/contracts@4.9.3/... (pinned)
    if pin:
        imp = pin.group(1) + '/' + imp[pin.end():]
        want = '%s.%s' % (pin.group(2), pin.group(3))
        pragma = {'5.0': 'pragma solidity ^0.8.20;', '4.9': 'pragma solidity ^0.8.0;', '4.8': 'pragma solidity ^0.8.0;',
                  '4.4': 'pragma solidity ^0.8.0;', '3.4': 'pragma solidity ^0.6.0;'}.get(want if want in ('5.0', '3.4', '4.4') else
                                                                                  ('4.9' if want.startswith('4.') else want), pragma)
    for prefixes, lib, sub in _LIB_MAP:
        for pre in prefixes:
            if not imp.startswith(pre):
                continue
            rest = imp[len(pre):]
            rest = rest[len('contracts/'):] if lib in ('oz', 'ozu') and rest.startswith('contracts/') else rest
            dirs = [os.path.join(LIBS, lib + '_' + v) for v in _oz_versions(pragma)] if lib in ('oz', 'ozu') else [os.path.join(LIBS, lib)]
            for d in dirs:
                for cand in (os.path.join(d, sub, rest), os.path.join(d, rest)):
                    if os.path.exists(cand):
                        return cand
    return None
_IMP = re.compile(r'^\s*import\s+(?:[^"\';]*?\bfrom\s+)?["\']([^"\']+)["\']\s*;', re.M)
_PRAGMA = re.compile(r'^\s*pragma\s+solidity\b[^;]*;', re.M)
_ABI = re.compile(r'^\s*pragma\s+(?:abicoder\s+v2|experimental\s+ABIEncoderV2)\s*;', re.M)
_SPDX = re.compile(r'^\s*//\s*SPDX-License-Identifier:.*$', re.M)


def contest_root(source, contest):
    host = 'sherlock' if 'sherlock' in source else 'code4rena'
    c = sorted(glob.glob(os.path.join(AUDIT_ROOT, host, glob.escape(contest) + '@*', 'code')))
    return c[0] if c else None


@functools.lru_cache(maxsize=64)
def _sol_index(root):
    return tuple(glob.glob(os.path.join(root, '**', '*.sol'), recursive=True))


@functools.lru_cache(maxsize=256)
def _remappings(project_dir):
    out = []
    p = os.path.join(project_dir, 'remappings.txt')
    if os.path.exists(p):
        for ln in open(p, errors='replace'):
            if '=' in ln and not ln.strip().startswith('#'):
                a, b = ln.strip().split('=', 1)
                out.append((a.split(':')[-1], b))
    p = os.path.join(project_dir, 'foundry.toml')
    if os.path.exists(p):
        t = open(p, errors='replace').read()
        m = re.search(r'remappings\s*=\s*\[(.*?)\]', t, re.S)
        if m:
            out += re.findall(r'["\']([^"\'=]+)=([^"\']+)["\']', m.group(1))
    return tuple(sorted(out, key=lambda x: -len(x[0])))


def find_target(root, rel_path):
    """locate a row's file (repo-relative path recorded in the trainset) inside the contest tree."""
    rel = rel_path.lstrip('./')
    best = None
    for p in _sol_index(root):
        if p.endswith('/' + rel):
            return p
        if best is None and os.path.basename(p) == os.path.basename(rel):
            best = p
    return best


def _resolve(imp, cur_file, root, pragma=None):
    if imp.startswith('.'):
        p = os.path.normpath(os.path.join(os.path.dirname(cur_file), imp))
        return p if os.path.exists(p) else None
    d = os.path.dirname(cur_file)
    while d.startswith(root):
        for a, b in _remappings(d):
            if imp.startswith(a):
                p = os.path.normpath(os.path.join(d, b, imp[len(a):]))
                if os.path.exists(p):
                    return p
        for p in (os.path.join(d, 'node_modules', imp), os.path.join(d, imp)):
            if os.path.exists(p):
                return p
        if d == root:
            break
        d = os.path.dirname(d)
    q = _lib_resolve(imp, pragma)
    if q:
        return q
    if imp.startswith('@openzeppelin/'):
        sub = imp.split('/', 2)[2] if imp.count('/') >= 2 else ''
        for lib in glob.glob(os.path.join(root, '**', 'lib', 'openzeppelin-contracts*'), recursive=True):
            for cand in (os.path.join(lib, 'contracts', sub), os.path.join(lib, sub)):
                if sub and os.path.exists(cand):
                    return cand
    parts = imp.split('/')
    for k in range(len(parts), 0, -1):
        suf = '/' + '/'.join(parts[-k:])
        hits = [p for p in _sol_index(root) if p.endswith(suf)]
        if hits:
            return sorted(hits, key=len)[0]
    return None


_ALIAS = re.compile(r'^\s*import\s*\{([^}]*)\}\s*from\s*["\'][^"\']+["\']\s*;', re.M)


def _dealias(txt):
    """`import {A as B, C} from "x";` -> inside this file, B is renamed back to A (the flattened text has no aliases).
    `import "x" as X;` / `import * as X from "x";` -> `X.` qualifiers are removed. Line numbers are unchanged."""
    ren = {}
    for m in _ALIAS.finditer(txt):
        for part in m.group(1).split(','):
            mm = re.match(r'\s*([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)\s*$', part)
            if mm and mm.group(1) != mm.group(2):
                ren[mm.group(2)] = mm.group(1)
    ns = re.findall(r'^\s*import\s+(?:["\'][^"\']+["\']\s+as\s+|\*\s+as\s+)([A-Za-z_]\w*)', txt, re.M)
    body = _IMP.sub(lambda m: '\n' * m.group(0).count('\n'), txt)
    for b, a in ren.items():
        body = re.sub(r'(?<![\w\.])' + re.escape(b) + r'\b', a, body)
    for x in ns:
        body = re.sub(r'(?<![\w\.])' + re.escape(x) + r'\s*\.\s*', '', body)
    return _restore_imports(txt, body)


def _restore_imports(orig, body):
    """put the original import lines back at their places (flatten() resolves them, then blanks them)."""
    ol, bl = orig.split('\n'), body.split('\n')
    for m in _IMP.finditer(orig):
        a = orig.count('\n', 0, m.start() + len(m.group(0)) - len(m.group(0).lstrip()))
        for k, line in enumerate(m.group(0).lstrip().split('\n')):
            if a + k < len(bl):
                bl[a + k] = ol[a + k]
    return '\n'.join(bl)


_TOPDEF = re.compile(r'^\s*(?:abstract\s+)?(contract|interface|library|struct|enum|error|type|function)\s+([A-Za-z_]\w*)', re.M)


def _top_defs(txt):
    """[(name, start, end)] of top-level (file-level) definitions, braces matched on comment-free text; `type X is ..;`, free
    `error X(..);` end at ';'."""
    clean = re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group(0)), txt)
    clean = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group(0)), clean, flags=re.S)
    out, depth, i = [], 0, 0
    while i < len(clean):
        ch = clean[i]
        if depth == 0:
            m = _TOPDEF.match(clean, i) if (i == 0 or clean[i - 1] == '\n') else None
            if m:
                j = i + m.end() - m.start()
                k_brace, k_semi = clean.find('{', j), clean.find(';', j)
                if k_semi >= 0 and (k_brace < 0 or k_semi < k_brace):
                    out.append((m.group(2), i, k_semi + 1)); i = k_semi + 1; continue
                if k_brace >= 0:
                    d, e = 1, k_brace + 1
                    while e < len(clean) and d:
                        d += {'{': 1, '}': -1}.get(clean[e], 0); e += 1
                    out.append((m.group(2), i, e)); i = e; continue
        depth += {'{': 1, '}': -1}.get(ch, 0); i += 1
    return out


def _drop_dups(txt, taken):
    """blank (newlines kept) top-level definitions whose name is already in `taken`; add the kept names to `taken`."""
    chars = list(txt)
    for name, a, b in _top_defs(txt):
        if name in taken:
            for q in range(a, b):
                if chars[q] != '\n': chars[q] = ' '
        else:
            taken.add(name)
    return ''.join(chars)


def flatten(path, root):
    order, seen, stats = [], set(), {'resolved': 0, 'missing': 0}
    pm0 = _PRAGMA.search(open(path, encoding='utf-8', errors='surrogateescape').read())
    pragma = pm0.group(0) if pm0 else ''

    def visit(p, depth=0):
        if p in seen or depth > 40:
            return
        seen.add(p)
        txt = open(p, encoding='utf-8', errors='surrogateescape').read()
        for imp in _IMP.findall(txt):
            q = _resolve(imp, p, root, pragma) if not p.startswith(LIBS) else (
                _resolve(imp, p, os.path.dirname(os.path.dirname(p)), pragma) or _lib_resolve(imp, pragma))
            if q is None:
                stats['missing'] += 1
            else:
                stats['resolved'] += 1
                visit(q, depth + 1)
        order.append((p, _dealias(txt)))
    visit(path)
    blank = lambda t: _IMP.sub(lambda m: '\n' * m.group(0).count('\n'), t)
    target_txt = order[-1][1]
    pm = _PRAGMA.search(target_txt)
    head = [pm.group(0).strip() if pm else 'pragma solidity >=0.4.0;']
    if any(_ABI.search(t) for _, t in order):           # one ABI-coder pragma for the whole flattened unit
        old = re.search(r'0\.(\d+)', head[0]); minor = int(old.group(1)) if old else 8
        head.append('pragma abicoder v2;' if minor >= 8 else 'pragma experimental ABIEncoderV2;')
    deps = []
    taken = {n for n, _, _ in _top_defs(order[-1][1])}       # the target's own definitions always win
    for p, t in order[:-1]:
        t = _drop_dups(_ABI.sub('', _SPDX.sub('', _PRAGMA.sub('', blank(t)))), taken)
        deps.append('// ---- ' + os.path.relpath(p, root) + '\n' + t)
    tgt = _ABI.sub(lambda m: '\n' * m.group(0).count('\n'), blank(target_txt))
    if pm:
        tgt = tgt[:pm.start()] + '\n' * pm.group(0).count('\n') + tgt[pm.end():]
    pre = '\n'.join(head + deps) + '\n'
    return dict(text=pre + tgt, offset=pre.count('\n'), n_files=len(order), **stats)
