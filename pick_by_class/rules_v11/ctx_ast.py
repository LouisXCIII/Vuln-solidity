r"""ctx_ast.py - G83. A solc AST for any file, without compiling it.

The pipeline's compile path returns no AST for most multi-file DeFi sources (imports do not resolve). Parsing alone
needs no imports: solc >= 0.6.3 supports `--stop-after parsing`. The version is picked from the pragma among the
installed solc binaries (ext_tools/slither_lf.pick_solc). Older files are parsed by their own version with
--ast-json (single-file sources of that era usually have no imports). Returns (ast_root, version) or (None, ver)."""
import os, re, sys, json, subprocess
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ext_tools'))
from slither_lf import pick_solc

SOLCX = os.path.expanduser('~/.solcx')


def _vt(v):
    return tuple(int(x) for x in re.findall(r'\d+', v)[:3])


def _newest_08():
    vs = [f for f in os.listdir(SOLCX) if f.startswith('solc-v0.8.')] if os.path.isdir(SOLCX) else []
    return os.path.join(SOLCX, max(vs, key=_vt)) if vs else None


def _run(cmd, cwd, timeout):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    i = r.stdout.find('{')
    if i < 0:
        return None
    return json.JSONDecoder().raw_decode(r.stdout[i:])[0]


def get_ast(text, path_hint='x.sol', timeout=60):
    """(G83) >= 0.8: own solc, --stop-after parsing. 0.6 / 0.7: some of those binaries lack --stop-after, so the newest
    installed 0.8 parser is used (parse-only, so no semantic errors). < 0.6: own solc with --ast-json, import lines
    blanked first (that era cannot parse-only; the file's own bodies are what the analysis needs)."""
    import tempfile
    d = tempfile.mkdtemp(prefix='ctxast_')
    p = os.path.join(d, os.path.basename(path_hint) or 'x.sol')
    try:
        open(p, 'w', encoding='utf-8', errors='surrogateescape').write(text)
        solc = pick_solc(p)
        ver = os.path.basename(solc).replace('solc-v', '') if solc else None
        if ver and _vt(ver) >= (0, 8, 0):
            return _run([solc, '--stop-after', 'parsing', '--ast-compact-json', p], d, timeout), ver
        if ver is None or _vt(ver) >= (0, 6, 0):
            # the version pragma is enforced even when only parsing: blank it (same length, line numbers kept)
            nopragma = re.sub(r'pragma\s+solidity[^;]*;', lambda m: ' ' * len(m.group(0)), text)
            open(p, 'w', encoding='utf-8', errors='surrogateescape').write(nopragma)
            n08 = _newest_08()
            return (_run([n08, '--stop-after', 'parsing', '--ast-compact-json', p], d, timeout) if n08 else None), ver
        stripped = re.sub(r'(?m)^\s*import\s[^;]*;', lambda m: ' ' * len(m.group(0)), text)
        open(p, 'w', encoding='utf-8', errors='surrogateescape').write(stripped)
        ast = _run([solc, '--ast-json', p], d, timeout)
        if ast:
            return ast, ver
        # G89c: a 0.5 file that uses names from its imports fails `--ast-json` (it resolves names), which made every
        # multi-file 0.5 project (the Compound forks) invisible. Parse it with the newest 0.8 parser, parse-only: pragma
        # blanked, the unnamed fallback `function (` renamed `fallback (` - both the same length, offsets and lines kept.
        n08 = _newest_08()
        if n08 and _vt(ver) >= (0, 5, 0):
            t2 = re.sub(r'pragma\s+solidity[^;]*;', lambda m: ' ' * len(m.group(0)), text)
            t2 = re.sub(r'\bfunction(\s*\()', r'fallback\1', t2)
            t2 = re.sub(r'\bbyte\b', 'byt_', t2)      # G91: the 0.5 `byte` type (gone in 0.8) as a same-length user type name
            open(p, 'w', encoding='utf-8', errors='surrogateescape').write(t2)
            return _run([n08, '--stop-after', 'parsing', '--ast-compact-json', p], d, timeout), ver
        return None, ver
    except Exception:
        return None, None
    finally:
        try:
            os.remove(p); os.rmdir(d)
        except OSError:
            pass
