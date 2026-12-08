"""era_downconv.py - let the compiler stage reach files whose grammar no installed solc accepts.

WHY THIS EXISTS (measured, 2026-12-08)
--------------------------------------
81 of DAppSCAN's 948 files produce no AST, so they contribute no function spans and are
excluded from the measurement entirely. 57 CL10 annotations are stranded in them. Together
with 15 annotations that fall outside every span, 12% of DAppSCAN's locatable annotations
never reach a rule. L1 = 0.593 is therefore recall CONDITIONAL ON THE FILE COMPILING; against
the annotation set it is 528/600.

The cause is a scissor, and each blade is solved by the blade that fails:

  solc 0.8.19 / 0.7.6   have settings.stopAfter='parsing', so unresolved imports are harmless,
                        but their parsers REJECT 0.4-era grammar (nameless `function()`
                        fallbacks, `function f() constant`, `throw`, `var`, `finney`).
  solc 0.4.11 / 0.4.12  have the 0.4 parser, but no stopAfter, so standard-json invokes the
                        import read callback and dies: "Source "X.sol" not found: Unknown
                        exception in read callback" - DAppSCAN-source does not vendor the
                        dependencies (zeppelin-solidity, @openzeppelin, @0x, @aragon are all
                        bare imports with no file in the tree).

So: supply one empty `sources` entry per import target - standard-json then resolves the
import from the map and the callback never fires - and down-convert the handful of 0.4-era
tokens that only the PARSER cares about, so 0.8.19 accepts the file.

THE BYTE-PRESERVING CONTRACT
----------------------------
Every rewrite here keeps the exact byte length of what it replaces, so solc `src` offsets and
line numbers stay valid. This is the same contract blank_comments_keep_bytes already honours in
the cleaning stage, and `downconv` asserts it.

That is what makes the semantics-destroying rewrites safe. `gas` -> `0`, `var` -> blank and
`callvalue` -> `0` change what the code MEANS. They are only ever used to obtain function
spans: the AST from this path is already marked parse_only=True (no types, no
referencedDeclaration), and the rules read the ORIGINAL cleaned text, never this one. Nothing
downstream of spans sees the down-converted bytes.

Measured on the 81: 0 -> 45 files with an AST from fallback/constant/throw alone; the rest of
the rewrites here close the blockers that remained (13 `public constant`, 8 `var`, 6 `finney`,
6 assembly builtins, 2 reserved words).
"""
import os
import re
import json
import subprocess

# --- the rewrites -----------------------------------------------------------------------

# pre-0.6 nameless fallback: `function ()` -> `fallback ()`, padded to the same width
_FALLBACK = re.compile(r'\bfunction(\s*)\((\s*)\)')
# `constant` as function mutability (removed in 0.5). Only where a return clause or body
# follows, so a state variable `uint constant X = 1` is left alone.
_FN_CONSTANT = re.compile(r'\bconstant\b'
                          r'(?=(?:\s+(?:public|private|internal|external|payable|pure|view))*'
                          r'\s*(?:returns\b|\{))')
# `throw;` -> an empty block, which is a valid statement of the same width
_THROW = re.compile(r'\bthrow\s*;')
# `var x = e;` -> ` x = e;` (assignment to an unresolved name parses fine without analysis)
# and `var (a, b) = e;` -> ` (a, b) = e;`, a tuple assignment, which is valid outright.
_VAR = re.compile(r'\bvar\b(?=\s*[({A-Za-z_])')
# denominations removed in 0.7
_DENOM = re.compile(r'\b(finney|szabo)\b')
# words 0.8 reserves that 0.4-era code used as identifiers. Yul keywords (let, in, of, case,
# switch, default, match, byte) are deliberately NOT here: they are valid inside assembly.
_RESERVED = ('supports', 'apply', 'alias', 'partial', 'sealed', 'copyof', 'define',
             'implements', 'macro', 'promise', 'reference', 'relocatable', 'sizeof',
             'typedef', 'typeof', 'mutable', 'auto', 'final', 'inline')
_RESERVED_RE = re.compile(r'\b(%s)\b' % '|'.join(_RESERVED))
# Yul builtins that 0.4-era assembly used bare and 0.8 requires to be called
_ASM_BUILTIN = re.compile(r'\b(gas|caller|callvalue|calldatasize|returndatasize|origin|gasprice|'
                          r'coinbase|timestamp|number|difficulty|gaslimit|codesize|selfbalance|'
                          r'chainid|basefee)\b(?!\s*\()')
_ASSEMBLY = re.compile(r'\bassembly\b\s*(?:"[^"]*"\s*)?\{')
_PRAGMA_LINE = re.compile(r'^[ \t]*pragma\s+[^;\n]*;', re.M)
_IMPORT = re.compile(r'^\s*import\s+(?:\{[^}]*\}\s*from\s*)?["\']([^"\']+)["\']', re.M)


def _blank(n):
    return ' ' * n


def _assembly_spans(s):
    """Byte ranges of assembly bodies, by brace matching. Comments are already blanked by the
    cleaning stage, so braces inside them cannot be hit; string literals are skipped here."""
    out = []
    for m in _ASSEMBLY.finditer(s):
        i = m.end() - 1
        depth = 0
        j = i
        n = len(s)
        while j < n:
            c = s[j]
            if c == '"' or c == "'":
                q = c
                j += 1
                while j < n and s[j] != q:
                    j += 2 if s[j] == '\\' else 1
            elif c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    out.append((i, j))
                    break
            j += 1
    return out


def downconv(src):
    """Return (text, counts). len(text) == len(src) always; the assert is the contract."""
    n = {}

    def bump(k, by=1):
        n[k] = n.get(k, 0) + by

    def fb(m):
        bump('fallback')
        return 'fallback' + _blank(m.end() - m.start() - 10) + '()'

    s = _FALLBACK.sub(fb, src)

    def const(m):
        bump('constant')
        return 'view' + _blank(4)
    s = _FN_CONSTANT.sub(const, s)

    def thr(m):
        bump('throw')
        return '{' + _blank(m.end() - m.start() - 2) + '}'
    s = _THROW.sub(thr, s)

    def var(m):
        bump('var')
        return _blank(3)
    s = _VAR.sub(var, s)

    def den(m):
        bump('denom')
        return 'ether' + _blank(len(m.group(1)) - 5)
    s = _DENOM.sub(den, s)

    def res(m):
        bump('reserved')
        return m.group(1)[:-1] + '_'
    s = _RESERVED_RE.sub(res, s)

    # assembly builtins, inside assembly bodies only
    for lo, hi in _assembly_spans(s):
        body = s[lo:hi]

        def asm(m):
            bump('asm_builtin')
            return '0' + _blank(m.end() - m.start() - 1)
        s = s[:lo] + _ASM_BUILTIN.sub(asm, body) + s[hi:]

    # The version pragma must be widened or the parser refuses the file outright
    # ("Source file requires different compiler version"), which is what made the first
    # measurement of this module read 4/81 instead of 45/81. `pragma solidity ^0.4.8;`
    # becomes `pragma solidity *      ;`, same width.
    hits = list(_PRAGMA_LINE.finditer(s))
    for i, m in enumerate(hits):
        seg = m.group(0)
        if i == 0 and re.match(r'^[ \t]*pragma\s+solidity\b', seg):
            lead = len(seg) - len(seg.lstrip(' \t'))
            bump('pragma_wildcard')
            rep = seg[:lead] + 'pragma solidity *' + _blank(len(seg) - lead - 18) + ';'
        else:
            # a pragma after the first one is often a concatenated second file; inside a
            # contract body it is a parse error on its own
            bump('extra_pragma')
            rep = _blank(len(seg))
        assert len(rep) == len(seg)
        s = s[:m.start()] + rep + s[m.end():]

    s = s.replace('﻿', ' ') if '﻿' in s else s   # BOM: solc rejects it outright
    assert len(s) == len(src), 'downconv broke the byte-preserving contract'
    return s, n


# --- obtaining the AST ------------------------------------------------------------------

PARSE_VERSIONS = ('0.8.19', '0.7.6', '0.4.12', '0.4.11')


def _vt(v):
    return tuple(int(x) for x in v.split('.')[:3])


def _exe(v):
    try:
        from solcx.install import get_executable
        return str(get_executable(v))
    except Exception:
        pass
    d = os.environ.get('SOLC_BIN_DIR')
    p = os.path.join(d, 'solc-v' + v) if d else None
    return p if p and os.path.exists(p) else None


def ast_for(src, versions=PARSE_VERSIONS, timeout=120):
    """Parse-only AST for `src`, down-converted and with imports stubbed.

    Returns (compiled_dict, version) shaped like compile_with_correct_solidity_version, with
    parse_only=True on every entry, or (None, None)."""
    dc, _n = downconv(src)
    stubs = sorted(set(_IMPORT.findall(dc)))
    for v in versions:
        exe = _exe(v)
        if not exe:
            continue
        legacy = _vt(v) < (0, 8, 0)
        st = {'outputSelection': {'*': {'': ['ast', 'legacyAST'] if legacy else ['ast']}}}
        if _vt(v) >= (0, 7, 2):
            st['stopAfter'] = 'parsing'
        sources = {'<stdin>': {'content': dc}}
        for s in stubs:
            sources[s] = {'content': ''}
        try:
            p = subprocess.run([exe, '--standard-json'],
                               input=json.dumps({'language': 'Solidity', 'sources': sources,
                                                 'settings': st}),
                               capture_output=True, text=True, timeout=timeout)
            out = json.loads(p.stdout)
        except Exception:
            continue
        ent = (out.get('sources') or {}).get('<stdin>') or {}
        ast = ent.get('legacyAST') if legacy else ent.get('ast')
        if not ast:
            continue
        if isinstance(ast, dict):
            if ast.get('absolutePath') not in (None, '<stdin>'):
                ast['absolutePath'] = '<stdin>'
            at = ast.get('attributes')
            if isinstance(at, dict) and 'absolutePath' in at:
                at['absolutePath'] = '<stdin>'
        names = []
        for node in (ast.get('nodes') or ast.get('children') or []):
            if node.get('nodeType', node.get('name')) == 'ContractDefinition':
                names.append(node.get('name') if 'nodeType' in node
                             else (node.get('attributes') or {}).get('name'))
        res = {}
        for nm in [x for x in names if x] or ['_parse_only']:
            res['<stdin>:' + nm] = {'ast': ast, 'abi': [], 'bin': '', 'metadata': '',
                                    'opcodes': '', 'parse_only': True}
        return res, v
    return None, None
