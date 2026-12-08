import re
from packaging import version
import solcx
from solcx.exceptions import SolcError, SolcInstallationError
import pandas as pd
import math
from collections import Counter
from typing import Dict, List, Optional, Tuple, Any
from functools import lru_cache
import hashlib
import logging
# Setup logging
logger = logging.getLogger(__name__)
# CONSTANTS (unchanged)
opcode_list = ['STOP', 'ADD', 'MUL', 'SUB', 'DIV', 'SDIV', 'MOD', 'SMOD', 'ADDMOD', 'MULMOD', 'EXP', 'SIGNEXTEND',
                 'LT', 'GT', 'SLT', 'SGT', 'EQ', 'ISZERO', 'AND', 'OR', 'XOR', 'NOT', 'BYTE', 'SHL', 'SHR', 'SAR',
                 'SHA3', 'ADDRESS', 'BALANCE', 'ORIGIN', 'CALLER', 'CALLVALUE', 'CALLDATALOAD', 'CALLDATASIZE',
                 'CALLDATACOPY', 'CODESIZE', 'CODECOPY', 'GASPRICE', 'EXTCODESIZE', 'EXTCODECOPY', 'RETURNDATASIZE',
                 'RETURNDATACOPY', 'BLOCKHASH', 'COINBASE', 'TIMESTAMP', 'NUMBER', 'DIFFICULTY', 'GASLIMIT', 'POP',
                 'MLOAD', 'MSTORE', 'MSTORE8', 'SLOAD', 'SSTORE', 'JUMP', 'JUMPI', 'PC', 'MSIZE', 'GAS', 'JUMPDEST',
                 'PUSH1', 'PUSH2', 'PUSH3', 'PUSH4', 'PUSH5', 'PUSH6', 'PUSH7', 'PUSH8', 'PUSH9', 'PUSH10', 'PUSH11',
                 'PUSH12', 'PUSH13', 'PUSH14', 'PUSH15', 'PUSH16', 'PUSH17', 'PUSH18', 'PUSH19', 'PUSH20', 'PUSH21',
                 'PUSH22', 'PUSH23', 'PUSH24', 'PUSH25', 'PUSH26', 'PUSH27', 'PUSH28', 'PUSH29', 'PUSH30', 'PUSH31',
                 'PUSH32', 'DUP1', 'DUP2', 'DUP3', 'DUP4', 'DUP5', 'DUP6', 'DUP7', 'DUP8', 'DUP9', 'DUP10', 'DUP11',
                 'DUP12', 'DUP13', 'DUP14', 'DUP15', 'DUP16', 'SWAP1', 'SWAP2', 'SWAP3', 'SWAP4', 'SWAP5', 'SWAP6',
                 'SWAP7', 'SWAP8', 'SWAP9', 'SWAP10', 'SWAP11', 'SWAP12', 'SWAP13', 'SWAP14', 'SWAP15', 'SWAP16',
                 'LOG0', 'LOG1', 'LOG2', 'LOG3', 'LOG4', 'CREATE', 'CALL', 'CALLCODE', 'RETURN', 'DELEGATECALL',
                 'STATICCALL', 'REVERT', 'INVALID', 'SELFDESTRUCT']
bytecode_list = ['_','$','<','>',':','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f',
                 'A','B','C','D','E','F','G','g','h','H','i','I','J','k','K','S','s','T','t','n','N',
                 'M','m','O','o','P','p','R','r','x','L','l', 'Q','q','u','v','U','Z','w','W','X','Y','y']
# COMPILATION CACHE
class CompilationCache:
    """
    Thread-safe compilation cache to avoid redundant compilations.
    Caches compilation results using source code hash as key.
    Provides statistics on cache hits/misses for monitoring.
    """
    def __init__(self, max_size: int = 1000):
        """
        Initialize compilation cache.
        Args:
            max_size: Maximum number of cached compilations (default 1000)
        """
        self._cache: Dict[str, Tuple[Optional[Dict], str]] = {}
        self._max_size = max_size
        self._stats = {
            'hits': 0,
            'misses': 0,
            'compilations': 0,
            'evictions': 0
        }
    def _hash_code(self, source_code: str) -> str:
        """Generate hash for source code"""
        return hashlib.sha256(source_code.encode('utf-8')).hexdigest()
    def get(self, source_code: str) -> Optional[Tuple[Optional[Dict], str]]:
        """
        Get cached compilation result.
        Args:
            source_code: Solidity source code
        Returns:
            Tuple of (compiled_source, version_str) if cached, None otherwise
        """
        code_hash = self._hash_code(source_code)
        if code_hash in self._cache:
            self._stats['hits'] += 1
            return self._cache[code_hash]
        self._stats['misses'] += 1
        return None
    def put(self, source_code: str, compiled_source: Optional[Dict], version_str: str):
        """
        Cache compilation result.
        Args:
            source_code: Solidity source code
            compiled_source: Compiled contract data
            version_str: Solidity version used
        """
        code_hash = self._hash_code(source_code)
        # Evict oldest entry if cache is full
        if len(self._cache) >= self._max_size:
            # Remove first (oldest) entry
            oldest_key = next(iter(self._cache))
            del self._cache[oldest_key]
            self._stats['evictions'] += 1
        self._cache[code_hash] = (compiled_source, version_str)
        self._stats['compilations'] += 1
    def get_stats(self) -> Dict[str, int]:
        """Get cache statistics"""
        total_requests = self._stats['hits'] + self._stats['misses']
        hit_rate = (self._stats['hits'] / total_requests * 100) if total_requests > 0 else 0
        return {
            **self._stats,
            'total_requests': total_requests,
            'hit_rate_percent': hit_rate,
            'cache_size': len(self._cache)
        }
    def clear(self):
        """Clear cache"""
        self._cache.clear()
        self._stats = {k: 0 for k in self._stats.keys()}
# Global compilation cache instance
_global_compilation_cache = CompilationCache(max_size=1000)
# Ban patch CUOI CUNG, on dinh cua tung nhanh minor Solidity (lich su co
# dinh, an toan de hardcode) — dung de chon "ban cao nhat con hop le" khi
# pragma la 1 KHOANG thay vi lay can duoi mu quang.
_LATEST_PATCH_BY_MINOR = {
    (0, 4): (0, 4, 26),
    (0, 5): (0, 5, 17),
    (0, 6): (0, 6, 12),
    (0, 7): (0, 7, 6),
    (0, 8): (0, 8, 19),
}


def _resolve_pragma_version(pragma_text: str, default_version: str) -> str:
    """
    Chon version solc tot nhat cho 1 dong pragma.

    FIX (2026-08-13): logic cu chi lay CON SO DAU TIEN dang x.y.z trong
    pragma text, nen voi pragma dang KHOANG nhu ">=0.4.22 <0.6.0" luon lay
    can duoi (0.4.22) -> compile fail voi code dung syntax moi hon (vd
    'calldata' cho function param, chi co tu 0.5.0 tro len).

    Fix: neu pragma co can tren dang loai tru (vd "< 0.6.0"), chon ban PATCH
    CUOI CUNG cua nhanh minor hop le cao nhat con nam duoi can tren do, thay
    vi can duoi cua khoang.
    """
    tokens = re.findall(r'([<>=^~]*)\s*(\d+\.\d+\.\d+)', pragma_text)
    if not tokens:
        return default_version

    def to_tuple(v):
        return tuple(int(p) for p in v.split('.'))

    upper_excl = None  # can tren dang loai tru (<)
    lower = None        # can duoi (>=, >, ^, ~, hoac pin chinh xac)
    all_versions = [to_tuple(v) for _, v in tokens]

    for op, v in tokens:
        t = to_tuple(v)
        if op == '<':
            if upper_excl is None or t < upper_excl:
                upper_excl = t
        else:
            if lower is None or t > lower:
                lower = t

    if upper_excl is not None:
        major, minor, patch = upper_excl
        if patch == 0:
            # X.Y.0 bi loai tru -> nhanh hop le cao nhat la (X, Y-1)
            target_minor = (major, minor - 1) if minor > 0 else (major - 1, 99)
        else:
            # X.Y.Z (Z>0) bi loai tru -> van thuoc nhanh (X, Y)
            target_minor = (major, minor)
        candidate = _LATEST_PATCH_BY_MINOR.get(target_minor)
        if candidate and (lower is None or candidate >= lower):
            return '.'.join(str(p) for p in candidate)
    # Khong co can tren dang loai tru, hoac khong tim duoc candidate hop le
    # -> giu hanh vi cu (dung version dau tien tim thay trong pragma).
    return '.'.join(str(p) for p in all_versions[0])


# (2026-11-10) Cac ham duoi day xet TAT CA dong `pragma solidity` cua file, khong
# chi dong dau: file gop nhieu file con (flatten, hoac JSON nhieu file cua
# Etherscan da boc) thuong tron pragma, vd `^0.5.2` + `0.5.7` -> ban 0.5.2 chon
# theo dong dau bi dong thu hai tu choi.
_SOLIDITY_PRAGMA_RE = re.compile(r'pragma\s+solidity\s*([^;]+);')
_FIRST_PATCH_BY_MINOR = {(0, 4): 11}  # duoi 0.4.11 pipeline khong ho tro


def _known_solc_versions() -> List[Tuple[int, int, int]]:
    return [(major, minor, patch)
            for (major, minor), last in sorted(_LATEST_PATCH_BY_MINOR.items())
            for patch in range(_FIRST_PATCH_BY_MINOR.get((major, minor), 0), last[2] + 1)]


def _pragma_allows(pragma_text: str, candidate: Tuple[int, int, int]) -> bool:
    """True neu `candidate` thoa moi rang buoc x.y.z trong 1 dong pragma."""
    for op, v in re.findall(r'([<>=^~]*)\s*(\d+\.\d+\.\d+)', pragma_text):
        t = tuple(int(p) for p in v.split('.'))
        if op in ('^', '~'):
            ok = t <= candidate and candidate[:2] == t[:2]
        elif op == '>=':
            ok = candidate >= t
        elif op == '>':
            ok = candidate > t
        elif op == '<=':
            ok = candidate <= t
        elif op == '<':
            ok = candidate < t
        else:  # '', '=': pin chinh xac
            ok = candidate == t
        if not ok:
            return False
    return True


def _versions_allowed_by_all_pragmas(source_code: str) -> List[str]:
    """Cac ban solc (tang dan) thoa MOI dong pragma solidity cua file; [] neu
    file khong co pragma hoac cac pragma mau thuan nhau."""
    return _versions_allowed_by_pragmas(set(_SOLIDITY_PRAGMA_RE.findall(source_code)))


def _versions_allowed_by_pragmas(pragmas) -> List[str]:
    if not pragmas:
        return []
    return ['.'.join(str(p) for p in c) for c in _known_solc_versions()
            if all(_pragma_allows(p, c) for p in pragmas)]


def neutralize_conflicting_pragmas(source_code: str) -> str:
    """
    (2026-11-10) ~15% file BCCC-SCsVul-2024 (63% DenialOfService, ~50%
    CallToUnknown, ~43% Reentrancy, ~24% WeakAccessMod tren mau 400 file/lop)
    co 1 khoi contract bi CHEN them o cuoi kem pragma rieng ma khong ban solc
    nao thoa cung voi pragma goc - thuong la ban khong ton tai: `^0.5.24`,
    `^0.6.24`, `^0.3.0`. solc tu choi ca file -> mat AST cua toan bo file.
    Duyet cac dong pragma theo thu tu: giu dong con thoa duoc cung cac dong da
    giu, thay dong mau thuan bang khoang trang CUNG DO DAI (offset/so dong
    khong doi, nhu neutralize_unresolvable_imports). Pragma dau file - cua ma
    goc - vi vay duoc uu tien. File khong mau thuan duoc tra ve nguyen ven.
    """
    matches = list(_SOLIDITY_PRAGMA_RE.finditer(source_code))
    if not matches or _versions_allowed_by_pragmas({m.group(1) for m in matches}):
        return source_code
    kept, out, last = [], [], 0
    for m in matches:
        if _versions_allowed_by_pragmas(set(kept + [m.group(1)])):
            kept.append(m.group(1))
            continue
        out.append(source_code[last:m.start()])
        out.append(''.join(ch if ch == '\n' else ' ' for ch in m.group(0)))
        last = m.end()
    out.append(source_code[last:])
    return ''.join(out)



# ---------------------------------------------------------------------------
# (2026-11-13, PIPELINE_FIX_V3) FALLBACK CHON BAN SOLC khi 2 lan thu dau that bai.
# Do tren 2323 file nhan tay: 14,7% khong bien dich duoc, ~80% trong so do la do
# CHON SAI BAN chu khong phai ma hong: pragma rong kieu `>=0.4.0 <0.9.0` (Salzano
# gan cho bo Zeus) -> chon 0.8.19 cho ma 0.4 (`throw`, ham `constant`, constructor
# trung ten contract...); `>=0.5.11` -> 0.8.19 cho ma 0.5; pin `0.6.2`/`0.8.17` ->
# ban do khong co trong SOLC_BIN_DIR. Chi chay khi 2 lan dau THAT BAI nen file
# dang bien dich duoc giu nguyen ket qua (cung ban solc, cung AST).
#   Buoc 1: moi nhanh minor ma pragma cho phep (ban patch cuoi da cai), thu tu theo
#           dau hieu cu phap cu/moi trong ma; them vai ban 0.4 thap hon.
#   Buoc 2: ban da cai GAN pragma nhat (cung minor truoc) voi rang buoc pragma
#           duoc viet lai thanh `*` + dau cach CUNG DO DAI (offset/so dong khong doi,
#           AST van co PragmaDirective). Chi doi lua chon trinh bien dich, khong
#           them/bot cau lenh nao.
# Tat: PIPELINE_FIX_V3=0 (mac dinh) -> hanh vi cu.
# ---------------------------------------------------------------------------
import os as _os_fixv3
_FIXV3_COMPILE = _os_fixv3.environ.get('PIPELINE_FIX_V3', '0') == '1'
_FIXV3_MAX_TRIES = 14
_FIXV3_LEGACY_RE = re.compile(
    r'\bthrow\s*;|\bsuicide\s*\(|\bsha3\s*\(|\bvar\s+[A-Za-z_(]|\)\s*(?:public\s+|external\s+|internal\s+|private\s+)?constant\b'
    r'|\bmsg\.gas\b|\bcallcode\s*\(|\bblock\.blockhash\s*\(|\bfunction\s*\(\s*\)\s*(?:payable\s*)?\{')
_FIXV3_MODERN_RE = re.compile(
    r'\b(?:abstract\s+contract\b|override\b|virtual\b|receive\s*\(\s*\)|fallback\s*\(\s*\)|unchecked\s*\{|immutable\b|calldata\b|emit\s+\w|constructor\s*\()'
    r'|\bpayable\s*\(|\btype\s*\(\s*\w+\s*\)\s*\.')


def _fixv3_vt(v):
    return tuple(int(p) for p in str(v).split('.'))


def _fixv3_installed():
    try:
        return sorted({str(v) for v in solcx.get_installed_solc_versions()}, key=_fixv3_vt)
    except Exception:
        return []


_FIXV4_COMMENTS = _os_fixv3.environ.get('PIPELINE_FIX_V4', '0') == '1'   # (2026-12-07) string-aware stripper (comment_lexer.py)


def _fixv3_strip_comments(src: str) -> str:
    if _FIXV4_COMMENTS:
        from comment_lexer import replace_comments
        return replace_comments(src, lambda c, blk: ' ')
    return re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', ' ', src)


def _fixv3_candidate_versions(source_code: str, installed: List[str]) -> List[str]:
    """Buoc 1: cac ban DA CAI ma moi pragma cho phep, 1 ban/nhanh minor (patch cao
    nhat) theo thu tu uu tien, roi vai ban 0.4 thap hon (0.4.24, 0.4.18, 0.4.11)."""
    pragmas = set(_SOLIDITY_PRAGMA_RE.findall(source_code))
    inside = [v for v in installed if all(_pragma_allows(p, _fixv3_vt(v)) for p in pragmas)] if pragmas else list(installed)
    by_minor = {}
    for v in inside:
        by_minor.setdefault(_fixv3_vt(v)[:2], []).append(v)
    code = _fixv3_strip_comments(source_code)
    legacy = len(_FIXV3_LEGACY_RE.findall(code))
    modern = len(_FIXV3_MODERN_RE.findall(code))
    minors = sorted(by_minor, reverse=not (legacy > modern or (not pragmas and legacy >= modern)))
    out = [by_minor[m][-1] for m in minors]
    for extra in ('0.4.24', '0.4.18', '0.4.11'):
        if extra in inside and extra not in out:
            out.append(extra)
    return out


def _fixv3_wildcard_pragmas(source_code: str) -> str:
    """Viet lai rang buoc moi dong `pragma solidity X;` thanh `*` + dau cach (cung do
    dai, giu '\\n') de 1 ban solc nam ngoai khoang pragma van chiu bien dich."""
    def _sub(m):
        body = m.group(1)
        return m.group(0)[:m.start(1) - m.start(0)] + '*' + ''.join(ch if ch in '\r\n' else ' ' for ch in body[1:]) + ';'
    return _SOLIDITY_PRAGMA_RE.sub(_sub, source_code)


def _fixv3_nearby_versions(source_code: str, installed: List[str]) -> List[str]:
    """Buoc 2: ban da cai gan can duoi pragma nhat: cung minor (gan patch nhat) truoc,
    roi patch cuoi cua cac minor lan can."""
    m = _SOLIDITY_PRAGMA_RE.search(source_code)
    nums = re.findall(r'(\d+\.\d+\.\d+)', m.group(1)) if m else []
    if not nums:
        return []
    t = _fixv3_vt(nums[0])
    same = sorted((v for v in installed if _fixv3_vt(v)[:2] == t[:2]),
                  key=lambda v: (abs(_fixv3_vt(v)[2] - t[2]), _fixv3_vt(v)[2] < t[2]))
    others = {}
    for v in installed:
        if _fixv3_vt(v)[:2] != t[:2]:
            others[_fixv3_vt(v)[:2]] = v   # patch cao nhat moi minor
    near = sorted(others, key=lambda mm: (abs((mm[1] - t[1])), mm < t[:2]))
    return same[:3] + [others[mm] for mm in near[:2]]


def _fixv3_comment_string_spans(src: str):
    """(start, end, kind) cua moi chu thich ('//', '/*') va chuoi ('"', "'") - quet tuyen tinh."""
    spans, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == '/' and src.startswith('//', i):
            j = src.find('\n', i); j = n if j < 0 else j
            spans.append((i, j, '//')); i = j; continue
        if c == '/' and src.startswith('/*', i):
            j = src.find('*/', i + 2); j = n if j < 0 else j + 2
            spans.append((i, j, '/*')); i = j; continue
        if c in '"\'':
            j = i + 1
            while j < n and src[j] != c and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            j = min(j + 1, n)
            spans.append((i, j, c)); i = j; continue
        i += 1
    return spans


def _fixv3_mask_comments_strings(src: str) -> str:
    """Ban sao CUNG DO DAI, chu thich + noi dung chuoi thay bang dau cach (giu '\\r\\n')."""
    out = list(src)
    for a, b, _k in _fixv3_comment_string_spans(src):
        for k in range(a, b):
            if out[k] not in '\r\n':
                out[k] = ' '
    return ''.join(out)


def _fixv3_neutralize_natspec(src: str) -> str:
    """`///` -> `// `, `/**` -> `/* ` (cung do dai): solc 0.4 kiem tra NatSpec
    (`Documented parameter "x" not found`, `End of tag @return not found`) va tu choi
    CA FILE vi 1 chu thich. Chi doi chu thich, khong doi cau lenh nao."""
    out = list(src)
    for a, b, k in _fixv3_comment_string_spans(src):
        if k == '//' and src.startswith('///', a):
            out[a + 2] = ' '
        elif k == '/*' and src.startswith('/**', a) and not src.startswith('/**/', a):
            out[a + 2] = ' '
    return ''.join(out)


_FIXV3_PLACEHOLDER_RE = re.compile(r'(?<![\w$])_(?![\w$])(?=\s*\})')


def _fixv3_fix_placeholders(src: str) -> str:
    """Placeholder modifier `_` khong co `;` (cu phap < 0.4.0) ma fix_legacy_modifier_
    placeholder() bo qua: `throw; _}`, `owner)_\\n  }`. Them `;` bang 1 ky tu trang
    CANH `_` (sau `_`: thay khoang trang dau tien khong phai xuong dong; truoc `_`:
    doi `_` lui 1 cot). Do dai va so dong giu nguyen; khong co cho trong -> bo qua."""
    mask = _fixv3_mask_comments_strings(src)
    out = list(src)
    for m in _FIXV3_PLACEHOLDER_RE.finditer(mask):
        p = m.start()
        j = p + 1
        while j < len(mask) and mask[j] in '\r\n':
            j += 1
        if j < len(mask) and mask[j] in ' \t':
            out[j] = ';'
        elif p > 0 and mask[p - 1] in ' \t':
            out[p - 1], out[p] = '_', ';'
    return ''.join(out)


_FIXV3_CODEGEN_ERR_RE = re.compile(r'Stack too deep|Unbalanced stack|InternalCompilerError|CompilerError|CodeGenerationError')


def _fixv3_fallback_compile(source_code: str, tried) -> Optional[Tuple[Dict, str]]:
    installed = _fixv3_installed()
    if not installed:
        return None
    tried = {(str(v), 0) for v in tried if v}
    cands = _fixv3_candidate_versions(source_code, installed)
    variants = [source_code]                              # 0: nguyen ban
    fixed = _fixv3_fix_placeholders(_fixv3_neutralize_natspec(source_code))
    if fixed != source_code:
        variants.append(fixed)                            # 1: + NatSpec/placeholder
    plan = [(v, 0) for v in cands] + [(v, 1) for v in cands[:4] if len(variants) > 1]
    if _SOLIDITY_PRAGMA_RE.search(source_code):
        variants.append(_fixv3_wildcard_pragmas(variants[-1]))   # 2: + pragma `*`
        plan += [(v, len(variants) - 1) for v in _fixv3_nearby_versions(source_code, installed)]
    n, codegen = 0, []
    for v, k in plan:
        if (v, k) in tried:
            continue
        tried.add((v, k))
        n += 1
        if n > _FIXV3_MAX_TRIES:
            break
        try:
            solcx.set_solc_version(v)
            compiled = solcx.compile_source(variants[k], output_values=["abi", "bin", "ast", "metadata", "opcodes"])
            return compiled, v
        except Exception as e:
            if _FIXV3_CODEGEN_ERR_RE.search(str(getattr(e, 'stderr_data', None) or e)):
                codegen.append((v, k))
    # Loi SINH MA (stack too deep, ...) chi xay ra khi xuat bytecode; AST da hop le ->
    # bien dich lai chi lay abi+ast, bin/opcodes/metadata de chuoi rong.
    for v, k in codegen[:2]:
        try:
            solcx.set_solc_version(v)
            compiled = solcx.compile_source(variants[k], output_values=["abi", "ast"])
            for entry in compiled.values():
                for key in ('bin', 'metadata', 'opcodes'):
                    entry.setdefault(key, '')
            return compiled, v
        except Exception:
            continue
    return None

# ---------------------------------------------------------------------------
# (2026-11-13, PIPELINE_FIX_V3 + PIPELINE_FIX_V3_PARSEONLY=1) AST CHI-PHAN-TICH-CU-PHAP cho file
# ma khong ban solc nao bien dich tron ven (loi ngu nghia: Undeclared identifier, so huu ty
# `1/100 ether`, modifier khong co `_`... - can solc < 0.4.11 khong co san). PDG chi can cu
# phap + src offset, khong can kieu. Chi 3 nhom ban tra AST khi phan tich ngu nghia that bai:
#   0.4.11 / 0.4.12 (standard-json van tra legacyAST) - parser 0.4, nhan `throw`, `constant`...
#   0.7.6 / 0.8.x  (settings.stopAfter = "parsing") - parser moi, tu choi cu phap 0.4.
# Uu tien ban hop voi pragma (0.4 -> 0.4.12, 0.4.11 truoc). Ket qua gan co 'parse_only': True,
# abi=[] va bin/opcodes/metadata rong: AST KHONG co typeDescriptions/referencedDeclaration day du.
# Mac dinh TAT (khong tinh vao ty le bien dich), bat bang PIPELINE_FIX_V3_PARSEONLY=1.
# ---------------------------------------------------------------------------
_FIXV3_PARSEONLY = _os_fixv3.environ.get('PIPELINE_FIX_V3_PARSEONLY', '0') == '1'
_FIXV3_PARSEONLY_VERSIONS = ('0.4.12', '0.4.11', '0.8.19', '0.7.6')


def _fixv3_solc_executable(v: str) -> Optional[str]:
    try:
        from solcx.install import get_executable   # py-solc-x that
        return str(get_executable(v))
    except Exception:
        pass
    d = getattr(solcx, '_BIN_DIR', None) or _os_fixv3.environ.get('SOLC_BIN_DIR')   # shim kiem thu
    p = _os_fixv3.path.join(d, 'solc-v' + v) if d else None
    return p if p and _os_fixv3.path.exists(p) else None


def _fixv3_parse_only_ast(source_code: str) -> Optional[Tuple[Dict, str]]:
    import json as _json, subprocess as _sp
    installed = set(_fixv3_installed())
    pragmas = set(_SOLIDITY_PRAGMA_RE.findall(source_code))
    old_ok = not pragmas or any(_pragma_allows(p, (0, 4, 26)) or _pragma_allows(p, (0, 4, 12)) for p in pragmas)
    order = [v for v in _FIXV3_PARSEONLY_VERSIONS if v in installed]
    if not old_ok:
        order = [v for v in order if not v.startswith('0.4.')] + [v for v in order if v.startswith('0.4.')]
    src = _fixv3_wildcard_pragmas(_fixv3_fix_placeholders(_fixv3_neutralize_natspec(source_code)))
    for v in order:
        exe = _fixv3_solc_executable(v)
        if not exe:
            continue
        modern = _fixv3_vt(v) >= (0, 7, 2)
        settings = {'outputSelection': {'*': {'': ['ast', 'legacyAST'] if _fixv3_vt(v) < (0, 8, 0) else ['ast']}}}
        if modern:
            settings['stopAfter'] = 'parsing'
        inp = {'language': 'Solidity', 'sources': {'<stdin>': {'content': src}}, 'settings': settings}
        try:
            p = _sp.run([exe, '--standard-json'], input=_json.dumps(inp), capture_output=True, text=True, timeout=120)
            out = _json.loads(p.stdout)
        except Exception:
            continue
        if any(e.get('severity') == 'error' and e.get('type') in ('ParserError', 'JSONError') for e in out.get('errors', [])):
            continue
        s = out.get('sources', {}).get('<stdin>', {})
        ast = s.get('legacyAST') if _fixv3_vt(v) < (0, 8, 0) else s.get('ast')
        if not ast:
            continue
        if 'absolutePath' in ast and ast.get('absolutePath') != '<stdin>':
            ast['absolutePath'] = '<stdin>'
        if isinstance(ast.get('attributes'), dict) and 'absolutePath' in ast['attributes']:
            ast['attributes']['absolutePath'] = '<stdin>'
        names = []
        for node in ast.get('nodes', ast.get('children', [])):
            if node.get('nodeType', node.get('name')) in ('ContractDefinition',):
                names.append(node.get('name') if 'nodeType' in node else (node.get('attributes') or {}).get('name'))
        result = {}
        for nm in [x for x in names if x] or ['_parse_only']:
            result['<stdin>:' + nm] = {'ast': ast, 'abi': [], 'bin': '', 'metadata': '', 'opcodes': '', 'parse_only': True}
        return result, v
    return None
# ORIGINAL COMPILATION FUNCTION (with caching added)
def compile_with_correct_solidity_version(source_code: str, use_cache: bool = True) -> Tuple[Optional[Dict], str]:
    """
    Compile Solidity source code with automatic version detection.
        NOW WITH CACHING: Checks cache before compiling
    Args:
        source_code: Solidity source code
        use_cache: Whether to use compilation cache (default True)
    Returns:
        Tuple of (compiled_source, version_str)
        compiled_source is None if compilation fails
    """
    # Check cache first
    if use_cache:
        cached_result = _global_compilation_cache.get(source_code)
        if cached_result is not None:
            return cached_result
    default_version = '0.4.24'
    version_str = default_version  # Initialize here for error case
    try:
        match = re.search(r'pragma\s+solidity\s*(.*?);', source_code)  # (2026-11-10) \s*: BCCC co nhieu file viet lien 'solidity^0.4.25'
        if not match:
            version_str = default_version
        else:
            version_str = _resolve_pragma_version(match.group(1), default_version)
            # Nhieu dong pragma khac nhau: ban chon theo dong dau phai thoa ca
            # cac dong con lai, neu khong lay ban thap nhat thoa tat ca.
            if len(set(_SOLIDITY_PRAGMA_RE.findall(source_code))) > 1:
                allowed = _versions_allowed_by_all_pragmas(source_code)
                if allowed and version_str not in allowed:
                    version_str = allowed[0]
            # Removing leading zeros from version components
            version_parts = version_str.split('.')
            version_str = '.'.join(str(int(part)) for part in version_parts)
            try:
                if version.parse(version_str) < version.parse("0.4.11"):
                    version_str = default_version
                elif "constructor" in source_code and version.parse(version_str) < version.parse("0.4.22"):
                    version_str = "0.4.22"
            except version.InvalidVersion:
                version_str = default_version
        installed_versions = solcx.get_installed_solc_versions()
        if version_str not in installed_versions:
            solcx.install_solc(version_str)
        solcx.set_solc_version(version_str)
        compiled = solcx.compile_source(
            source_code,
            output_values=["abi", "bin", "ast", "metadata", "opcodes"]
        )
        # Cache the result
        if use_cache:
            _global_compilation_cache.put(source_code, compiled, version_str)
        return compiled, version_str
    except (SolcError, SolcInstallationError) as e:
        # (2026-11-10) Thu lai 1 lan voi ban MOI NHAT ma pragma cho phep: can
        # duoi cua `^0.5.0` (0.5.0) tu choi ma hop le o cac ban 0.5.x sau (vd
        # mapping public co khoa kieu string). Chi chay khi lan dau that bai
        # nen khong doi ket qua cua file dang bien dich duoc.
        allowed = _versions_allowed_by_all_pragmas(source_code)
        if allowed and allowed[-1] != version_str:
            try:
                if allowed[-1] not in solcx.get_installed_solc_versions():
                    solcx.install_solc(allowed[-1])
                solcx.set_solc_version(allowed[-1])
                compiled = solcx.compile_source(
                    source_code,
                    output_values=["abi", "bin", "ast", "metadata", "opcodes"]
                )
                if use_cache:
                    _global_compilation_cache.put(source_code, compiled, allowed[-1])
                return compiled, allowed[-1]
            except (SolcError, SolcInstallationError):
                pass
        if _FIXV3_COMPILE:   # (2026-11-13) xem _fixv3_fallback_compile()
            fb = _fixv3_fallback_compile(source_code, [version_str] + (allowed[-1:] if allowed else []))
            if fb is not None:
                if use_cache:
                    _global_compilation_cache.put(source_code, fb[0], fb[1])
                return fb
        if _os_fixv3.environ.get('RULES_V10', '0') == '1':   # (2026-12-08) RULES_V10: type-checked AST without code generation
            # Full compiles ask for bin/opcodes, so large (e.g. import-flattened) sources fail in codegen ('stack too deep') and fell
            # back to parse-only although analysis succeeded. combined-json 'ast' only runs parsing + type checking.
            for _v in [version_str] + (allowed[-1:] if allowed else []):
                try:
                    if _v not in solcx.get_installed_solc_versions():
                        continue
                    solcx.set_solc_version(_v)
                    _c = solcx.compile_source(source_code, output_values=['ast'])
                    if _c:
                        for _k in _c:
                            _c[_k].setdefault('bin', ''); _c[_k].setdefault('abi', []); _c[_k].setdefault('metadata', ''); _c[_k].setdefault('opcodes', '')
                            _c[_k]['ast_only'] = True
                        if use_cache:
                            _global_compilation_cache.put(source_code, _c, _v)
                        return _c, _v
                except Exception:
                    pass
        if _FIXV3_COMPILE and _FIXV3_PARSEONLY:   # (2026-11-13) xem _fixv3_parse_only_ast()
            po = _fixv3_parse_only_ast(source_code)
            if po is not None:
                if use_cache:
                    _global_compilation_cache.put(source_code, po[0], po[1])
                return po
        # Cache failed compilation too (to avoid repeated attempts)
        if use_cache:
            _global_compilation_cache.put(source_code, None, version_str)
        return None, version_str
#OPTIMIZED FEATURE EXTRACTOR
class OptimizedFeatureExtractor:
    """
     OPTIMIZED: Extract ALL features from a SINGLE compilation.
        This class eliminates redundant compilations by:
        1. Compiling source code ONCE
        2. Extracting all features from cached compilation result
        3. Reusing the same compiled data for all feature types
    """
    def __init__(self, use_cache: bool = True, cache_instance: Optional[CompilationCache] = None):
        """
        Initialize optimized feature extractor.
        Args:
            use_cache: Whether to use compilation cache
            cache_instance: Custom cache instance (uses global cache if None)
        """
        self.use_cache = use_cache
        self.cache = cache_instance or _global_compilation_cache
    def extract_all_features(self, solidity_code: str) -> Dict[str, Any]:
        """
         MAIN METHOD: Extract ALL features from single compilation.
        This is the recommended way to extract features. It compiles the code
        once and extracts all feature types in a single pass.
        Args:
            solidity_code: Solidity source code
        Returns:
            Dictionary with all features:
            - ast_* : AST features (5 features)
            - len_list_* : ABI features (11 features)
            - STOP, ADD, MUL, ... : Opcode counts (145 features)
            - bytecode_* : Bytecode features (64 features)
            - contract_*, loc_*, func_* : Source-based features (15+ features)
        """
        # Step 1: Compile ONCE (or get from cache)
        compiled_source, version_str = compile_with_correct_solidity_version(
            solidity_code, 
            use_cache=self.use_cache
        )
        # Step 2: Extract all features from compilation result
        if compiled_source is None:
            # Return default features if compilation failed
            return self._get_default_features()
        try:
            contract_name = list(compiled_source.keys())[0]
            contract_data = compiled_source[contract_name]
            # Extract all features in parallel
            all_features = {}
            # 1. AST features (from compiled AST)
            all_features.update(self._extract_ast_features_from_compiled(contract_data['ast']))
            # 2. ABI features (from compiled ABI)
            all_features.update(self._extract_abi_features_from_compiled(contract_data['abi']))
            # 3. Opcode features (from compiled opcodes)
            all_features.update(self._count_opcodes_from_compiled(contract_data['opcodes']))
            # 4. Bytecode features (from compiled bytecode)
            all_features.update(self._extract_bytecode_features_from_compiled(contract_data['bin']))
            # 5. Source-based features (no compilation needed)
            all_features.update(self._extract_source_features(solidity_code))
            return all_features
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return self._get_default_features()
    # Internal feature extraction methods (from compiled data)
    def _extract_ast_features_from_compiled(self, ast: Dict) -> Dict[str, Any]:
        """Extract AST features from compiled AST"""
        try:
            return {
                'ast_len_exportedSymbols': len(ast.get('exportedSymbols', {})),
                'ast_id': ast['id'],
                'ast_nodetype': ast['nodeType'],
                'ast_src': ast['src'],
                'ast_len_nodes': len(ast['nodes'])
            }
        except Exception as e:
            return {
                'ast_len_exportedSymbols': 0,
                'ast_id': 0,
                'ast_nodetype': 0,
                'ast_src': 0,
                'ast_len_nodes': 0
            }
    def _extract_abi_features_from_compiled(self, abi: list) -> Dict[str, Any]:
        """Extract ABI features from compiled ABI"""
        try:
            list_constant = []
            list_input = []
            list_name = []
            list_output = []
            list_payable = []
            list_stateMut = []
            list_type = []
            for item in abi:
                list_constant.append(item.get('constant'))
                list_name.append(item.get('name'))
                list_payable.append(item.get('payable'))
                list_stateMut.append(item.get('stateMutability'))
                list_type.append(item.get('type'))
                list_output.append(len(item.get('outputs')) if item.get('outputs') else 0)
                list_input.append(len(item.get('inputs')) if item.get('inputs') else 0)
            return {
                'len_list_constant': len([i for i in list_constant if i is not None]),
                'len_list_name': len([i for i in list_name if i is not None]),
                'len_list_payable': len([i for i in list_payable if i is not None]),
                'len_list_stateMut': len([i for i in list_stateMut if i is not None]),
                'len_list_type': len([i for i in list_type if i is not None]),
                'len_non_zero_input': len([i for i in list_input if i != 0]),
                'len_list_input': sum(list_input),
                'len_zero_input': sum(list_input) - len([i for i in list_input if i != 0]),
                'len_non_zero_output': len([i for i in list_output if i != 0]),
                'len_list_output': sum(list_output),
                'len_zero_output': sum(list_output) - len([i for i in list_output if i != 0])
            }
        except Exception as e:
            return {
                'len_list_constant': 0,
                'len_list_name': 0,
                'len_list_payable': 0,
                'len_list_stateMut': 0,
                'len_list_type': 0,
                'len_non_zero_input': 0,
                'len_list_input': 0,
                'len_non_zero_output': 0,
                'len_list_output': 0,
                'len_zero_input': 0,
                'len_zero_output': 0
            }
    def _count_opcodes_from_compiled(self, opcodes_str: str) -> Dict[str, int]:
        """Count opcodes from compiled opcodes string"""
        try:
            opcodes = opcodes_str.split(' ')
            opcode_count = Counter(opcodes)
            # Include all opcodes, even those with count 0
            return {opcode: opcode_count.get(opcode, 0) for opcode in opcode_list}
        except Exception as e:
            return {opcode: 0 for opcode in opcode_list}
    def _extract_bytecode_features_from_compiled(self, bytecode: str) -> Dict[str, Any]:
        """Extract bytecode features from compiled bytecode"""
        try:
            # Bytecode character counts
            bytecode_count = Counter(bytecode)
            bytecode_features = {char: bytecode_count.get(char, 0) for char in bytecode_list}
            # Bytecode length and entropy
            bytecode_features['bytecode_len'] = len(bytecode)
            bytecode_features['bytecode_entropy'] = self._calculate_entropy(bytecode)
            return bytecode_features
        except Exception as e:
            features = {char: 0 for char in bytecode_list}
            features['bytecode_len'] = 0
            features['bytecode_entropy'] = 0
            return features
    def _extract_source_features(self, solidity_code: str) -> Dict[str, Any]:
        """Extract features from source code (no compilation needed)"""
        features = {}
        try:
            # Contract info
            contract_name_len, base_contract_len = extract_contract_info(solidity_code)
            features['contract_name_len'] = contract_name_len
            features['base_contract_len'] = base_contract_len
            # LOC metrics
            total_lines, code_lines, comment_lines, blank_lines = calculate_loc(solidity_code)
            features['total_lines'] = total_lines
            features['code_lines'] = code_lines
            features['comment_lines'] = comment_lines
            features['blank_lines'] = blank_lines
            # Solidity features
            delegatecall, callcode, call, send, transfer, selfdestruct, create, create2 = detect_solidity_features(solidity_code)
            features['delegatecall'] = delegatecall
            features['callcode'] = callcode
            features['call'] = call
            features['send'] = send
            features['transfer'] = transfer
            features['selfdestruct'] = selfdestruct
            features['create'] = create
            features['create2'] = create2
            # Duplicates
            features['num_duplicates'] = detect_duplicates(solidity_code)
            # Events
            features['num_events'] = extract_events(solidity_code)
            # Functional features
            num_functions, num_public_functions, num_if_statements, num_loops, num_external_calls = extract_functional_features(solidity_code)
            features['num_functions'] = num_functions
            features['num_public_functions'] = num_public_functions
            features['num_if_statements'] = num_if_statements
            features['num_loops'] = num_loops
            features['num_external_calls'] = num_external_calls
        except Exception as e:
            logger.error(f"Error extracting source features: {e}")
        return features
    @staticmethod
    def _calculate_entropy(bytecode: str) -> float:
        """Calculate entropy of bytecode"""
        try:
            data = bytes.fromhex(bytecode)
            frequencies = [float(data.count(byte)) / len(data) for byte in set(data)]
            entropy = - sum([freq * math.log(freq) / math.log(2.0) for freq in frequencies])
            return entropy
        except Exception:
            return 0.0
    def _get_default_features(self) -> Dict[str, Any]:
        """Get default feature values when compilation fails"""
        features = {}
        # AST features
        features.update({
            'ast_len_exportedSymbols': 0,
            'ast_id': 0,
            'ast_nodetype': 0,
            'ast_src': 0,
            'ast_len_nodes': 0
        })
        # ABI features
        features.update({
            'len_list_constant': 0,
            'len_list_name': 0,
            'len_list_payable': 0,
            'len_list_stateMut': 0,
            'len_list_type': 0,
            'len_non_zero_input': 0,
            'len_list_input': 0,
            'len_non_zero_output': 0,
            'len_list_output': 0,
            'len_zero_input': 0,
            'len_zero_output': 0
        })
        # Opcode features
        features.update({opcode: 0 for opcode in opcode_list})
        # Bytecode features
        features.update({char: 0 for char in bytecode_list})
        features.update({'bytecode_len': 0, 'bytecode_entropy': 0})
        # Source features
        features.update({
            'contract_name_len': 0,
            'base_contract_len': 0,
            'total_lines': 0,
            'code_lines': 0,
            'comment_lines': 0,
            'blank_lines': 0,
            'delegatecall': 0,
            'callcode': 0,
            'call': 0,
            'send': 0,
            'transfer': 0,
            'selfdestruct': 0,
            'create': 0,
            'create2': 0,
            'num_duplicates': 0,
            'num_events': 0,
            'num_functions': 0,
            'num_public_functions': 0,
            'num_if_statements': 0,
            'num_loops': 0,
            'num_external_calls': 0
        })
        return features
    def get_cache_stats(self) -> Dict[str, Any]:
        """Get compilation cache statistics"""
        return self.cache.get_stats()
#  CONVENIENCE FUNCTION
def extract_all_features_optimized(solidity_code: str) -> Dict[str, Any]:
    extractor = OptimizedFeatureExtractor()
    return extractor.extract_all_features(solidity_code)
# BACKWARD COMPATIBILITY: Keep all original functions
def extract_ast_features(solidity_code: str) -> pd.Series:
    features = {}
    try:
        compiled_source, version_str = compile_with_correct_solidity_version(solidity_code)
        if compiled_source is None:
            raise Exception("Compilation failed")
        contract_name = list(compiled_source.keys())[0]
        ast = compiled_source[contract_name]["ast"]
        features['ast_len_exportedSymbols'] = len(ast.get('exportedSymbols', {}))
        features['ast_id'] = ast['id']
        features['ast_nodetype'] = ast['nodeType']
        features['ast_src'] = ast['src']
        features['ast_len_nodes'] = len(ast['nodes'])
    except Exception as e:
        features = {
            'ast_len_exportedSymbols': 0,
            'ast_id': 0,
            'ast_nodetype': 0,
            'ast_src': 0,
            'ast_len_nodes': 0,
        }
    return pd.Series(features)
def extract_abi_features(solidity_code: str) -> pd.Series:

    features = {}
    try:
        compiled_source, version_str = compile_with_correct_solidity_version(solidity_code)
        if compiled_source is None:
            raise Exception("Compilation failed")
        contract_name = list(compiled_source.keys())[0]
        abi = compiled_source[contract_name]["abi"]
        list_constact = []
        list_input = []
        list_name = []
        list_output = []
        list_payable = []
        list_stateMut = []
        list_type = []
        for item in abi:
            list_constact.append(item.get('constant'))
            list_name.append(item.get('name'))
            list_payable.append(item.get('payable'))
            list_stateMut.append(item.get('stateMutability'))
            list_type.append(item.get('type'))
            list_output.append(len(item.get('outputs')) if item.get('outputs') else 0)
            list_input.append(len(item.get('inputs')) if item.get('inputs') else 0)
        features['len_list_constant'] = len([i for i in list_constact if i is not None])
        features['len_list_name'] = len([i for i in list_name if i is not None])
        features['len_list_payable'] = len([i for i in list_payable if i is not None])
        features['len_list_stateMut'] = len([i for i in list_stateMut if i is not None])
        features['len_list_type'] = len([i for i in list_type if i is not None])
        features['len_non_zero_input'] = len([i for i in list_input if i != 0])
        features['len_list_input'] = sum(list_input)
        features['len_zero_input'] = sum(list_input) - len([i for i in list_input if i != 0])
        features['len_non_zero_output'] = len([i for i in list_output if i != 0])
        features['len_list_output'] = sum(list_output)
        features['len_zero_output'] = sum(list_output) - len([i for i in list_output if i != 0])
    except Exception as e:
        features['len_list_constant'] = 0
        features['len_list_name'] = 0
        features['len_list_payable'] = 0
        features['len_list_stateMut'] = 0
        features['len_list_type'] = 0
        features['len_non_zero_input'] = 0
        features['len_list_input'] = 0
        features['len_non_zero_output'] = 0
        features['len_list_output'] = 0
        features['len_zero_input'] = 0
        features['len_zero_output'] = 0
    return pd.Series(features)
def count_opcodes(solidity_code: str) -> Dict[str, int]:
    opcode_count_features = {}
    try:
        compiled_source, version_str = compile_with_correct_solidity_version(solidity_code)
        if compiled_source is None:
            raise Exception("Compilation failed")
        contract_name = list(compiled_source.keys())[0]
        opcodes = compiled_source[contract_name]['opcodes'].split(' ')
        opcode_count = Counter(opcodes)
        for opcode in opcode_list:
            opcode_count_features[opcode] = opcode_count.get(opcode, 0)
        return opcode_count_features
    except Exception as e:
        return {opcode: 0 for opcode in opcode_list}
def calculate_entropy(bytecode: str) -> float:
    """Calculate entropy of bytecode (unchanged)"""
    data = bytes.fromhex(bytecode)
    frequencies = [float(data.count(byte)) / len(data) for byte in set(data)]
    entropy = - sum([freq * math.log(freq) / math.log(2.0) for freq in frequencies])
    return entropy
def extract_length_and_entropy(solidity_code: str) -> pd.Series:
    features = {}
    try:
        compiled_source, version_str = compile_with_correct_solidity_version(solidity_code)
        if compiled_source is None:
            raise Exception("Compilation failed")
        contract_name = list(compiled_source.keys())[0]
        bytecode = compiled_source[contract_name]['bin']
        features['bytecode_len'] = len(bytecode)
        features['bytecode_entropy'] = calculate_entropy(bytecode)
    except Exception as e:
        features['bytecode_len'] = 0
        features['bytecode_entropy'] = 0
    return pd.Series(features)
def count_bytecode(solidity_code: str) -> Dict[str, int]:
    bytecode_count_features = {}
    try:
        compiled_source, version_str = compile_with_correct_solidity_version(solidity_code)
        if compiled_source is None:
            raise Exception("Compilation failed")
        contract_name = list(compiled_source.keys())[0]
        bytecode = compiled_source[contract_name]['bin']
        bytecode_count = Counter(bytecode)
        for bytecode_char in bytecode_list:
            bytecode_count_features[bytecode_char] = bytecode_count.get(bytecode_char, 0)
        return bytecode_count_features
    except Exception as e:
        return {bytecode_char: 0 for bytecode_char in bytecode_list}
# HELPER FUNCTIONS (unchanged, no compilation needed)
def extract_contract_info(solidity_code: str) -> Tuple[int, int]:
    """Extract contract name and base contract lengths"""
    contract_match = re.search(r'contract\s+(\w+)', solidity_code)
    base_contract_match = re.search(r'is\s+(\w+)', solidity_code) if 'is' in solidity_code else None
    contract_name = contract_match.group(1) if contract_match else None
    base_contract = base_contract_match.group(1) if base_contract_match else None
    return len(contract_name) if contract_name else 0, len(base_contract) if base_contract else 0
def calculate_loc(solidity_code: str) -> Tuple[int, int, int, int]:
    """Calculate lines of code metrics"""
    solidity_code_lines = solidity_code.strip().split('\n')
    total_lines = len(solidity_code_lines)
    code_lines = len([line for line in solidity_code_lines if line.strip() != "" and not line.strip().startswith('//')])
    comment_lines = len([line for line in solidity_code_lines if line.strip().startswith('//')])
    blank_lines = total_lines - code_lines - comment_lines
    return total_lines, code_lines, comment_lines, blank_lines
def detect_solidity_features(solidity_code: str) -> Tuple[int, int, int, int, int, int, int, int]:
    """Detect usage of dangerous Solidity features"""
    delegatecall = len(re.findall(r'\.delegatecall\(', solidity_code))
    callcode = len(re.findall(r'\.callcode\(', solidity_code))
    call = len(re.findall(r'\.call\(', solidity_code))
    send = len(re.findall(r'\.send\(', solidity_code))
    transfer = len(re.findall(r'\.transfer\(', solidity_code))
    selfdestruct = len(re.findall(r'selfdestruct\(', solidity_code))
    create = len(re.findall(r'\.create\(', solidity_code))
    create2 = len(re.findall(r'\.create2\(', solidity_code))
    return delegatecall, callcode, call, send, transfer, selfdestruct, create, create2
def detect_duplicates(solidity_code: str) -> int:
    """Detect duplicate lines of code"""
    solidity_code_lines = solidity_code.strip().split('\n')
    duplicates = {}
    for line in solidity_code_lines:
        if line.strip() in duplicates:
            duplicates[line.strip()] += 1
        else:
            duplicates[line.strip()] = 1
    duplicates = {key: val for key, val in duplicates.items() if val > 1}
    return len(duplicates)
def extract_events(solidity_code: str) -> int:
    """Count event declarations"""
    events = len(re.findall(r'event\s+(\w+)', solidity_code))
    return events
def extract_functional_features(solidity_code: str) -> Tuple[int, int, int, int, int]:
    """Extract functional complexity features"""
    num_functions = len(re.findall(r'function\s+\w+', solidity_code))
    num_public_functions = len(re.findall(r'function\s+\w+\s*\(.*\)\s*public', solidity_code))
    num_if_statements = len(re.findall(r'\bif\b', solidity_code))
    num_loops = len(re.findall(r'\bfor\b|\bwhile\b', solidity_code))
    num_external_calls = len(re.findall(r'\.call\(|\.callcode\(|\.delegatecall\(', solidity_code))
    return num_functions, num_public_functions, num_if_statements, num_loops, num_external_calls
def flatten_series_to_dict(series):
    """Convert pandas Series to dict"""
    return series.to_dict() if isinstance(series, pd.Series) else series
def flatten_analysis_result(result: Dict) -> Dict:
    """Flatten nested analysis results"""
    flattened_result = {}
    for key, value in result.items():
        if isinstance(value, dict):
            flattened_result.update({f"{key}_{k}": v for k, v in value.items()})
        elif isinstance(value, tuple):
            for i, val in enumerate(value):
                flattened_result[f"{key}_{i}"] = val
        elif isinstance(value, pd.Series):
            flattened_result.update({f"{key}_{k}": v for k, v in flatten_series_to_dict(value).items()})
        else:
            flattened_result[key] = value
    return flattened_result
#  UTILITY FUNCTIONS
def get_compilation_cache_stats() -> Dict[str, Any]:
    return _global_compilation_cache.get_stats()
def clear_compilation_cache():
    """Clear the global compilation cache."""
    _global_compilation_cache.clear()
def print_compilation_cache_stats():
    """Print formatted compilation cache statistics."""
    stats = get_compilation_cache_stats()
    print("\n" + "="*60)
    print("COMPILATION CACHE STATISTICS")
    print("="*60)
    print(f"Cache hits:        {stats['hits']:,}")
    print(f"Cache misses:      {stats['misses']:,}")
    print(f"Actual compilations: {stats['compilations']:,}")
    print(f"Cache evictions:   {stats['evictions']:,}")
    print(f"Total requests:    {stats['total_requests']:,}")
    print(f"Hit rate:          {stats['hit_rate_percent']:.1f}%")
    print(f"Current cache size: {stats['cache_size']:,}")
    print("="*60)
    if stats['total_requests'] > 0:
        compilations_saved = stats['hits']
        time_saved_estimate = compilations_saved * 2  # Assume 2 seconds per compilation
        print(f"\nEstimated time saved: ~{time_saved_estimate:,} seconds")
        print(f"   ({compilations_saved:,} compilations avoided)")
    print()
# USAGE EXAMPLES
if __name__ == "__main__":
    print(__doc__)
    # Example Solidity code
    example_code = """
    pragma solidity ^0.8.0;
    contract Example {
        uint256 public value;
        function setValue(uint256 _value) public {
            value = _value;
        }
        function getValue() public view returns (uint256) {
            return value;
        }
    }
    """
    print("\n" + "="*60)
    print(" OPTIMIZED USAGE EXAMPLE")
    print("="*60)
    # NEW WAY (Recommended - 5-10x faster)
    print("\n Extract all features with single compilation")
    import time
    start = time.time()
    features = extract_all_features_optimized(example_code)
    elapsed_new = time.time() - start
    print(f"✓ Extracted {len(features)} features in {elapsed_new:.4f} seconds")
    print(f"✓ Features include: AST, ABI, Opcodes, Bytecode, Source metrics")
    # Show cache stats
    print_compilation_cache_stats()
    print("\n" + "="*60)
    print(" OLD WAY COMPARISON (Don't use)")
    print("="*60)
    # Clear cache for fair comparison
    clear_compilation_cache()
    #  (Slow - compiles 5 times)
    print("\n OLD WAY: Multiple compilations (5x slower)")
    start = time.time()
    ast_feat = extract_ast_features(example_code)      
    abi_feat = extract_abi_features(example_code)      
    opc_feat = count_opcodes(example_code)             
    bc_feat = count_bytecode(example_code)             
    len_ent = extract_length_and_entropy(example_code) 
    elapsed_old = time.time() - start
    print(f"Took {elapsed_old:.4f} seconds")
    print(f"{int(elapsed_old/elapsed_new)}x SLOWER than optimized version")
    print("\nRECOMMENDATION: Use extract_all_features_optimized() for best performance!")