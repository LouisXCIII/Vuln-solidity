#!/usr/bin/env python3
"""v11_repro — build dataset_v11-identical slices + token ids (see V11_REPRO_RECIPE.md).
Import this module BEFORE tokenizer / slicer modules: it pins the environment flags they read at import time.
    from v11_repro import normalize, slice_at, encode
"""
import os, re, sys, logging
_FLAGS = dict(PIPELINE_FIX_V3='1', PIPELINE_FIX_V3_PARSEONLY='1', PIPELINE_SLICE_TRIM='1', PIPELINE_INTERPROC_BUDGET='160',
              TOKENIZER_KEEP_OPS='1', TOKENIZER_KEEP_UNITS='1', TOKENIZER_V9_SPLIT_PUNCT='1', TOKENIZER_V9_RESERVED_EXT='1',
              TOKENIZER_V9_NUM_BUCKETS='0', TOKENIZER_V9_PRESERVED_CANON='0', TOKENIZER_V9_SEMANTIC_IDS='0',
              TOKENIZER_V9_MARKERS='0', VOCAB_V9_FROZEN='1')
for _k, _v in _FLAGS.items():
    if os.environ.get(_k, _v) != _v:
        raise RuntimeError('v11_repro: env %s=%s conflicts with the v11 recipe (%s)' % (_k, os.environ[_k], _v))
    os.environ[_k] = _v
if 'tokenizer' in sys.modules or 'anchor_slicing_integration' in sys.modules:
    raise RuntimeError('v11_repro must be imported before tokenizer/anchor_slicing_integration')
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
logging.disable(logging.WARNING)
import hashlib
import secondAnalyzer as SA
from label_unified_v9 import blank_comments_keep_bytes
from anchor_slicing_integration import AnchorBasedSlicingIntegration
from tokenizer import SolidityTokenizer, Config
VOCAB = os.path.join(HERE, 'external_benchmarks', 'vocab_v9', 'vocab_v9.json')
_tok = None; _slicer = None; _ast_cache = {}
# (2026-12-07) PIPELINE_FIX_V4=1 (default 0 = v11 recipe unchanged): normalize strips comments with the string-aware lexer
# (comment_lexer.py), so '//' or '/*' inside a string literal ("https://...") and '//***' no longer cut code. Same blanking:
# block comment -> its newlines, line comment -> ''.
FIX_V4 = os.environ.get('PIPELINE_FIX_V4', '0') == '1'
def strip_comments_v4(raw):
    """FIX_V4 comment stripping of normalize (before blank lines are dropped); line count of `raw` is preserved."""
    from comment_lexer import replace_comments
    return replace_comments(raw, lambda c, blk: '\n' * c.count('\n') if blk else '')
def normalize(raw):
    if FIX_V4:
        t = strip_comments_v4(raw)
        return '\n'.join(x for x in t.split('\n') if x.strip()) + '\n'
    t = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), raw, flags=re.S)
    t = re.sub(r'//[^\n]*', '', t)
    return '\n'.join(x for x in t.split('\n') if x.strip()) + '\n'
def content_sha(content): return hashlib.sha256(content.encode('utf-8', 'ignore')).hexdigest()
def tok():
    global _tok
    if _tok is None:
        _tok = SolidityTokenizer(Config(vocab_file=VOCAB, max_length=4096)); _tok.vocab_readonly = True
    return _tok
def encode(text): return tok().encode_tokens(list(tok().tokenize(text)), add_special_tokens=True)
def ast_of(content):
    h = content_sha(content)
    if h not in _ast_cache:
        comp, ver = SA.compile_with_correct_solidity_version(content)   # same order as the v11 pipeline:
        _ast_cache[h] = (next(iter(comp.values())).get('ast') if comp else None)  # full compile -> fallback -> parse-only
        if len(_ast_cache) > 64: _ast_cache.pop(next(iter(_ast_cache)))
    return _ast_cache[h]
def slice_at(content, fn_name, line, vuln_type):
    """-> (text, slice_lines, method) or (None, None, reason). line indexes `content`."""
    global _slicer
    if _slicer is None: _slicer = AnchorBasedSlicingIntegration(window_tokens=800, enable_structural_filter=True)
    ast = ast_of(content)
    if ast is None: return None, None, 'no_ast'
    slices, met = _slicer.slice_vulnerable_code(code=blank_comments_keep_bytes(content),
                                                vuln_results={fn_name: [{'line': int(line), 'type': vuln_type}]}, ast_data=ast)
    if not slices: return None, None, 'no_slice'
    return slices[0], (met.slice_line_lists[0] if met.slice_line_lists else None), (met.slice_methods[0] if met.slice_methods else '?')
