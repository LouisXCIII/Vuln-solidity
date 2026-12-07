"""D253: row filters that label_unified_v9.py (V9_BUILD_PLAN step 3, written after the run) MUST import and apply before labelling.
F3 (V9_STATIC_AUDIT): FunctionEntry anchors of functions inside the in-memory appended block (stubs / includes, SOLC_OVERRIDE 'append')
get anchor lines beyond the staged file and produce garbage slices. merge3_d238 no longer writes append_start_line; the rule uses
the staged file's own line count (fallback: COMPILE_FIX 'orig_n_lines' - 1). The run also lists them in hints 'beyond_eof_anchor_lines'.
F2: rows whose hints say ast_mode 'full_repaired' (only possible with V9_NO_REPAIR=0) are not 'full'."""
import json

def staged_n_lines(text):
    """line count of a staged file as the pipeline numbers it (a trailing '\\n' does not open a new line)"""
    return text.rstrip('\n').count('\n') + 1

def keep_row(anchor_line, n_lines):
    """F3: False for a slice row anchored after the last line of the staged file (in-memory appended code)."""
    try:
        return 0 < int(anchor_line) <= int(n_lines)
    except (TypeError, ValueError):
        return False

def n_lines_for(content_sha256, compile_fix_row=None, staged_text=None):
    """prefer the staged text (shard member). merge3's orig_n_lines = text.count('\\n') + 1 counts the empty line after a final '\\n',
    so it is used only as a fallback, minus that line (no anchor can sit on the empty last line)."""
    if staged_text is not None:
        return staged_n_lines(staged_text)
    if compile_fix_row and compile_fix_row.get('orig_n_lines'):
        return int(compile_fix_row['orig_n_lines']) - 1
    raise ValueError('no line count for %s: pass the COMPILE_FIX row or the staged text' % content_sha256)

def effective_ast_mode(hint):
    """F2: hints ast_mode is authoritative for the run; 'full_repaired' is reported separately and never counted as full."""
    m = (hint or {}).get('ast_mode') or 'none'
    return m

def filter_rows(rows, n_lines):
    """rows: iterable of dicts with 'anchor_line'; returns (kept, dropped_beyond_eof)"""
    kept, dropped = [], []
    for r in rows:
        (kept if keep_row(r.get('anchor_line'), n_lines) else dropped).append(r)
    return kept, dropped
