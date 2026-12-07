"""(2026-12-07) PIPELINE_FIX_V4: string-aware Solidity comment lexer shared by the comment strippers on the slicing path
(v11_repro.normalize, secondAnalyzer._fixv3_strip_comments). Same scanning rules as label_unified_v9.blank_comments_keep_bytes:
"..." / '...' literals are skipped (backslash escapes, a literal ends at its quote or at a newline), '//' runs to the newline
(newline excluded), '/*' runs to '*/' (or EOF if unterminated). '//' wins over '/*', so '//***' is a line comment."""


def comment_spans(text):
    """-> list of (start, end, is_block) for every comment outside string literals."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n:
            d = text[i + 1]
            if d == '/':
                j = text.find('\n', i); j = n if j < 0 else j
                out.append((i, j, False)); i = j; continue
            if d == '*':
                j = text.find('*/', i + 2); j = n if j < 0 else j + 2
                out.append((i, j, True)); i = j; continue
        if c == '"' or c == "'":
            j = i + 1
            while j < n and text[j] != c and text[j] != '\n':
                j += 2 if text[j] == '\\' else 1
            i = j + 1; continue
        i += 1
    return out


def replace_comments(text, repl):
    """repl(comment_text, is_block) -> replacement string."""
    parts, last = [], 0
    for s, e, blk in comment_spans(text):
        parts.append(text[last:s]); parts.append(repl(text[s:e], blk)); last = e
    parts.append(text[last:])
    return ''.join(parts)
