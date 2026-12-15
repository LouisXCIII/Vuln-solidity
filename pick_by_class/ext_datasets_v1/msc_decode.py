"""msc_decode.py - the msc CSV stores each function inside a markdown fence with escaped newlines (literal `\\\\n`, `\\n`,
`\\t`, `\\"`). Every use of msc code (hashes, rules) must go through decode() - the first handoff (2026-12-15) hashed the
escaped text and was regenerated."""
import re


def decode(raw):
    s = raw
    for a, b in (('\\\\n', '\n'), ('\\n', '\n'), ('\\\\t', '\t'), ('\\t', '\t')):
        s = s.replace(a, b)
    s = re.sub(r'```[a-zA-Z]*', '', s)                  # markdown fences, wherever they are
    s = re.sub(r'\\+([^\w\s])', r'\1', s)              # markdown / CSV escapes of punctuation: \\* \" \_ ...
    return s.strip('\n')


def kind(code):
    """'function' | 'modifier' | 'contract' | 'fragment' - only whole definitions can be parsed on their own."""
    t = re.sub(r'(?s)/\*.*?\*/', '', code)
    t = re.sub(r'//[^\n]*', '', t).lstrip()
    m = re.match(r'(function|modifier|constructor|fallback|receive|contract|abstract\s+contract|library|interface)\b', t)
    if not m:
        return 'fragment'
    w = m.group(1)
    return 'function' if w in ('function', 'constructor', 'fallback', 'receive') else ('modifier' if w == 'modifier' else 'contract')
