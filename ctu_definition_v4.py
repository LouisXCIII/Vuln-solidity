"""ctu_definition_v4 (2026-12-02): v3 + fixes from the ctu6 FRESH wild audit (v3 fresh precision 35/37 and 53/60, pooled 88/97=0.907,
reported). Changes: constructors (constructor keyword or function named like its contract) are not entries; msg.data forwarding
counts only when the target is a bare parameter; modifiers containing 'allow' count as protection."""
import re
import ctu_definition as C, ctu_definition_v3 as V3
def detect(func_source, file_source=None):
    hits = V3.detect(func_source, file_source)
    if not hits: return []
    text = C._blank(func_source); head = text.split('{', 1)[0]
    if re.search(r'\bconstructor\b', head): return []
    m = re.search(r'\bfunction\s+(\w+)', head)
    if m and file_source is not None:
        pos = file_source.find(func_source.strip()[:200])
        names = re.findall(r'\b(?:contract|library)\s+(\w+)', C._blank(file_source[:pos])) if pos > 0 else []
        if names and names[-1] == m.group(1): return []
    after = head.split(')', 1)[1] if ')' in head else ''
    if re.search(r'allow', after, re.I): return []
    params = set(C._params(head)); lines = text.split('\n'); out = []
    for i, line in hits:
        L = lines[i] if i < len(lines) else line
        t = re.search(r'([\w\.\[\]\(\)]+?)\s*\.\s*(?:call|delegatecall|callcode)\b', L)
        if 'msg.data' in L and not (t and t.group(1) in params): continue
        out.append((i, line))
    return out
