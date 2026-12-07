"""ctu_definition_v3 (2026-12-02): v2 + fixes from the ctu4 FRESH audit (v2 fresh anchor precision 52/60 = 0.867, reported).
Definition clarification: forwarding msg.data to a NON-parameter target (state var / registry / constant, i.e. proxy or
library forwarding) is NOT CallToUnknown by itself; caller-supplied bytes to address(this) or a parameter target still is.
Protection also = require/if on a role-like mapping/function of msg.sender (signer/owner/admin/auth/whitelist/support/
allowed/operator/trusted/member/minter/keeper/controller/manager) or a verifySignature(s) call."""
import re
import ctu_definition as C, ctu_definition_v2 as V2
_ROLE = re.compile(r'\b\w*(signer|owner|admin|auth|whitelist|support|allowed|operator|trusted|member|minter|keeper|controller|manager)\w*\s*[\[(]\s*msg\.sender', re.I)
def detect(func_source, file_source=None):
    hits = V2.detect(func_source, file_source)
    if not hits: return []
    text = C._blank(func_source); head = text.split('{', 1)[0]; body = text.split('{', 1)[1] if '{' in text else ''
    if _ROLE.search(body) or re.search(r'verifySignature', body, re.I): return []
    params = set(C._params(head))
    lines = text.split('\n'); out = []
    for i, line in hits:
        L = lines[i] if i < len(lines) else line
        m = re.search(r'([\w\.\[\]\(\)]+?)\s*\.\s*(?:call|delegatecall|callcode)\b', L)
        tgt = m.group(1) if m else ''
        if 'msg.data' in L and not any(re.search(r'\b%s\b' % re.escape(p), tgt) for p in params): continue
        out.append((i, line))
    return out
