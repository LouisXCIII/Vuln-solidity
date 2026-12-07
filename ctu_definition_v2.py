"""ctu_definition_v2 (2026-12-02): ctu_definition (SWC-112, 2026-11-12) + entry/protection fixes from the ctu3 anchor audit
(tuning sample, pre-fix anchor precision 40/60 = 0.667). Changes ONLY:
  (1) internal/private functions and library functions are not attack entries -> no hit;
  (2) protection also = any modifier containing only/admin/owner/auth/module/guardian/governor/role/whitelist (case-insens.),
      inline msg.sender equality / ecrecover / signature threshold / hasRole / isOwner[ in the body.
Definition itself unchanged."""
import re
import ctu_definition as C
_MOD = re.compile(r'(only|admin|owner|auth|module|guardian|governor|governance|role|whitelist|operator|manager|controller)', re.I)
_BODY = re.compile(r'msg\.sender\s*==|==\s*msg\.sender|msg\.sender\s*!=|!=\s*msg\.sender|ecrecover|hasRole\s*\(|isOwner\s*\[|_checkOwner|threshold|isAuthorized|authorized\s*\[', re.I)
_KW = {'public', 'external', 'internal', 'private', 'payable', 'view', 'pure', 'constant', 'returns', 'virtual', 'override', 'memory', 'calldata'}
def detect(func_source, file_source=None):
    text = C._blank(func_source); head = text.split('{', 1)[0]; body = text.split('{', 1)[1] if '{' in text else ''
    if re.search(r'\b(internal|private)\b', head): return []
    if file_source is not None:
        # inside a library? find the last contract/library/interface keyword before this function in the file
        pos = file_source.find(func_source.strip()[:200])
        if pos > 0:
            kinds = re.findall(r'\b(contract|library|interface)\s+\w+', C._blank(file_source[:pos]))
            if kinds and kinds[-1] == 'library': return []
    after_params = head.split(')', 1)[1] if ')' in head else ''
    mods = [t for t in re.findall(r'[A-Za-z_]\w*', after_params) if t not in _KW]
    if any(_MOD.search(m) for m in mods) or _BODY.search(body): return []
    return C.detect(func_source, file_source)
