"""
dos_slither.py  (2026-11-12)
================================================================================
DoS theo dinh nghia (dos_definition.py) + thong tin lien-ham tu Slither (slither_facts.py):
  "nguoi nhan do nguoi dung khac dat" / "mang nguoi dung them phan tu duoc" duoc quyet dinh bang
  state_writers: bien trang thai co ham GHI nao KHONG co quyen (Slither is_protected + modifier
  only*/is*Admin..., ham internal xet theo moi ham public goi toi) va khong phai constructor.
  Khong co facts (bien dich loi) -> dung lai cach doan bang regex cua dos_definition.py.
================================================================================
"""
import re

import dos_definition as base

_orig_user_controlled = base._user_controlled
_orig_user_growable = base._user_growable


def _writers_open(name, writers):
    ws = writers.get(name)
    if ws is None:
        return None
    return any(not w['protected'] and not w['ctor'] for w in ws)


def detect(func_source, file_source=None, facts=None):
    if not facts or not facts.get('ok'):
        return base.detect(func_source, file_source)
    writers = facts.get('state_writers', {})
    text = base._blank(func_source)
    storage_alias = dict(re.findall(r'\b[A-Z]\w*\s+storage\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\[', text))

    def user_controlled(rcv, root, text_, ftext):
        local = re.search(r'\b(?:address|var)\s+(?:payable\s+)?' + re.escape(root) + r'\b', text_)
        if local:
            return _orig_user_controlled(rcv, root, text_, ftext)
        names = [storage_alias.get(root, root)] + re.findall(r'\.\s*([A-Za-z_]\w*)', rcv)
        verdicts = [_writers_open(n, writers) for n in names]
        known = [v for v in verdicts if v is not None]
        if known:
            return any(known)
        return _orig_user_controlled(rcv, root, text_, ftext)

    def user_growable(arr, ftext):
        v = _writers_open(arr, writers)
        return _orig_user_growable(arr, ftext) if v is None else v

    base._user_controlled, base._user_growable = user_controlled, user_growable
    try:
        return base.detect(func_source, file_source)
    finally:
        base._user_controlled, base._user_growable = _orig_user_controlled, _orig_user_growable
