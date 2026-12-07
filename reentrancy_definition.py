#!/usr/bin/env python3
"""
reentrancy_definition.py
================================================================================
(2026-11-12) Bo do Reentrancy theo DINH NGHIA HINH THUC (REEN_015), thay cho
REEN_010 (chi msg.sender.call.value) va REEN_013 (moi call.value, khong xet ghi
trang thai) - kiem tren 100 vi tri ngau nhien: REEN_013 chi dung 20%.

Dinh nghia: 1 loi goi cap thap `.call` (co/khong value; .call.value(v)(..),
.call.gas(g).value(v)(..), .call{value: v}(..), .call(..)) la diem reentrancy khi
  (1) loi goi THUC SU duoc thuc hien (`x.call.value(v);` khong co `()` thi khong),
  (2) chuyen > 2300 gas (khong co .gas(n) voi n la hang so <= 2300),
  (3) SAU loi goi, tren 1 nhanh ma loi goi THANH CONG, co ghi vao bien trang thai
      (gan, +=, -=, ++, --, delete, push, length) - ghi chi trong nhanh THAT BAI
      khong tinh: loi goi that bai thi moi thu callee lam (ke ca goi nguoc) da bi
      hoan tac,
  (4) ham khong co khoa chong goi lai (modifier nonReentrant/noReentrancy/lock/
      mutex, hoac co bien bool duoc kiem tra o dau ham va gan true truoc loi goi).
Khong xet: loi goi ham co kieu (token.transfer(..)), send/transfer (2300 gas),
delegatecall/callcode. Ham co modifier phan quyen (onlyOwner) VAN tinh - dinh
nghia khong mien tru theo nguoi goi.
================================================================================
"""
import re

_CALL_RE = re.compile(r'\.\s*call\b')
_GUARD_MODIFIER_RE = re.compile(r'nonReentrant|noReentran|reentran|mutex|\block(?:ed)?\b', re.IGNORECASE)
_COMMENT_RE = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)
_STRING_RE = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_STATE_DECL_RE = re.compile(
    r'^\s*(?!function\b|event\b|modifier\b|using\b|struct\b|enum\b|constructor\b|return\b|emit\b|require\b|if\b|for\b|while\b)'
    r'(?:mapping\s*\(.*\)\s*|[A-Za-z_][\w\.]*(?:\s*\[[^\]]*\])*\s+)'
    r'(?:(?:public|private|internal|constant|immutable|payable)\s+)*([A-Za-z_]\w*)\s*(?:=[^;]*)?;')
_LOCAL_DECL_RE = re.compile(
    r'\b(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string|var|[A-Z]\w*(?:\.\w+)?)(?:\s*\[[^\]]*\])*'
    r'\s+(?:(memory|storage|calldata)\s+)?([A-Za-z_]\w*)\s*(?=[=;,)])')
_WRITE_RE = re.compile(
    r'(?:\bdelete\s+([A-Za-z_]\w*)'
    r'|(?:\+\+|--)\s*([A-Za-z_]\w*)'
    r'|\b([A-Za-z_]\w*)((?:\s*\[[^\]]*\]|\s*\.\s*\w+)*)\s*(?:\+\+|--|[+\-*/%|&^]?=(?!=)|\.\s*push\s*\())')


def _blank(code):
    keep_nl = lambda m: re.sub(r'[^\n]', ' ', m.group())
    return _STRING_RE.sub(keep_nl, _COMMENT_RE.sub(keep_nl, code))


def _match_close(text, open_pos):
    """Vi tri dau dong tuong ung voi dau mo tai open_pos ('(' '[' '{'); -1 neu khong co."""
    pairs = {'(': ')', '[': ']', '{': '}'}
    o = text[open_pos]
    c, depth = pairs[o], 0
    for i in range(open_pos, len(text)):
        if text[i] == o:
            depth += 1
        elif text[i] == c:
            depth -= 1
            if depth == 0:
                return i
    return -1


def state_variables(file_source):
    """Ten bien trang thai khai bao o do sau 1 cua moi contract/library trong file."""
    names, depth = set(), 0
    for line in _blank(file_source).split('\n'):
        if depth == 1:
            m = _STATE_DECL_RE.match(line)
            if m:
                names.add(m.group(1))
        depth += line.count('{') - line.count('}')
    return names


def _statement_end(text, pos):
    """Ket thuc cua cau lenh bat dau tu pos: ';' o do sau 0, hoac khoi {...}."""
    i = pos
    while i < len(text) and text[i].isspace():
        i += 1
    if i < len(text) and text[i] == '{':
        e = _match_close(text, i)
        return e + 1 if e >= 0 else len(text)
    depth = 0
    for j in range(i, len(text)):
        ch = text[j]
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
            if depth < 0:
                return j
        elif ch == ';' and depth == 0:
            return j + 1
    return len(text)


def _call_info(text, start):
    """Tu vi tri '.call': (co thuc su goi khong, gas co gioi han <= 2300 khong, vi tri ket thuc loi goi)."""
    i = start + len(re.match(r'\.\s*call', text[start:]).group())
    gas_limited = False
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        m = re.match(r'\.\s*(value|gas)\s*\(', text[i:])
        if m:
            open_pos = i + m.end() - 1
            close = _match_close(text, open_pos)
            if close < 0:
                return False, gas_limited, i
            if m.group(1) == 'gas':
                arg = text[open_pos + 1:close].strip()
                if re.fullmatch(r'\d+', arg) and int(arg) <= 2300:
                    gas_limited = True
            i = close + 1
            continue
        if i < len(text) and text[i] == '{':
            close = _match_close(text, i)
            opts = text[i:close + 1] if close >= 0 else ''
            g = re.search(r'\bgas\s*:\s*(\d+)', opts)
            if g and int(g.group(1)) <= 2300:
                gas_limited = True
            i = close + 1 if close >= 0 else len(text)
            continue
        if i < len(text) and text[i] == '(':
            close = _match_close(text, i)
            return True, gas_limited, (close + 1 if close >= 0 else len(text))
        return False, gas_limited, i
    return False, gas_limited, i


def _flow_after(body, pos):
    """Van ban THUC SU chay sau vi tri pos: di tiep trong khoi hien tai; gap return/throw/revert
    o cung muc thi dung; het khoi thi ra khoi ngoai (bo qua nhanh else cua if vua thoat)."""
    out, i, depth = [], pos, 0
    seg_start = pos
    while i < len(body):
        ch = body[i]
        if ch == '{':
            depth += 1
        elif ch == '}':
            if depth == 0:
                out.append(body[seg_start:i])
                i += 1
                m_else = re.match(r'\s*else\b', body[i:])
                if m_else:                      # vua thoat nhanh 'then' -> nhanh else khong chay
                    i = _statement_end(body, i + m_else.end())
                seg_start = i
                continue
            depth -= 1
        elif depth == 0 and re.match(r'\b(?:return|throw|revert)\b', body[i:]) and (i == 0 or not (body[i - 1].isalnum() or body[i - 1] == '_')):
            out.append(body[seg_start:i])
            return '\n'.join(out)
        i += 1
    out.append(body[seg_start:])
    return '\n'.join(out)


def _success_continuation(body, call_pos):
    """Van ban duoc thuc thi SAU loi goi tren nhanh loi goi thanh cong (bo nhanh that bai)."""
    # cau lenh chua loi goi: tu ranh gioi ; { } gan nhat phia truoc
    stmt_start = max(body.rfind(';', 0, call_pos), body.rfind('{', 0, call_pos), body.rfind('}', 0, call_pos)) + 1
    head = body[stmt_start:call_pos]
    cond = re.search(r'\b(if|while)\s*\(', head)
    if cond:
        open_pos = stmt_start + cond.end() - 1
        close = _match_close(body, open_pos)
        if close > call_pos:
            in_cond = body[open_pos + 1:call_pos]
            # loi goi bi phu dinh trong dieu kien: '!x.call(..)', '!(x.call(..))', '(x.call(..)) == false'
            negated = bool(re.search(r'!\s*\(*\s*[\w\.\[\]\(\)\s]*$', in_cond)) or \
                bool(re.match(r'[^;]*?\)\s*==\s*false', body[call_pos:close + 1]))
            then_end = _statement_end(body, close + 1)
            then_body = body[close + 1:then_end]
            rest_pos = then_end
            else_body = ''
            m_else = re.match(r'\s*else\b', body[then_end:])
            if m_else:
                else_end = _statement_end(body, then_end + m_else.end())
                else_body = body[then_end + m_else.end():else_end]
                rest_pos = else_end
            success_body = else_body if negated else then_body
            if re.match(r'\s*\{', success_body):
                inner = success_body.strip()[1:-1]
                success_part = inner if not re.search(r'\b(?:return|throw|revert)\b', inner) else _flow_after(inner + '}', 0)
                cut = re.search(r'\b(?:return|throw|revert)\b', inner)
                if cut:
                    return success_part     # nhanh thanh cong ket thuc bang return/throw -> khong chay tiep
            else:
                success_part = success_body
                if re.match(r'\s*(?:return|throw|revert)\b', success_body):
                    return ''
            return success_part + '\n' + _flow_after(body, rest_pos)
    end = _statement_end(body, call_pos)
    return _flow_after(body, end)


def _locals(func_text, state_vars):
    """(bien cuc bo, bien con tro storage tro vao trang thai) cua ham."""
    locals_, storage_alias = set(), set()
    for m in _LOCAL_DECL_RE.finditer(func_text):
        name = m.group(2)
        if m.group(1) == 'storage':
            storage_alias.add(name)
            continue
        # 'var x = stateVar[...]' (Solidity 0.4: struct -> con tro storage)
        after = func_text[m.end():m.end() + 120]
        rhs = re.match(r'\s*=\s*([A-Za-z_]\w*)\s*\[', after)
        if rhs and rhs.group(1) in state_vars and re.match(r'\s*var\b', func_text[m.start():m.start() + 4]):
            storage_alias.add(name)
            continue
        locals_.add(name)
    return locals_ - storage_alias, storage_alias


def _writes_state(text, state_vars, locals_, storage_alias):
    for m in _WRITE_RE.finditer(text):
        root = m.group(1) or m.group(2) or m.group(3)
        if not root:
            continue
        if root in storage_alias:
            return True
        if root in state_vars and root not in locals_:
            return True
    return False


def _has_guard(func_text, call_pos):
    header = func_text.split('{', 1)[0]
    if _GUARD_MODIFIER_RE.search(header):
        return True
    before = func_text[:call_pos]
    for m in re.finditer(r'(?:if\s*\(\s*(\w+)\s*\)\s*(?:\{\s*)?(?:throw|revert)|require\s*\(\s*!\s*(\w+)\s*[,)])', before):
        flag = m.group(1) or m.group(2)
        if re.search(r'\b' + re.escape(flag) + r'\s*=\s*true\b', before[m.end():]):
            return True
    return False


def detect(func_source, file_source, state_vars=None):
    """[(chi so dong trong func_source, dong ma)] cac loi goi .call thoa dinh nghia reentrancy."""
    text = _blank(func_source)
    state_vars = state_variables(file_source) if state_vars is None else state_vars
    brace = text.find('{')
    if brace < 0:
        return []
    params = set(re.findall(r'([A-Za-z_]\w*)\s*(?=[,)])', text[:brace].split('(', 1)[-1])) if '(' in text[:brace] else set()
    locals_, storage_alias = _locals(text, state_vars)
    locals_ |= params
    out, lines = [], func_source.split('\n')
    for m in _CALL_RE.finditer(text):
        invoked, gas_limited, _ = _call_info(text, m.start())
        if not invoked or gas_limited or _has_guard(text, m.start()):
            continue
        cont = _success_continuation(text, m.start())
        if _writes_state(cont, state_vars, locals_, storage_alias):
            idx = text.count('\n', 0, m.start())
            out.append((idx, lines[idx].strip() if idx < len(lines) else ''))
    seen, uniq = set(), []
    for idx, code in out:
        if idx not in seen:
            seen.add(idx)
            uniq.append((idx, code))
    return uniq
