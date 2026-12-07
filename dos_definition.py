"""
dos_definition.py  (2026-11-12)
================================================================================
Dinh nghia DenialOfService (SWC-113 DoS voi loi goi that bai, SWC-128 DoS do gioi han gas):
  D1 LOI GOI THAT BAI CHAN TIEN TRINH: chuyen tien / goi ra ngoai ma that bai thi CA HAM revert
     (addr.transfer(v), require/assert(addr.send|call), if(!addr.send|call) throw/revert), nguoi
     nhan la dia chi do NGUOI DUNG KHAC quyet dinh (chu cu, leader, highestBidder, phan tu mang
     nguoi choi, ben kia cua kenh...). Nguoi nhan do co the co tinh lam that bai -> chan moi nguoi.
  D2 VONG LAP KHONG GIOI HAN: for/while chay theo do dai mang STORAGE ma nguoi dung bat ky them
     phan tu duoc (push / length++ trong ham khong co modifier quyen), trong ham thay doi trang thai.
KHONG LOI: chuyen cho msg.sender / tx.origin, owner / admin / vi co dinh / dia chi hang so,
dia chi do nguoi goi tu chon (tham so); send/call khong kiem tra (that bai khong revert);
vong lap tren mang tham so / memory / mang do admin quan ly / so lan co dinh; ham view/pure/constant.
================================================================================
"""
import re

_ADMIN_NAME = re.compile(r'(?i)owner|admin|wallet|beneficiary|creator|develop|^dev|team|fee|fund|vault|treasury|'
                         r'multisig|director|ceo|platform|house|bank|project|company|founder|manager|operator|'
                         r'charity|marketing|reserve|collector|receiver$|recipient$|withdrawAddress|payee$')
_ADMIN_MOD = re.compile(r'\b(?:only\w+|is(?:Owner|Admin|Registrar|Signer)\w*|auth\w*|restricted|ownerOnly|isManager|permission\w*)\b')


def _blank(code):
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def _params(head):
    if '(' not in head:
        return set()
    inner = head.split('(', 1)[1].split(')', 1)[0]
    out = set()
    for part in inner.split(','):
        toks = [t for t in re.findall(r'[A-Za-z_]\w*', part) if t not in ('memory', 'calldata', 'storage', 'payable')]
        if len(toks) >= 2:
            out.add(toks[-1])
    return out


def _returns_inner(head):
    m = re.search(r'\breturns\s*\(([^)]*)\)', head)
    return m.group(1) if m else ''


def _calls_state_changer(body, ftext):
    """Than ham goi 1 ham khac trong file khong phai view/pure/constant (ham do co the ghi trang thai)."""
    for name in set(re.findall(r'(?<![\w\.])([a-zA-Z_]\w*)\s*\(', body)):
        if name in ('require', 'assert', 'revert', 'keccak256', 'sha3', 'sha256', 'uint', 'address', 'if', 'for', 'while', 'return'):
            continue
        d = re.search(r'\bfunction\s+' + re.escape(name) + r'\s*\([^)]*\)([^{;]*)\{', ftext)
        if d and not re.search(r'\b(?:view|pure|constant)\b', d.group(1)):
            return True
    return False


def _user_growable(arr, file_text):
    """Mang storage 'arr' duoc them phan tu trong 1 ham khong co modifier quyen (hoac fallback)."""
    for m in re.finditer(r'\b' + re.escape(arr) + r'\b(?:\s*\[[^\]]*\])*\s*\.\s*(?:push\s*\(|length\s*(?:\+\+|\+=))', file_text):
        start = max(file_text.rfind('function', 0, m.start()), file_text.rfind('constructor', 0, m.start()))
        head = file_text[start:file_text.find('{', start)] if start >= 0 else ''
        if head.startswith('constructor') or re.match(r'function\s+[A-Z]\w*\s*\(', head) and \
                re.search(r'\bcontract\s+' + re.escape(re.match(r'function\s+(\w+)', head).group(1)) + r'\b', file_text):
            continue                             # constructor (ke ca kieu cu: function TenContract())
        if _ADMIN_MOD.search(head) or re.search(r'\b(?:internal|private)\b', head) and not re.search(r'\b(?:public|external)\b', head):
            # ham internal: xem co ham public nao goi no khong -> coi la nguoi dung them duoc neu ham goi khong co quyen
            name = re.match(r'function\s+(\w+)', head)
            if name and not _ADMIN_MOD.search(head):
                for c in re.finditer(r'\b' + re.escape(name.group(1)) + r'\s*\(', file_text):
                    cs = file_text.rfind('function', 0, c.start())
                    ch = file_text[cs:file_text.find('{', cs)] if cs >= 0 else ''
                    if ch and not ch.startswith('function ' + name.group(1)) and not _ADMIN_MOD.search(ch):
                        return True
            continue
        return True
    return False


def _fn_head_at(file_text, pos):
    start = max(file_text.rfind('function', 0, pos), file_text.rfind('constructor', 0, pos), file_text.rfind('modifier', 0, pos))
    return file_text[start:file_text.find('{', start)] if start >= 0 else ''


def _user_controlled(rcv, root, text, ftext):
    """Nguoi nhan do nguoi dung (khong phai admin) dat: gan tu msg.sender / tham so trong ham khong co quyen,
    hoac bien cuc bo doc tu mapping/mang/ham (chu so huu cu, nguoi choi...)."""
    local = re.search(r'\b' + re.escape(root) + r'\s*=\s*([^;=][^;]*);', text)
    if local and re.search(r'\b(?:address|var)\s+(?:payable\s+)?' + re.escape(root) + r'\b', text):
        rhs = re.sub(r'\s+', '', local.group(1))
        if re.fullmatch(r'(?:address\()?(?:msg\.sender|tx\.origin)\)?', rhs) or re.fullmatch(r'0x[0-9a-fA-F]+', rhs):
            return False
        if re.fullmatch(r'_?(?:owner|admin)\w*', rhs, re.I):
            return False
        return bool(re.search(r'[\[\(\.]', rhs))   # doc tu mapping / struct / ham: nguoi dung khac (cha, nguoi ban, chu cu...)
    names = [root] + [f for f in re.findall(r'\.\s*([A-Za-z_]\w*)', rcv)]
    for base in map(re.escape, names):
      for m in re.finditer(r'\b' + base + r'\b[^;]*?(?:=(?!=)\s*[^;]*\bmsg\.sender\b|\.push\s*\([^;]*\bmsg\.sender\b)'
                         r'|\b' + base + r'\b[^;]*=\s*[^;]*\(\s*[^;]*\bmsg\.sender\b', ftext):
        head = _fn_head_at(ftext, m.start())
        body_open = ftext.find('{', ftext.find(head)) if head else -1
        if not head.startswith('function') or body_open < 0 or body_open > m.start() or _ADMIN_MOD.search(head):
            continue                             # khoi tao luc khai bao / constructor / ham co quyen
        name = re.match(r'function\s+(\w+)', head)
        if name and re.search(r'\bcontract\s+' + re.escape(name.group(1)) + r'\b', ftext):
            continue                             # constructor kieu cu
        return True
    return False


def detect(func_source, file_source=None):
    """[(chi so dong trong func_source, dong ma)] dong vi pham dinh nghia DoS."""
    text = _blank(func_source)
    ftext = _blank(file_source or func_source)
    raw = func_source.split('\n')
    head = text.split('{', 1)[0]
    params = _params(head)
    if re.search(r'\b(?:view|pure|constant)\b', head):
        return []
    admin_fn = bool(_ADMIN_MOD.search(head))
    out = set()
    # local alias cua msg.sender / tham so
    sender_alias = set(re.findall(r'\b([A-Za-z_]\w*)\s*=\s*msg\.sender\s*;', text))
    sender_alias |= set(re.findall(r'\bmsg\.sender\s*==\s*([A-Za-z_][\w\.]*)', text)) | \
        set(re.findall(r'\b([A-Za-z_][\w\.]*)\s*==\s*msg\.sender\b', text))   # require(msg.sender == X): X la nguoi goi
    param_alias = {n for n, r in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([^;]*);', text)
                   if re.fullmatch(r'\s*(' + '|'.join(map(re.escape, params)) + r')\s*', r or '') } if params else set()
    # D1
    if not admin_fn:
        pats = [r'([\w\.\[\]\(\)]+?)\s*\.\s*transfer\s*\(\s*[^,()]*(?:\([^()]*\)[^,()]*)*\)',
                r'\b(?:require|assert)\s*\(\s*([\w\.\[\]\(\)]+?)\s*\.\s*(?:send|call)\b',
                r'\bif\s*\(\s*!\s*([\w\.\[\]\(\)]+?)\s*\.\s*(?:send|call)\b[^;{]*\)\s*\{?\s*(?:throw|revert)']
        for pat in pats:
            for m in re.finditer(pat, text):
                rcv = re.sub(r'^address\s*\(|\)$', '', re.sub(r'\s+', '', m.group(1)))
                root = re.split(r'[\.\[]', rcv)[0]
                if root in ('msg', 'tx', 'this') or rcv in sender_alias or root in params or root in param_alias:
                    continue
                if re.fullmatch(r'0x[0-9a-fA-F]+', rcv) or re.fullmatch(r'_?(?:owner|admin)', root, re.I):
                    continue
                if not _user_controlled(rcv, root, text, ftext):
                    continue                     # nguoi nhan do admin / hang so dat -> khong chan duoc nguoi khac
                if re.search(r'\bmsg\.sender\b', rcv):
                    continue
                if 'token' in root.lower() or re.search(r'(?i)erc20|token', rcv):
                    continue                     # token.transfer(...) mot doi so: khong phai chuyen ETH
                out.add(text.count('\n', 0, m.start()))
    # D2 - chi xet ham THAY DOI trang thai (ghi mapping/mang, chuyen tien, goi ngoai, push/delete)
    body = text.split('{', 1)[1] if '{' in text else ''
    local_names = set(re.findall(r'\b(?:u?int\d*|bool|address(?:\s+payable)?|bytes\d*|string|var|[A-Z]\w*(?:\[\])?)\s+(?:memory\s+|storage\s+)?([A-Za-z_]\w*)\s*(?=[=;,)])', body)) | params | \
        set(re.findall(r'([A-Za-z_]\w*)\s*(?=[,)])', _returns_inner(head)))
    writes = re.search(r'\](?:\s*\.\s*\w+)*\s*(?:=(?!=)|\+=|-=|\*=|\+\+|--)|\.\s*(?:transfer|send|call|push)\s*\(|\bdelete\b|'
                       r'\.\s*length\s*(?:--|-=|=(?!=))', body) or \
        any(n not in local_names for n in re.findall(r'(?<![\w\.])([A-Za-z_]\w*)\s*(?:=(?!=)|\+=|-=|\*=|\+\+|--)', body)) or \
        _calls_state_changer(body, ftext)
    for m in re.finditer(r'\b(for|while)\s*\(', text if writes else ''):
        hdr_end = text.find(')', m.end())
        o, depth = m.end() - 1, 0
        for j in range(o, len(text)):
            depth += text[j] == '('
            depth -= text[j] == ')'
            if depth == 0:
                hdr_end = j
                break
        hdr = text[m.end():hdr_end]
        cond = hdr.split(';')[1] if m.group(1) == 'for' and hdr.count(';') >= 2 else hdr
        cond0 = cond
        for v, a2 in re.findall(r'\b([A-Za-z_]\w*)\s*=\s*([\w\.\[\]]+?)\s*\.\s*length\s*;', text):
            cond = re.sub(r'(?<![\w\.])' + re.escape(v) + r'(?![\w])', a2 + '.length', cond)
        lm = re.search(r'<=?\s*((?:[A-Za-z_]\w*(?:\s*\[[^\]]*\])*\s*\.\s*)*?[A-Za-z_]\w*)((?:\s*\[[^\]]*\])*)\s*\.\s*length', cond) or \
            re.search(r'((?:[A-Za-z_]\w*\s*\.\s*)*[A-Za-z_]\w*)((?:\s*\[[^\]]*\])*)\s*\.\s*length\s*>=?', cond)
        if not lm:
            continue
        path = re.sub(r'\s+', '', lm.group(1))
        arr = re.split(r'[\.\[]', path)[-1] if '.' in path else re.split(r'\[', path)[0]
        if re.split(r'[\.\[]', path)[0] in params:
            continue
        others = [c for c in re.split(r'&&', cond0) if '.length' not in c]
        if any(re.search(r'(?<![\w\.])' + re.escape(pp) + r'(?![\w])', c) for c in others for pp in params):
            continue                             # con bi chan boi tham so (xu ly theo lo: i < index + _size)
        if arr in params or re.search(r'\b' + re.escape(arr) + r'\s*=\s*new\b|\bmemory\s+' + re.escape(arr) + r'\b', text):
            continue
        if not re.search(r'^\s*[^;{}()]*\b' + re.escape(arr) + r'\s*;', ftext, re.M) and \
                not re.search(r'\b' + re.escape(arr) + r'\s*;', ftext):
            continue
        if _user_growable(arr, ftext):
            out.add(text.count('\n', 0, m.start()))
    return [(i, raw[i].strip() if i < len(raw) else '') for i in sorted(out)]
