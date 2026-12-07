"""
ctu_definition.py  (2026-11-12)
================================================================================
Dinh nghia CallToUnknown (SWC-112 delegatecall toi callee khong tin cay + goi tuy y / call injection):
  trong ham KHONG co kiem tra quyen (khong modifier quyen, khong require/if so msg.sender voi bien don),
  C1 delegatecall / callcode ma DU LIEU (msg.data, tham so bytes/string) hoac DIA CHI dich do nguoi goi
     quyet dinh (vd. _walletLibrary.delegatecall(msg.data) - loi Parity wallet);
  C2 .call ma dia chi dich la tham so cua ham VA (a) toan bo calldata la tham so bytes/string / msg.data
     (proxy(target, data), ERC827 approveAndCall(.., _data)), hoac (b) selector co dinh nhung doi so dau
     tien la dia chi tham so khac msg.sender/this (caddress.call(transferFrom_sig, from, to, v): rut token
     cua nguoi da approve cho contract).
KHONG LOI: dich hang so / bien trang thai do admin dat; du lieu co dinh (approveAndCall chuan:
  receiveApproval(msg.sender, _value, this, _extraData)); ham co quyen (onlyOwner, multisig);
  send/transfer; goi khong du lieu (a.call()).
================================================================================
"""
import re

_ADMIN_MOD = re.compile(r'\b(?:only\w+|is(?:Owner|Admin)\w*|auth\w*|restricted|ownerOnly|onlymanyowners|permission\w*)\b', re.I)


def _blank(code):
    code = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), code, flags=re.S)
    code = re.sub(r'//[^\n]*', '', code)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', '""', code)


def _params(head):
    if '(' not in head:
        return {}
    inner = head.split('(', 1)[1].split(')', 1)[0]
    out = {}
    for part in inner.split(','):
        toks = [t for t in re.findall(r'[A-Za-z_]\w*(?:\[\])?', part) if t not in ('memory', 'calldata', 'storage', 'payable')]
        if len(toks) >= 2:
            out[toks[-1]] = toks[0]
    return out


def _split_args(s):
    depth, cur, out = 0, '', []
    for ch in s:
        depth += ch in '(['
        depth -= ch in ')]'
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _protected(head, body, ftext):
    mods = head.split(')', 1)[1] if ')' in head else ''      # chi xet phan modifier (bo ten ham, vd. isOwner)
    if _ADMIN_MOD.search(mods):
        return True
    return bool(re.search(r'\b(?:require|assert)\s*\(\s*msg\.sender\s*==\s*[A-Za-z_]\w*\s*\)|'
                          r'\b(?:require|assert)\s*\(\s*[A-Za-z_]\w*\s*==\s*msg\.sender\s*\)|'
                          r'\bif\s*\(\s*msg\.sender\s*!=\s*[A-Za-z_]\w*\s*\)\s*(?:\{\s*)?(?:throw|revert|return)', body))


def detect(func_source, file_source=None):
    """[(chi so dong trong func_source, dong ma)] loi goi vi pham dinh nghia CallToUnknown."""
    text = _blank(func_source)
    raw = func_source.split('\n')
    head = text.split('{', 1)[0]
    body = text.split('{', 1)[1] if '{' in text else ''
    params = _params(head)
    if _protected(head, body, file_source or ''):
        return []
    data_params = {p for p, t in params.items() if re.match(r'bytes(?!\d)|string', t)}
    addr_params = {p for p, t in params.items() if t.startswith('address')}
    out = set()
    for m in re.finditer(r'([\w\.\[\]\(\)]+?)\s*\.\s*(call|delegatecall|callcode)\b', text):
        target = re.sub(r'\s+', '', m.group(1))
        while target.count('(') > target.count(')'):
            target = target.split('(', 1)[1]          # 'require(_spender' -> '_spender'
        kind = m.group(2)
        # nhom ngoac cuoi cung cua loi goi (bo qua .value(..) / .gas(..) / {..})
        i = m.end()
        last_args = None
        while i < len(text):
            mm = re.match(r'\s*(?:\.\s*(?:value|gas)\s*)?\(', text[i:])
            mb = re.match(r'\s*\{[^}]*\}', text[i:])
            if mb:
                i += mb.end()
                continue
            if not mm:
                break
            o = i + mm.end() - 1
            depth, j = 0, o
            for j in range(o, len(text)):
                depth += text[j] == '('
                depth -= text[j] == ')'
                if depth == 0:
                    break
            if re.match(r'\s*\.\s*(?:value|gas)', text[i:]):
                i = j + 1
                continue
            last_args = _split_args(text[o + 1:j])
            i = j + 1
        if last_args is None:
            continue
        root = re.split(r'[\.\[\(]', re.sub(r'^address\(', '', target))[0]
        # bien cuc bo ep kieu tu tham so: ContractReceiver receiver = ContractReceiver(_to)
        cast = re.search(r'\b' + re.escape(root) + r'\s*=\s*[A-Za-z_]\w*\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;', text)
        target_user = root in addr_params or bool(cast and cast.group(1) in addr_params)
        raw_line = raw[text.count('\n', 0, m.start())] if text.count('\n', 0, m.start()) < len(raw) else ''
        sel_from_param = bool(last_args) and any(re.search(r'\b(?:keccak256|sha3)\s*\(\s*' + re.escape(p) + r'\s*\)', last_args[0])
                                                 for p in data_params)
        whole = len(last_args) == 1 and (last_args[0] in data_params or last_args[0] == 'msg.data')
        if kind in ('delegatecall', 'callcode'):
            hit = whole or target_user or any(a == 'msg.data' or a in data_params for a in last_args)
        else:
            # (b) chi khi selector la transferFrom (rut token cua 'from' da approve cho contract)
            sel_tf = re.search(r'transferFrom', raw_line) is not None or re.search(r'\bid\b', last_args[0] if last_args else '') is not None
            first_addr = len(last_args) >= 2 and last_args[1] in addr_params and last_args[1] != root and sel_tf
            hit = target_user and (whole or first_addr or sel_from_param)
        if hit:
            out.add(text.count('\n', 0, m.start()))
    return [(i, raw[i].strip() if i < len(raw) else '') for i in sorted(out)]
