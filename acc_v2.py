#!/usr/bin/env python3
"""
acc_v2.py  (2026-11-13, Chuyen gia Access)  -- chi chay khi RULES_ACC_V2=1 (mac dinh TAT)
================================================================================
WeakAccessMod theo dinh nghia van hanh (SWC-105/106/115/118/100, OWASP SC01:2026,
Slither suicidal / tx-origin / incorrect-modifier / unprotected-upgrade).
Xep lop TREN ANALYZER_RULES_V4 (analyzer_rules_v4.py): dung lai blank(), header_modifiers(),
_param_names(), txorigin_compared(); thay the ACC_CTX / ACC_009 / ACC_016 bang cac luat
duoi day, anchor dat tai CAU LENH dac quyen (khong phai header ham).

Tieu chuan "ham co bao ve" (guard) - xet THAN modifier, khong tin ten:
  * dieu kien require/assert/if/while trong ham co doc msg.sender / tx.origin (tru dang
    chan-contract 'msg.sender == tx.origin');
  * modifier dinh nghia trong file (moi contract trong file = giai ke thua trong file) ma than
    CO chan: require/assert/revert/throw/if(..msg.sender..) tren duong toi '_' ;
  * modifier KHONG dinh nghia trong file (import) -> tin ten (only*/auth*/is*Owner/...);
  * goi ham noi bo (sau toi 2) ma than co dieu kien tren msg.sender (checkOwner(), _onlyOwner()).
  whenNotPaused / whenPaused / nonReentrant / validAddress... KHONG phai guard (than khong doc msg.sender).

Phan loai (sub-type) -> pattern id:
  A1  ACC_SD    selfdestruct/suicide trong ham public khong guard                  (SWC-106)   tier A
      ACC_OWN   ghi bien quyen (owner/admin/creator/..., owners[x]/isAdmin[x]) tu
                msg.sender / tham so / true, ham public khong guard                (SWC-105)   tier A
      ACC_DLG   delegatecall/callcode toi dich hoac du lieu do nguoi goi chon     (SWC-112/105) tier A
      ACC_DRAIN chuyen this.balance cho msg.sender / tham so, khong guard          (SWC-105)   tier B
      ACC_MINT  tang totalSupply / _mint(tham so, tham so) khong guard             (SWC-105)   tier B
      ACC_UPG   ghi implementation/logic tu tham so khong guard                   (SC10)      tier A
  A2  ACC_013   (V4) tx.origin so sanh voi thu khac msg.sender                    (SWC-115)   tier A (V2 nang hang)
  A3  ACC_OWN voi sub-type A3: ten ham ~ ten contract (khac hoa/thuong) hoac init*/initialize/setup
                khong co co 'initialized' / require(owner == 0)                    (SWC-118)
  A4  ACC_MODNOP modifier ten quyen ma than KHONG chan (khong require/revert/throw/assert,
                '_' khong nam trong if)                                           (incorrect-modifier) tier A
  A5  sub-type gan them cho A1 khi header khong co visibility (solc < 0.5)          (SWC-100)
  A6  ACC_SET   setter tham so quan trong (fee/rate/price/wallet/beneficiary/oracle/token/...)
                tu tham so, ham public khong guard, ten set*/change*/update*       tier C (ung vien)
================================================================================
"""
import os
import re

ENABLED = os.environ.get('RULES_ACC_V2', '0') == '1'
RULES_V11 = os.environ.get('RULES_V11', '0') == '1'
# H14: ACC_DRAIN mu 1/30 (gan het la honeypot/do vui 'Try(string)' tra thuong co chu y) -> TAT, giong V4 ACC_014 (0/30)
_DRAIN_ON = os.environ.get('V2_ACC_DRAIN', '0') == '1'
# ACC_015 (msg.sender == tx.origin, chong contract): 0/30 theo SWC-115 -> KHONG BAO GIO la nhan duong. Theo chinh sach D24
# (nguoi dung duyet): giu lam UNG VIEN hang C cho ML labeler (EIP-7702 vuot qua duoc kiem tra EOA, VULN_INTEL MOKE 2026).
# V2_DROP_EOA=1 de bo han.
KEEP_EOA = os.environ.get('V2_DROP_EOA', '0') != '1'

try:
    import analyzer_rules_v4 as _v4
except Exception:                                     # pragma: no cover
    _v4 = None

V2_PIDS = frozenset({'ACC_INITLIB', 'ACC_SD', 'ACC_SDG', 'ACC_SEND', 'ACC_OWN', 'ACC_DLG', 'ACC_DRAIN', 'ACC_MINT', 'ACC_UPG', 'ACC_MODNOP', 'ACC_MODINV', 'ACC_SET', 'ACC_BALREV'})
TIER = {'ACC_INITLIB': 'B', 'ACC_SD': 'A', 'ACC_SDG': 'C', 'ACC_SEND': 'B', 'ACC_OWN': 'A', 'ACC_DLG': 'A', 'ACC_UPG': 'A', 'ACC_MODNOP': 'A', 'ACC_MODINV': 'A',
        'ACC_DRAIN': 'C', 'ACC_MINT': 'C', 'ACC_SET': 'C',
        'ACC_BALREV': 'C'}   # R6: ACC_MINT mu 43/59 = 0.73 -> ung vien C; ACC_BALREV (RULES_V11): tier C, viet cho 1 ca SmartBugs (wallet_04), chua audit mu
# (2026-12-08) RULES_V10=1 (pick_by_class/rules_v10/RULES_AccessControl.md), unguarded public/external non-view functions only
# (function_guarded() already returned for guarded ones), all tier C until a human blind audit:
#   ACC_V10_FROM      moves/burns/spends the assets of an address PARAMETER (transferFrom/_transfer/_burn/burnFrom first argument, or
#                     balances[param] -=) with no allowance/approval check in the body (research note ACC-07; ASE'25 burn(account,..))
#   ACC_V10_SETTER    set*/update*/change*/add*/remove*/enable*/disable*/toggle*/register*/whitelist*/blacklist*/configure*/pause*
#                     function that writes a state variable from a parameter or a bool literal (ACC-01 economic/config setters)
#   ACC_V10_CALLBACK  cross-contract entry (receive*/on*Received/*Callback/*Hook/notify*/handle*/*FromBridge/lzReceive/onFlashLoan/
#                     executeOperation/receiveFlashLoan/uniswapV*Callback) that writes state or moves assets without authenticating
#                     msg.sender (RE-08; "Missing access control on receiveFromBridge")
#   ACC_V10_EXPOSED   public function whose name marks an internal step (swapAndLiquify*, leading underscore, *Internal, *Step*) and
#                     that writes state (ACC-12)
RULES_V10 = os.environ.get('RULES_V10', '0') == '1'
_V10_PIDS = ('ACC_V10_FROM', 'ACC_V10_SETTER', 'ACC_V10_CALLBACK', 'ACC_V10_EXPOSED', 'ACC_V10_ACVAR', 'ACC_V10_OBJ')
# ACC_V10_OBJ (object-level authorisation, IDOR-like; dev miss analysis 2026-12-08: 62/83 misses are unguarded public functions): a
# parameter that names someone's resource (…Id, tokenId, account, user, from, onBehalf…) indexes a state DECREASE / delete / reset /
# owner change, or the asset moved out of the contract is read through it, and nothing compares msg.sender with that resource.
# ACC_V10_ACVAR (AChecker VAAC on source, RESEARCH_tools_2026-12-08.md AC-R1): the file's own access-control variables are the state
# variables compared with msg.sender (msg.sender == V / V == msg.sender / V() getter) or bool mappings read as V[msg.sender] in a
# condition; an unguarded public function that writes one fires. Exclusions: self-enrolment (key msg.sender, constant value, name not a
# privilege), paid/proof-gated writes, locked initializers.
V2_PIDS = V2_PIDS | frozenset(_V10_PIDS)
TIER.update({p: 'C' for p in _V10_PIDS})
_V10_SETTER_NAME = re.compile(r'^(?:set|update|change|add|remove|enable|disable|toggle|register|unregister|whitelist|blacklist|configure|'
                              r'pause|unpause|setup|approve[A-Z]|grant|revoke|transferOwnership|renounce)\w*$')
_V10_CB_NAME = re.compile(r'^(?:receive\w+|on\w*Received|\w*[Cc]allback|\w*Hook|notify\w*|handle\w*|\w*FromBridge|lzReceive|_?lzReceive|'
                          r'onFlashLoan|executeOperation|receiveFlashLoan|uniswapV\d\w*Call\w*|pancakeCall|tokensReceived|onTokenTransfer)$')
_V10_EXPOSED_NAME = re.compile(r'^(?:swapAndLiquify\w*|_\w+|\w+Internal|\w*Step\w*|swapTokensFor\w+|addLiquidity\w*Internal)$')
_V10_ALLOW = re.compile(r'(?i)allowance|_spendAllowance|isApprovedForAll|_isApprovedOrOwner|isApproved|approved|operator|_checkAuthorized|permit')
_V10_FROM_CALL = re.compile(r'(?:\.\s*(?:transferFrom|safeTransferFrom|burnFrom)|(?<![\w\.])(?:_transfer|_transferFrom|_burn|_burnFrom|_spend\w*))\s*\(\s*([A-Za-z_]\w*)\s*[,)]')

# pattern cu bi THAY bang V2 (bat V2 thi bo)
SUPERSEDED = frozenset({'ACC_CTX', 'ACC_009', 'ACC_016', 'ACC_014'})

_SENDER = r'(?:msg\s*\.\s*sender|tx\s*\.\s*origin)'
_EOA_RE = re.compile(r'msg\s*\.\s*sender\s*[!=]=\s*tx\s*\.\s*origin|tx\s*\.\s*origin\s*[!=]=\s*msg\s*\.\s*sender')
_COND_HEAD = re.compile(r'\b(require|assert|if|while)\s*\(')
_ACL_NAME = re.compile(r'(?i)^(?:only|auth|is[A-Z_]?\w*(?:owner|admin|auth|operator|minter|manager|controller|governor|whitelist)|'
                       r'restricted|requires?auth|ownerOnly|adminOnly|ifAdmin|ifOwner|protected|onlymanyowners|onlyowner|'
                       r'has[A-Z]\w*Role|permission|guard|admin|owner)')
_NOT_ACL_NAME = re.compile(r'(?i)^(?:when|nonReentrant|noReentr|lock|valid|not|is(?:Not)?Paused|after|before|during|'
                           r'atStage|inState|costs|onlyPayloadSize|onlyHuman|onlyAfter|onlyBefore|onlyWhen|onlyIf|onlyDuring|'
                           r'onlyValid|onlyNot|onlyInState|onlyInEmergency|onlyWhile)')
_OWNER_VAR = re.compile(r'(?i)^(?:m_|_)?(?:contract|super|main|current|pending|new|the|my)?_?(?:owner|admin|administrator|creator|'
                        r'ceo|cfo|coo|cto|manager|controller|governance|governor|operator|authority|minter|master|boss|'
                        r'dev|developer|signer|guardian|keeper|banker|dealer|house|croupier|moderator|curator|supervisor)s?'
                        r'(?:_?address|_?addr|_?wallet)?_?$|^_?(?:is|can)_?(?:owner|admin|operator|minter|manager|signer)s?$'
                        r'|^_?(?:authori[sz]ed|admins|owners|whitelistAdmins|supervisors|curators)$')
_OWNER_MOD_NAME = re.compile(r'(?i)^_?(?:only|by|is|if)_?(?:the)?_?(?:owner|admin|administrator|creator|manager|dev|developer|ceo|founder|controller|operator|governance|authorized|minter|curator|supervisor)s?_?$')
_AUTH_FN = re.compile(r'(?i)sender|auth|owner|admin|role|allowed|permit|whitelist|operator|governance|controller')
_IMPL_VAR = re.compile(r'(?i)^_?(?:implementation|impl|logic|logicContract|masterCopy|target|proxyTarget|currentImplementation)$')
_PARAM_VAR = re.compile(r'(?i)(?:fee|rate|price|wallet|beneficiary|treasury|oracle|token|cap|limit|reward|bonus|'
                        r'commission|tax|multiplier|percent|router|pair|vault|feed|recipient|collector|paused|enabled)')
_INIT_NAME = re.compile(r'(?i)^_?(?:init\w*|initiali[sz]e\w*|setup|set_?up|configure)$')
_BAL = r'(?:this\s*\.\s*balance|address\s*\(\s*this\s*\)\s*\.\s*balance)'
_VIS = re.compile(r'\b(?:public|external|internal|private)\b')


_TOK_RE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', re.S)


def _blank(code):
    """R7: bo chu thich + thay chuoi bang "" theo THU TU XUAT HIEN (mot regex duy nhat), giu so dong.
    analyzer_rules_v4.blank() xu ly /*..*/ TRUOC //, nen '//****** Ownable' mo mot 'block comment' gia va xoa
    ca doan code toi '*/' tiep theo (do tren CGT: contract Ownable bien mat -> constructor dung ten bi bao)."""
    def sub(m):
        g = m.group(0)
        if g.startswith('//'):
            return ''
        if g.startswith('/*'):
            return re.sub(r'[^\n]', ' ', g)
        return '""'
    t = _TOK_RE.sub(sub, code or '')
    return re.sub(r'\b_msgSender\s*\(\s*\)', 'msg.sender', t)


def _definitions(source, kind):
    t = _blank(source)
    out = {}
    for m in re.finditer(r'\b' + kind + r'\s+([A-Za-z_]\w*)\s*(?:\([^)]*\))?[^;{]*\{', t):
        b = m.end() - 1
        out.setdefault(m.group(1), []).append(t[b:_v4._block_end(t, b)])
    return out


def _block_end(t, i):
    return _v4._block_end(t, i)


def _conditions(text):
    """Danh sach bieu thuc dieu kien (noi dung trong ngoac cua require/assert/if/while)."""
    out = []
    for m in _COND_HEAD.finditer(text):
        depth, j = 0, m.end() - 1
        for j in range(m.end() - 1, len(text)):
            if text[j] == '(':
                depth += 1
            elif text[j] == ')':
                depth -= 1
                if depth == 0:
                    break
        out.append((m.group(1), text[m.end():j], m.start(), j + 1))
    return out


def _sender_cond(cond, params=()):
    c = _EOA_RE.sub(' ', cond)
    for p in params:                                   # msg.sender == _owner (tham so do nguoi goi chon) khong phai guard
        c = re.sub(r'msg\s*\.\s*sender\s*[!=]=\s*' + re.escape(p) + r'\b|\b' + re.escape(p) + r'\s*[!=]=\s*msg\s*\.\s*sender', ' ', c)
    return bool(re.search(r'\b' + _SENDER + r'\b', c))


class AccInfo:
    """Thong tin cap file (cache tren analyzer)."""

    def __init__(self, source, state_vars=None):
        self.src = source or ''
        t = _blank(self.src)
        self.t = t
        self.mods = _definitions(self.src, 'modifier')
        self.funcs = _definitions(self.src, 'function')
        self.contracts = re.findall(r'\b(?:contract|library)\s+([A-Za-z_]\w*)', t)
        self.state_vars = set(state_vars or ())
        m = re.search(r'pragma\s+solidity\s*[\^>=<~ ]*\s*0\s*\.\s*(\d+)', t)
        self.minor = int(m.group(1)) if m else None
        self._mod_cache = {}
        self._fn_cache = {}
        # ham 'vi tu nguoi goi': than co 'return <..msg.sender..>' (isOwner(): return msg.sender == _owner)
        self.sender_preds = {n for n, bs in self.funcs.items()
                             if any(re.search(r'\breturn\b[^;]*\bmsg\s*\.\s*sender\b', b) for b in bs)}
        self._pred_re = re.compile(r'(?<![\w\.])(?:' + '|'.join(map(re.escape, self.sender_preds)) + r')\s*\(') \
            if self.sender_preds else None
        # header cua moi ham co than (de xet modifier cua ham duoc goi)
        self.fheaders = {}
        for m in re.finditer(r'\bfunction\s+([A-Za-z_]\w*)\s*\([^{;]*\{', t):
            self.fheaders.setdefault(m.group(1), []).append(m.group(0))

    # ---------- modifier ----------
    def modifier_kind(self, name):
        """'guard' (than co chan theo nguoi goi), 'nop' (ten quyen, doc msg.sender nhung khong chan / than rong),
        'other' (kiem tra trang thai, mutex...), None (khong dinh nghia trong file)."""
        if name in self._mod_cache:
            return self._mod_cache[name]
        bodies = self.mods.get(name)
        if not bodies:
            k = None
        else:
            kinds = [self._modifier_body_kind(name, b) for b in bodies]
            k = 'inv' if 'inv' in kinds else ('guard' if 'guard' in kinds else ('nop' if 'nop' in kinds else 'other'))
        self._mod_cache[name] = k
        return k

    def _modifier_body_kind(self, name, body):
        pre = body.split('_;', 1)[0] if '_;' in body else body
        if _OWNER_MOD_NAME.match(name) and self._inverted(pre):
            return 'inv'                              # A4b: kiem tra DAO NGUOC (moi nguoi tru owner deu qua)
        if self._body_guards(body, depth=0, mod_pre=pre):
            return 'guard'
        if re.search(r'(?<![\w\.])(?!require\b|assert\b|if\b|emit\b)[A-Za-z_]\w*\s*\([^;]*\bmsg\s*\.\s*sender\b', pre):
            return 'guard'                            # H6: checkRole(msg.sender, ROLE) - ham duoc goi tu revert (Slither is_protected)
        nested = self._placeholder_nested(body)
        if nested and any(self._is_sender_cond(c) for _, c, _, _ in _conditions(body)):
            return 'guard'                            # if (!isIssuer(msg.sender)) {..} else { _; }
        # than modifier ten quyen ma khong chan: khong require/assert/revert/throw, khong goi ham nao
        # (ham duoc goi co the revert - checkRole(msg.sender, r)), '_' khong nam trong nhanh
        if _ACL_NAME.match(name) and not _NOT_ACL_NAME.match(name) and not nested:
            calls = set(re.findall(r'(?<![\w\.])([A-Za-z_]\w*)\s*\(', body)) - {'if', 'emit', 'while', 'for'}
            calls = {c for c in calls if not c[:1].isupper()}       # su kien kieu cu: Error(...)
            if not calls and not re.search(r'\b(?:require|assert|revert|throw)\b|\.\s*\w+\s*\(', body) \
                    and (re.search(r'\bmsg\s*\.\s*sender\b', body) or not re.search(r'\w', body.replace('_;', '').strip('{} \n\t;'))):
                return 'nop'
        return 'other'

    @staticmethod
    def _placeholder_nested(body):
        m = re.search(r'(?<![\w\.])_\s*(?:;|\})', body)
        i = m.start() if m else -1
        if i < 0:
            return False
        depth = 0
        for ch in body[:i]:
            depth += (ch == '{') - (ch == '}')
        return depth >= 2

    def _is_sender_cond(self, cond, params=()):
        if _sender_cond(cond, params) or (self._pred_re is not None and self._pred_re.search(cond)):
            return True
        for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*\(', cond):   # H6b: sender_is(KEY), isAuthorized() dinh nghia ngoai file
            if m.group(1) not in self.funcs and _AUTH_FN.search(m.group(1)):
                return True
        return False

    @staticmethod
    def _inverted(pre, acl_name=True):
        """Than modifier chi co dieu kien nguoi goi DAO NGUOC: require(msg.sender != owner) hoac
        if (msg.sender == owner) revert/throw. Dieu kien co &&/|| -> khong ket luan."""
        found = False
        for kw, cond, s, e in _conditions(pre):
            if not re.search(r'\bmsg\s*\.\s*sender\b', cond):
                continue
            if kw in ('require', 'assert'):
                cond = re.sub(r'\s*,\s*""\s*$', '', cond)          # require(x, "thong bao")
            if re.search(r'&&|\|\||tx\s*\.\s*origin', cond):
                return False
            one = r'^\s*(?:msg\s*\.\s*sender\s*{op}\s*[A-Za-z_][\w\.]*|[A-Za-z_][\w\.]*\s*{op}\s*msg\s*\.\s*sender)\s*$'
            other = re.sub(r'msg\s*\.\s*sender|[!=]=|\s', '', cond).split('.')[-1]
            if not acl_name and not _OWNER_VAR.match(other):
                return False                          # ten modifier khong mang nghia quyen: chi khi so voi bien owner/admin
            if kw in ('require', 'assert') and re.match(one.format(op='!='), cond):
                found = True
            elif kw == 'if' and re.match(one.format(op='=='), cond) and re.match(r'\s*(?:\{\s*)?(?:revert|throw)\b', pre[e:e + 80]):
                found = True
            else:
                return False
        return found

    def _body_guards(self, body, depth=0, mod_pre=None, params=()):
        """Than (ham/modifier) co dieu kien chan tren nguoi goi."""
        # phu thuoc du lieu 1 buoc (nhu Slither all_conditional_solidity_variables_read): bien cuc bo gan tu
        # bieu thuc co msg.sender (uint ownerIndex = m_ownerIndex[uint(msg.sender)]; if (ownerIndex == 0) return;)
        tainted = {m.group(1) for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*=(?!=)\s*[^;]*\bmsg\s*\.\s*sender\b[^;]*;', body)}
        for kw, cond, s, e in _conditions(body):
            # H7: co gan trong nhanh if(msg.sender == admins[i]) { isAdmin = true; } -> isAdmin phu thuoc nguoi goi
            if kw == 'if' and _sender_cond(cond, params):
                blk = body[e:]
                bm = re.match(r'\s*\{', blk)
                blk = blk[:_block_end(blk, bm.end() - 1)] if bm else blk.split(';', 1)[0]
                tainted |= {m.group(1) for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*=(?!=)', blk)}
        taint_re = re.compile(r'\b(?:' + '|'.join(map(re.escape, tainted)) + r')\b') if tainted else None
        for kw, cond, s, e in _conditions(body):
            if not (self._is_sender_cond(cond, params) or (taint_re is not None and taint_re.search(cond))):
                continue
            if kw in ('require', 'assert'):
                c2 = re.sub(r'\s*,\s*""\s*$', '', cond)
                if re.fullmatch(r'\s*(?:msg\s*\.\s*sender\s*!=\s*[\w\.\[\]\(\)]+|[\w\.\[\]\(\)]+\s*!=\s*msg\s*\.\s*sender)\s*', c2):
                    continue                          # require(msg.sender != owner): chi LOAI TRU 1 dia chi, khong phai phan quyen
                return True
            # if(..msg.sender..): chi tinh khi nhanh la throw/revert/return, hoac than if bao '_'/thao tac
            tail = body[e:e + 200]
            if re.match(r'\s*(?:\{\s*)?(?:throw|revert|return)\b', tail):
                return True
            tm = re.match(r'\s*\{', tail)
            if tm and re.search(r'\b(?:throw|revert|return)\b', body[e:][:_block_end(body[e:], tm.end() - 1)]):
                return True                          # if (msg.sender != owner) { emit Error(..); return; }
            if mod_pre is not None:
                # modifier: 'if (msg.sender == owner) _;'  hoac  'if (..) { _; }'
                if re.match(r'\s*(?:\{\s*)?_\s*(?:;|\}|$)', tail):
                    return True                      # ke ca '_' kieu cu khong co ';' (if (msg.sender == owner) _ })
            else:
                if re.match(r'\s*\{', tail) or re.match(r'\s*[A-Za-z_]', tail):
                    return True                      # if (msg.sender == owner) { ... } : thao tac nam trong nhanh duoc bao ve
        if depth < 2:
            qual = {m.group(2) for m in re.finditer(r'\b([A-Z]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(', body) if m.group(1) in self.contracts}
            for callee in (set(re.findall(r'(?:(?<![\w\.])|(?<=\bsuper\.))([A-Za-z_]\w*)\s*\(', body)) | qual) - _v4._KEYWORDS:
                if callee in self.mods:
                    continue
                if any(self._header_guarded(h) for h in self.fheaders.get(callee, [])):
                    return True                       # mint(wad) -> mint(address, wad) auth
                for b in self.funcs.get(callee, []):
                    key = (callee, depth)
                    if key not in self._fn_cache:
                        self._fn_cache[key] = self._body_guards(b, depth + 1)
                    if self._fn_cache[key]:
                        return True
        return False

    def owner_writer(self, name, depth=0, allow_once=False):
        """Ham `name` (dinh nghia trong file, khong guard, khong co co 1 lan) ghi bien quyen tu msg.sender / tham so cua no."""
        key = ('ow', name, depth, allow_once)
        if key in self._fn_cache:
            return self._fn_cache[key]
        self._fn_cache[key] = False
        res = False
        if name in self.contracts:
            self._fn_cache[key] = False
            return False                             # constructor kieu cu cua contract khac
        for h in self.fheaders.get(name, []):
            hh = h.split('{', 1)[0]
            if re.search(r'\b(?:view|pure|constant)\b', hh) or self._header_guarded(hh):
                continue
            if not allow_once and any(re.search(r'(?i)initiali[sz]er|uninitiali[sz]ed|notInitiali[sz]ed|onlyInit|^initer$', n) for n in _v4.header_modifiers(hh)):
                continue
            ps = {p for p in _v4._param_names(hh) if p}
            for b in self.funcs.get(name, []):
                if self._body_guards(b, params=ps):
                    continue
                for wm in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*=(?!=)\s*([^;]+);', b):
                    if _OWNER_VAR.match(wm.group(1)) and (not self.state_vars or wm.group(1) in self.state_vars) \
                            and _is_attacker_value(wm.group(3), ps) and (allow_once or not _once_guard(b, wm.group(1))):
                        res = True
                if not res and depth < 1:
                    res = any(self.owner_writer(c, depth + 1, allow_once) for c in set(re.findall(r'(?<![\w\.])([A-Za-z_]\w*)\s*\(', b)) - {name})
        self._fn_cache[key] = res
        return res

    def uninitialized_impl(self, snippet):
        """Contract bao quanh: khong co constructor (constructor() / ham trung ten) va co selfdestruct/suicide/delegatecall."""
        t = self.t
        key = _blank(snippet).strip().split('\n')[0].strip()
        pos = t.find(key) if key else -1
        if pos < 0:
            return False
        names = [(m.start(), m.group(1)) for m in re.finditer(r'\b(?:contract|library)\s+([A-Za-z_]\w*)', t[:pos])]
        if not names:
            return False
        start, cname = names[-1]
        nxt = re.search(r'\b(?:contract|interface|library)\s+[A-Za-z_]\w*', t[pos:])
        seg = t[start:pos + (nxt.start() if nxt else len(t) - pos)]
        if re.search(r'\bconstructor\s*\(|\bfunction\s+' + re.escape(cname) + r'\s*\(', seg):
            return False
        return bool(re.search(r'\b(?:selfdestruct|suicide)\s*\(|\.\s*delegatecall\b', seg))

    def in_interface(self, snippet):
        """snippet nam trong contract ten *Interface / I[A-Z]* hoac contract khong co ham nao co than."""
        t = self.t
        key = _blank(snippet).strip().split('\n')[0].strip()
        pos = t.find(key) if key else -1
        if pos < 0:
            return False
        names = [(m.start(), m.group(1)) for m in re.finditer(r'\b(?:contract|interface|library)\s+([A-Za-z_]\w*)', t[:pos])]
        if not names:
            return False
        start, cname = names[-1]
        if re.search(r'Interface$|^I[A-Z]\w*$', cname):
            return True
        nxt = re.search(r'\b(?:contract|interface|library)\s+[A-Za-z_]\w*', t[pos:])
        seg = t[start:pos + (nxt.start() if nxt else len(t) - pos)]
        return not re.search(r'\bfunction\s+\w+\s*\([^;{]*\{', seg) and bool(re.search(r'\bfunction\s+\w+\s*\([^;{]*;', seg))

    # ---------- function ----------
    def _header_guarded(self, header):
        h = header.split('{', 1)[0]
        if re.search(r'\b(?:internal|private)\b', h) is None and False:
            return False
        for name in _v4.header_modifiers(h):
            k = self.modifier_kind(name) if name in self.mods else None
            if k == 'guard' or (k is None and _ACL_NAME.match(name) and not _NOT_ACL_NAME.match(name)):
                return True
        return False

    def function_guarded(self, header, body, params=()):
        # doi so cua modifier doc msg.sender / goi vi tu nguoi goi: pre_cond(isOwner()), only(msg.sender == x)
        hb = _blank(header)
        tail = hb[hb.find(')') + 1:] if ')' in hb else ''
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(([^;{]*?)\)\s*(?=[A-Za-z_{]|$)', tail):
            if m.group(1) != 'returns' and self._is_sender_cond(m.group(2), params):
                return True
        for name in _v4.header_modifiers(header):
            if name in ('public', 'external', 'internal', 'private', 'payable', 'view', 'pure', 'constant',
                        'returns', 'virtual', 'override', 'memory', 'calldata', 'storage'):
                continue
            k = self.modifier_kind(name)
            if k == 'guard':
                return True
            if k is None and _ACL_NAME.match(name) and not _NOT_ACL_NAME.match(name):
                return True                           # modifier import: tin ten
        return self._body_guards(body, params=params)

    def is_constructor(self, fname, header):
        if re.match(r'\s*constructor\b', header):
            return True
        return fname in self.contracts             # constructor kieu cu (ten trung CHINH XAC 1 contract)


def get_info(analyzer, state_vars=None):
    info = getattr(analyzer, '_accv2_cache', None)
    if info is None:
        info = AccInfo(getattr(analyzer, 'source_code', '') or '', state_vars)
        analyzer._accv2_cache = info
    return info


def _once_guard(body, var):
    """Chi gan 1 lan: require(owner == 0) / if (initialized) throw / require(!initialized)."""
    for kw, cond, s, e in _conditions(body):
        if re.search(r'\b' + re.escape(var) + r'\b', cond) or re.search(r'(?i)\binit\w*|initiali[sz]|\bsetup\w*|configured|\blocked\b|\bstarted\b', cond):
            return True
    return False


def _is_attacker_value(val, params):
    v = val.strip()
    for _ in range(3):                               # H20: uint(msg.sender), address(uint160(x)), payable(x)
        v = re.sub(r'^(?:address|payable|uint\d*)\s*\(\s*(.*)\s*\)$', r'\1', v).strip()
    v = re.sub(r'^([A-Za-z_]\w*)\s*\[[^\]]*\]$', r'\1', v)      # _owners[i]
    if re.match(r'^' + _SENDER + r'$', v):
        return True
    if v in params:
        return True
    if v in ('true', '1'):
        return True
    return False


def _balance_reversal_hits(func_source, info, header, body, params):
    """V11 ACC_BALREV: reversed caller-balance guard plus payout and debit.

    This is deliberately narrower than generic unprotected-withdrawal rules:
    all three statements must use the same parameter, mapping slot and caller.
    """
    if not RULES_V11:
        return []
    # Checked subtraction rolls the whole transaction back on modern Solidity.
    if info.minor is not None and info.minor >= 8 and not re.search(r'\bunchecked\s*\{', body):
        return []
    # A real inherited/local access modifier still protects the function. Do
    # not let the balance predicate itself count as caller authorization.
    for name in _v4.header_modifiers(header):
        kind = info.modifier_kind(name)
        if kind == 'guard' or (kind is None and _ACL_NAME.match(name) and not _NOT_ACL_NAME.match(name)):
            return []
    if re.search(r'msg\s*\.\s*sender\s*==\s*\w*(?:owner|admin|role)\w*|'
                 r'\w*(?:owner|admin|role)\w*\s*==\s*msg\s*\.\s*sender', body, re.I):
        return []

    raw_lines = func_source.split('\n')
    compact_body = re.sub(r'\s+', '', body)
    out = []
    for kw, cond, start, end in _conditions(body):
        if kw not in ('require', 'assert'):
            continue
        cond0 = re.sub(r',\s*""\s*$', '', cond).strip()
        amount = slot = None
        m = re.fullmatch(r'\s*([A-Za-z_]\w*)\s*(?:>=|>)\s*([A-Za-z_]\w*\s*\[[^\]]*msg\s*\.\s*sender[^\]]*\])\s*', cond0)
        if m:
            amount, slot = m.group(1), m.group(2)
        else:
            m = re.fullmatch(r'\s*([A-Za-z_]\w*\s*\[[^\]]*msg\s*\.\s*sender[^\]]*\])\s*(?:<=|<)\s*([A-Za-z_]\w*)\s*', cond0)
            if m:
                slot, amount = m.group(1), m.group(2)
        if not amount or amount not in params or not slot:
            continue
        cslot = re.sub(r'\s+', '', slot)
        rest = re.sub(r'\s+', '', body[end:])
        payout_patterns = (
            r'(?:msg\.sender|payable\(msg\.sender\)|address\(msg\.sender\))\.(?:transfer|send)\(' + re.escape(amount) + r'\)',
            r'(?:msg\.sender|payable\(msg\.sender\)|address\(msg\.sender\))\.call\.value\(' + re.escape(amount) + r'\)',
            r'(?:msg\.sender|payable\(msg\.sender\)|address\(msg\.sender\))\.call\{[^}]*value:' + re.escape(amount) + r'[^}]*\}',
        )
        payout = next((re.search(p, rest) for p in payout_patterns if re.search(p, rest)), None)
        if payout is None:
            continue
        before_payout = rest[:payout.start()]
        if re.search(r'(?<![\w])' + re.escape(amount) + r'(?:=|\+=|-=|\*=|/=|\+\+|--)', before_payout):
            continue
        after_payout = rest[payout.end():]
        if not re.search(re.escape(cslot) + r'-=' + re.escape(amount) + r'\b', after_payout):
            continue
        if re.search(re.escape(cslot) + r'>=' + re.escape(amount) + r'\b|' +
                     re.escape(amount) + r'<=' + re.escape(cslot), compact_body[:end]):
            continue
        rel = body.count('\n', 0, start) + header.count('\n')
        code = raw_lines[rel].strip() if 0 <= rel < len(raw_lines) else cond0
        out.append((rel, _v4.strip_comment(code) or code, 'ACC_BALREV', 'A7'))
    return out


def balance_reversal_crit_rel(func_source):
    """Header, reversed guard, payout and debit lines for ACC_BALREV slices."""
    clean = _blank(func_source)
    lines = clean.split('\n')
    out = {0}
    guard = next((i for i, line in enumerate(lines) if re.search(
        r'(?:>=|>)\s*\w+\s*\[[^\]]*msg\s*\.\s*sender|'
        r'\w+\s*\[[^\]]*msg\s*\.\s*sender[^\]]*\]\s*(?:<=|<)', line)), None)
    if guard is not None:
        out.add(guard)
        for i in range(guard + 1, len(lines)):
            if re.search(r'msg\s*\.\s*sender\s*\.\s*(?:transfer|send|call)\b', lines[i]):
                out.add(i)
            if re.search(r'\[[^\]]*msg\s*\.\s*sender[^\]]*\]\s*-=', lines[i]):
                out.add(i)
                break
    return sorted(out)


def detect(func_source, info):
    """-> [(rel_line, code, pid, subtype)] cho 1 ham (func_source tu header toi '}')."""
    t = _blank(func_source)
    if '{' not in t:
        return []
    header = t.split('{', 1)[0]
    hm = re.match(r'\s*function\s+([A-Za-z_]\w*)\s*\(', header)
    if not hm:
        return []                                  # constructor() / fallback / receive / modifier
    fname = hm.group(1)
    if info.is_constructor(fname, header):
        return []
    if re.search(r'\b(?:internal|private|view|pure|constant)\b', header):
        return []
    body = t[len(header):]
    params = {p for p in _v4._param_names(header) if p}
    balrev = _balance_reversal_hits(func_source, info, header, body, params)
    if info.function_guarded(header, body, params):
        return balrev
    hmods = [n for n in _v4.header_modifiers(header)]
    # H10b: modifier chan khoi tao lai (initializer, only_uninitialized, notInitialized...) = chi chay 1 lan
    once_mod = any(re.search(r'(?i)initiali[sz]er|uninitiali[sz]ed|notInitiali[sz]ed|onlyInit|whenNotInit|beforeInit|^initer$|^notInited$|^onlyOnce$', n) for n in hmods)
    # H11: thao tac co tra tien (dieu kien doc msg.value) = mua ban; bang chung Merkle/chu ky = da uy quyen
    conds = ' '.join(c for _, c, _, _ in _conditions(body))
    paid = bool(re.search(r'\bmsg\s*\.\s*value\b', conds))
    proof = bool(re.search(r'\becrecover\s*\(|(?i:merkle)|[!=]=\s*_?\w*(?:root|Root|hash|Hash)\w*\s*$', conds + ' ' + body.split('\n')[0]) or
                 any(re.search(r'(?i)(?:root|hash)\w*\s*$|^\s*\w*(?:root|hash)', c) for _, c, _, _ in _conditions(body)))
    # H12: dieu kien KHONG theo nguoi goi (thoi gian / trang thai / so du) tren duong toi thao tac, ke ca modifier co require
    _gate = re.compile(r'(?<![\w\.])now\b|block\s*\.\s*(?:timestamp|number)|\.\s*balance\b|msg\s*\.\s*value|(?i:state|stage|phase|ended|finish|closed|deadline|endtime|starttime|expire|period)')
    mod_conds = [c for n in hmods if n in info.mods for b in info.mods[n] for _, c, _, _ in _conditions(b)]
    gated = any(_gate.search(c) for c in [c for _, c, _, _ in _conditions(body)] + mod_conds)
    # R5a: bang chung bi mat (preimage hash / chu ky ecrecover) mo khoa selfdestruct = tien thuong/HTLC co chu y
    gated = gated or any(re.search(r'\b(?:keccak256|sha3|sha256|ecrecover)\s*\(', c) for _, c, _, _ in _conditions(body))
    no_vis = not _VIS.search(header)
    sub_extra = ''
    if fname.lower() in {c.lower() for c in info.contracts} or _INIT_NAME.match(fname):
        sub_extra = 'A3'
    elif no_vis and (info.minor is None or info.minor < 5):
        sub_extra = 'A5'
    lines = t.split('\n')
    out = list(balrev)
    seen = {(i, pid) for i, _code, pid, _sub in balrev}

    def add(i, pid, sub):
        nonlocal sub_extra
        # H19: ham public KHONG tham so quyen, tu gan owner = msg.sender = constructor viet sai ten (SWC-118 IamMissing/Constructor)
        if pid == 'ACC_OWN' and not sub_extra and re.search(r'(?<![\w\.])\w+\s*(?:\[[^\]]*\])?\s*=\s*(?:\w+\s*\(\s*)?msg\s*\.\s*sender\b', lines[i]) \
                and _OWNER_VAR.match(re.match(r'\s*([A-Za-z_]\w*)', lines[i]).group(1) if re.match(r'\s*([A-Za-z_]\w*)', lines[i]) else ''):
            sub_extra = 'A3'
        if pid == 'ACC_OWN' and sub_extra == 'A3':
            i = 0                                    # H19 (SWC-118): loi la TEN/HEADER ham; dong ghi owner nam trong _crit_lines
        if (i, pid) in seen:
            return
        seen.add((i, pid))
        raw = func_source.split('\n')[i] if i < len(func_source.split('\n')) else lines[i]
        out.append((i, _v4.strip_comment(raw) or raw.strip(), pid, sub_extra or sub))

    for i, ln in enumerate(lines):
        if i == 0 and re.search(r'\bfunction\b', ln) and '{' not in ln.split(')', 1)[-1]:
            pass
        code = ln
        # A1 selfdestruct
        if re.search(r'\b(?:selfdestruct|suicide)\s*\(', code):
            add(i, 'ACC_SDG' if gated else 'ACC_SD', 'A1')   # H12: co dieu kien thoi gian/trang thai -> ung vien hang C
        # A1 delegatecall nguoi goi chon dich / du lieu
        m = re.search(r'([A-Za-z_][\w\.\[\]]*)\s*\.\s*(?:delegatecall|callcode)\s*(?:\{[^}]*\})?\s*\(([^;]*)', code)
        if m:
            tgt = m.group(1).split('.')[0].split('[')[0]
            args = m.group(2)
            first = re.split(r',', args, 1)[0].strip().rstrip(')').strip()
            if tgt in params or re.search(r'\bmsg\s*\.\s*data\b', args) or first in params:
                add(i, 'ACC_DLG', 'A1')       # dich do nguoi goi chon, hoac TOAN BO calldata do nguoi goi chon
        # A1 ghi bien quyen / implementation / A6 setter
        for wm in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*=(?!=)\s*([^;]+);', code):
            var, idx, val = wm.group(1), wm.group(2), wm.group(3)
            if re.search(r'\b(?:address|bool|uint\d*|var|mapping|storage|memory)\s+' + re.escape(var) + r'\b', t):
                continue                            # bien cuc bo
            if info.state_vars and var not in info.state_vars:
                continue
            if _OWNER_VAR.match(var):
                if not _is_attacker_value(val, params):
                    continue
                if idx is not None:
                    key = idx.strip('[] ')
                    if not (key in params or re.match(r'^' + _SENDER + r'$', key)):
                        continue                    # R6: creators[_id] = msg.sender (khoa la bien cuc bo / id) - nghiep vu, khong phai cap quyen
                if _once_guard(body, var) or once_mod or paid or proof:
                    continue
                add(i, 'ACC_OWN', 'A1')
            elif idx is None and _IMPL_VAR.match(var) and val.strip() in params:
                if not (_once_guard(body, var) or once_mod):
                    add(i, 'ACC_UPG', 'A1')
            elif idx is None and _PARAM_VAR.search(var) and val.strip() in params \
                    and re.match(r'(?i)(?:set|change|update|modify)', fname) and not (_once_guard(body, var) or once_mod):
                add(i, 'ACC_SET', 'A6')
        # A1 rut toan bo so du cho nguoi goi / tham so
        dm = re.search(r'([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*(?:transfer|send)\s*\(\s*' + _BAL + r'|'
                       r'([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*call\s*(?:\.\s*value\s*\(\s*|\{\s*value\s*:\s*)' + _BAL, code)
        if dm and _DRAIN_ON:
            to = (dm.group(1) or dm.group(2) or '')
            to = re.sub(r'^(?:address|payable)\s*\(\s*(.*?)\s*\)$', r'\1', to).replace(' ', '')
            if re.match(r'^msg\s*\.\s*sender$', to) or to in params:
                add(i, 'ACC_DRAIN', 'A1')
        # H18: gui luong ETH CO DINH cho nguoi goi bat ky, ham khong co dieu kien nao (SWC-105 'Unprotected Ether
        # Withdrawal': goi lap lai la rut het). Khoi phuc nhanh 'gui ETH co dinh' cua ACC_CTX cu (SolidiFI) bi mat khi V2 thay ACC_CTX.
        if not conds.strip() and not mod_conds and re.search(
                r'\bmsg\s*\.\s*sender\s*\.\s*(?:transfer|send)\s*\(\s*\d[\d_]*(?:\.\d+)?\s*(?:ether|finney|szabo|wei|gwei)?\s*\)'
                r'|\bmsg\s*\.\s*sender\s*\.\s*call\s*(?:\.\s*value\s*\(|\{\s*value\s*:)\s*\d[\d_]*(?:\.\d+)?\s*(?:ether|finney|szabo|wei|gwei)?\s*[)}]', code):
            add(i, 'ACC_SEND', 'A1')
        # A1 mint khong bao ve: totalSupply tang theo tham so, hoac _mint(tham so, tham so)
        mm = re.search(r'\b(?:_?totalSupply(?!\w*(?:Burn|burn))\w*|_?supply)\s*(?:\+=|=\s*[\w\.]*(?:totalSupply|supply)\w*\s*(?:\+|\.add\())\s*([^;]*)', code)
        if mm and any(re.search(r'\b' + re.escape(p) + r'\b', mm.group(1)) for p in params) and not (paid or proof):
            add(i, 'ACC_MINT', 'A1')
        km = re.search(r'\b_?mint\w*\s*\(\s*([A-Za-z_][\w\.]*)\s*,\s*([A-Za-z_]\w*)\s*\)', code)
        if km and km.group(2) in params and (km.group(1) in params or re.match(_SENDER, km.group(1))) and not (paid or proof):
            add(i, 'ACC_MINT', 'A1')
    # H20 (Parity 07/2017): goi ham noi bo GHI bien quyen tu du lieu nguoi goi (initWallet -> initMultiowned)
    # H20 vong 2: bo neu ham goi co co 1 lan (require(!initialized)) hoac xac minh chu ky (verifySignatures/ecrecover)
    once_any = _once_guard(body, '__khong_co_bien__')
    sig = bool(re.search(r'\becrecover\s*\(|(?<![\w\.])verify\w*\s*\(|(?i:signature)', body))
    if not any(o[2] == 'ACC_OWN' for o in out) and not (once_mod or paid or proof or once_any or sig):
        for i, ln in enumerate(lines):
            if i == 0:
                ln = ln[ln.find('{') + 1:] if '{' in ln else ''      # bo phan header (ten ham, modifier)
            for m in re.finditer(r'(?<![\w\.])(?<!new )([A-Za-z_]\w*)\s*\(([^;]*)', ln):
                callee, args = m.group(1), m.group(2)
                # H20 vong 2: bo goi constructor (new X / ten contract), doi so phai chua msg.sender hoac tham so cua ham goi
                if callee == fname or callee in _v4._KEYWORDS or callee in info.contracts:
                    continue
                if not (re.search(r'\bmsg\s*\.\s*sender\b', args) or any(re.search(r'\b' + re.escape(p) + r'\b', args) for p in params)):
                    continue
                if info.owner_writer(callee):
                    add(i, 'ACC_OWN', 'A1')
                    break
    # H21 (Parity 11/2017): init* chi chan bang co 'chua khoi tao', contract KHONG co constructor nhung co selfdestruct/
    # delegatecall -> ban thuc thi/library khong bao gio duoc khoi tao, ai cung goi init roi chiem quyen
    if _INIT_NAME.match(fname) and (once_mod or any(_once_guard(body, v) for v in info.state_vars if _OWNER_VAR.match(v))):
        writes = re.search(r'(?<![\w\.])(?:m_|_)?\w*owner\w*\s*(?:\[[^\]]*\])?\s*=(?!=)', body, re.I) or \
            any(info.owner_writer(c, allow_once=True) for c in set(re.findall(r'(?<![\w\.])([A-Za-z_]\w*)\s*\(', body)) if c != fname)
        if writes and info.uninitialized_impl(func_source):
            out.append((0, lines[0].strip(), 'ACC_INITLIB', 'A3'))
    if RULES_V10:
        out.extend(_v10_rules(fname, header, lines, params, info, paid or proof))
    return out


def _v10_state_vars(info):
    """Every state variable declared at contract level in the file (mappings, arrays, several per line), cached on info. The shared
    reentrancy_state_variables() list only keeps a few kinds and missed e.g. `mapping(address => bool) pairs`."""
    if getattr(info, '_v10_sv', None) is not None:
        return info._v10_sv
    t = info.t                                     # comment-blanked source kept by AccInfo
    names, depth, stmt, kind = set(), 0, '', None
    for ch in t:
        if ch == '{':
            depth += 1; stmt = ''
            continue
        if ch == '}':
            depth -= 1; stmt = ''
            continue
        if depth == 1:
            if ch == ';':
                st = ' '.join(stmt.split())
                if st and not re.match(r'(?:function|event|modifier|using|struct|enum|error|constructor|fallback|receive|import|pragma)\b', st):
                    lhs = re.split(r'(?<![=!<>])=(?![>=])', st)[0]      # '=>' of mapping types is not an initialiser
                    ids = re.findall(r'([A-Za-z_]\w*)\s*$', lhs.strip())
                    if ids:
                        names.add(ids[0])
                stmt = ''
            else:
                stmt += ch
    info._v10_sv = names | set(info.state_vars or ())
    return info._v10_sv


_V10_OBJ_PARAM = re.compile(r'(?i)^_?(?:\w*id|\w*ids|account|user|owner|holder|from|onbehalf\w*|for|who|staker|borrower|depositor|'
                            r'position\w*|order\w*|loan\w*|vault\w*|nft\w*|token(?:id)?|lock\w*|bid\w*|request\w*)$')
_V10_PRIV = re.compile(r'(?i)owner|admin|minter|operator|governor|guardian|manager|role|auth|whitelist|controller|keeper|signer|pauser|dev')


def _v10_acvars(info):
    """Access-control variables of the file (AChecker-style, source level), cached on info."""
    if getattr(info, '_v10_acv', None) is not None:
        return info._v10_acv
    t, sv = info.t, _v10_state_vars(info)
    SND = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))'
    acv = set()
    for m in re.finditer(SND + r'\s*[!=]=\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*[!=]=\s*' + SND, t):
        v = m.group(1) or m.group(2)
        for cand in (v, '_' + v, v.lstrip('_')):
            if cand in sv:
                acv.add(cand)
    bools = set(re.findall(r'mapping\s*\(\s*address\s*=>\s*bool\s*\)\s*(?:public|private|internal)?\s*([A-Za-z_]\w*)', t))
    for m in re.finditer(r'(?:require|assert|if)\s*\(\s*!?\s*([A-Za-z_]\w*)\s*\[\s*' + SND + r'\s*\]', t):
        if m.group(1) in bools:
            acv.add(m.group(1))
    info._v10_acv = acv
    return acv


def _v10_rules(fname, header, lines, params, info, paid_or_proof):
    """RULES_V10 access-control rules for one UNGUARDED public/external non-view function (see the comment at RULES_V10)."""
    out, done = [], set()
    body_all = '\n'.join(lines)
    sv = _v10_state_vars(info)

    def write_line(i, ln):
        for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:\.\s*\w+\s*)*(?:=|\+=|-=|\|=|&=)(?!=)\s*([^;]*)', ln):
            if m.group(1) in sv:
                return m
        return None

    objp = [p for p in params if _V10_OBJ_PARAM.match(p)]

    def push(i, pid, sub):
        if pid not in done:
            done.add(pid); out.append((i, lines[i].strip(), pid, sub))
    for i, ln in enumerate(lines):
        if i == 0:
            ln = ln[ln.find('{') + 1:] if '{' in ln else ''
        m = _V10_FROM_CALL.search(ln)
        if m and m.group(1) in params and not _V10_ALLOW.search(body_all):
            push(i, 'ACC_V10_FROM', 'A1')
        bm = re.search(r'(?<![\w\.])_?balances?\w*\s*\[\s*([A-Za-z_]\w*)\s*\]\s*-=', ln)
        if bm and bm.group(1) in params and not _V10_ALLOW.search(body_all):
            push(i, 'ACC_V10_FROM', 'A1')
        w = write_line(i, ln)
        if w is not None:
            rhs = w.group(2)
            from_param = any(re.search(r'\b' + re.escape(p) + r'\b', rhs) for p in params) or re.match(r'\s*(?:true|false)\b', rhs)
            if _V10_SETTER_NAME.match(fname) and from_param and not paid_or_proof:   # (self-enrolment kept: 2 dev TPs are self-registration bugs)
                push(i, 'ACC_V10_SETTER', 'A6')
            if _V10_CB_NAME.match(fname):
                push(i, 'ACC_V10_CALLBACK', 'A1')
            if _V10_EXPOSED_NAME.match(fname):
                push(i, 'ACC_V10_EXPOSED', 'A1')
        if objp and w is not None and not paid_or_proof:
            idx = re.findall(r'\[\s*([A-Za-z_]\w*)\s*\]', ln[w.start():w.end()])
            op = ln[w.start():w.end()]
            dec = re.search(r'-=|\.\s*owner\s*=|=\s*(?:0|false|address\s*\(\s*0\s*\))\s*$', op.rstrip(';').rstrip()) or re.search(r'\bdelete\b', ln)
            if dec and any(k in objp for k in idx):
                push(i, 'ACC_V10_OBJ', 'A1')
        if objp and re.search(r'\bdelete\s+[A-Za-z_]\w*\s*\[\s*(' + '|'.join(map(re.escape, objp)) + r')\s*\]', ln):
            push(i, 'ACC_V10_OBJ', 'A1')
        if objp and re.search(r'\.\s*(?:transfer|safeTransfer|safeTransferFrom|transferFrom|call)\w*\s*[\({]', ln) and \
                re.search(r'\[\s*(?:' + '|'.join(map(re.escape, objp)) + r')\s*\]', ln):
            push(i, 'ACC_V10_OBJ', 'A1')
        if w is not None and w.group(1) in _v10_acvars(info) and not paid_or_proof:
            key = re.search(r'\[\s*([^\]]*)\]', ln[w.start():w.end()])
            self_enrol = key and re.search(r'msg\.sender|_msgSender', key.group(1)) and re.match(r'\s*(?:true|false|\d+)\b', w.group(2)) \
                and not _V10_PRIV.search(w.group(1))
            locked_init = _INIT_NAME.match(fname) and (re.search(r'(?i)initiali[sz]er|onlyInitializing', header) or
                                                       re.search(r'(?i)initiali[sz]ed\s*=\s*true', body_all))
            if not self_enrol and not locked_init:
                push(i, 'ACC_V10_ACVAR', 'A1')
        if _V10_CB_NAME.match(fname) and re.search(r'\.\s*(?:transfer|safeTransfer|transferFrom|safeTransferFrom|call|mint|burn)\w*\s*[\({]', ln):
            push(i, 'ACC_V10_CALLBACK', 'A1')
    return out


def detect_modifier(mod_source, mod_name, info):
    """A4: modifier ten quyen ma than khong chan -> anchor tai dong doc msg.sender (hoac dong '_;')."""
    kind = info.modifier_kind(mod_name)
    if kind not in ('nop', 'inv'):
        return []
    if kind == 'nop' and info.in_interface(mod_source):
        return []                                  # R5b: modifier rong trong contract giao dien (XInterface) - ban that o noi khac
    t = _blank(mod_source)
    lines = t.split('\n')
    if kind == 'inv':
        for i, ln in enumerate(lines):
            if re.search(r'\bmsg\s*\.\s*sender\b', ln):
                return [(i, mod_source.split('\n')[i].strip(), 'ACC_MODINV', 'A4')]
    for i, ln in enumerate(lines):
        if re.search(r'\bmsg\s*\.\s*sender\b', ln) and i > 0:
            return [(i, mod_source.split('\n')[i].strip(), 'ACC_MODNOP', 'A4')]
    for i, ln in enumerate(lines):
        if re.search(r'(?<!\w)_\s*;', ln):
            return [(i, mod_source.split('\n')[i].strip(), 'ACC_MODNOP', 'A4')]
    return [(0, lines[0].strip(), 'ACC_MODNOP', 'A4')]


def txorigin_tier(line):
    """A2: ACC_013/ACC_003 da qua txorigin_compared (V4). Tier A chi khi tx.origin so voi DANH TINH CO QUYEN
    (owner/admin/... hoac mapping quyen); con lai B (Phan bien Nhan L104: cbAddress/getPrice/_winners[i])."""
    t = _blank(line)
    if re.search(r'\b(?:require|assert)\s*\(', t) and not re.search(r'==\s*tx\s*\.\s*origin|tx\s*\.\s*origin\s*==', t):
        return 'C'                                     # H17: require(x != tx.origin) = LOAI TRU, khong cap quyen
    if re.search(r'tx\s*\.\s*origin\s*[!=]=\s*0x[0-9a-fA-F]{40}|0x[0-9a-fA-F]{40}\s*[!=]=\s*tx\s*\.\s*origin', t):
        return 'A'                                     # H17: so voi dia chi co dinh (dia chi quan tri ghi cung)
    for m in re.finditer(r'([A-Za-z_][\w\.]*(?:\[[^\]]*\])?)\s*[!=]=\s*tx\s*\.\s*origin|tx\s*\.\s*origin\s*[!=]=\s*([A-Za-z_][\w\.]*)', t):
        other = (m.group(1) or m.group(2) or '').split('[')[0].split('.')[-1]
        if _OWNER_VAR.match(other):
            return 'A'
    if re.search(r'\b([A-Za-z_]\w*)\s*\[\s*tx\s*\.\s*origin\s*\]', t):
        name = re.search(r'\b([A-Za-z_]\w*)\s*\[\s*tx\s*\.\s*origin\s*\]', t).group(1)
        if _OWNER_VAR.match(name) or re.match(r'(?i)(?:auth|allowed|whitelist|role)', name):
            return 'A'
    return 'C'                                         # R6: tx.origin so voi thu KHAC danh tinh co quyen: mu 3/10 -> C


DESC = {'ACC_INITLIB': 'Initializer of a never-initialized implementation/library (Parity 2017)', 'ACC_SD': 'Unprotected selfdestruct (SWC-106)', 'ACC_SEND': 'Fixed Ether amount sent to any caller (SWC-105)', 'ACC_SDG': 'Selfdestruct callable by anyone after a time/state condition', 'ACC_OWN': 'Unprotected owner/role write (SWC-105)',
        'ACC_DLG': 'Caller-controlled delegatecall without guard', 'ACC_DRAIN': 'Unprotected withdrawal of whole balance',
        'ACC_MINT': 'Unprotected mint', 'ACC_UPG': 'Unprotected implementation upgrade',
        'ACC_MODNOP': 'Access modifier that does not revert', 'ACC_MODINV': 'Access modifier with inverted caller check', 'ACC_SET': 'Unprotected critical parameter setter',
        'ACC_BALREV': 'Reversed caller-balance withdrawal guard'}


def crit_rel(func_source):
    """Dong tuong doi (0 = header) can co trong slice: header + moi dieu kien doc msg.sender/tx.origin."""
    t = _blank(func_source)
    out = {0}
    for kw, cond, s, e in _conditions(t):
        if re.search(r'\b' + _SENDER + r'\b', cond):
            out.add(t.count('\n', 0, s))
    return sorted(out)


def crit_vars(code):
    t = _blank(code)
    out = []
    for m in re.finditer(r'(?<![\w\.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=(?!=)|[!=]=)', t):
        if _OWNER_VAR.match(m.group(1)) or _IMPL_VAR.match(m.group(1)):
            out.append(m.group(1))
    for m in re.finditer(r'[!=]=\s*([A-Za-z_]\w*)', t):
        if _OWNER_VAR.match(m.group(1)):
            out.append(m.group(1))
    return sorted(set(out))


def var_lines(info, var, cap=10):
    """Dong tuyet doi (1-based) khai bao bien trang thai + cac cau GHI bien do trong file."""
    out = []
    for i, ln in enumerate(info.t.split('\n')):
        if re.search(r'(?<![\w\.])' + re.escape(var) + r'\s*(?:\[[^\]]*\])?\s*=(?!=)', ln) or \
                re.search(r'^\s*(?:address|mapping|bool)\b[^;(]*\b' + re.escape(var) + r'\s*[;=]', ln):
            out.append(i + 1)
            if len(out) >= cap:
                break
    return out


def txorigin_eoa_alias(line, func_source):
    """'address _addr = msg.sender; require(_addr == tx.origin)' = kiem tra EOA qua bi danh -> ACC_015, khong phai SWC-115."""
    t = _blank(line)
    fs = _blank(func_source or '')
    aliases = {m.group(1) for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=(?!=)\s*msg\s*\.\s*sender\s*;', fs)}
    for m in re.finditer(r'([A-Za-z_]\w*)\s*[!=]=\s*tx\s*\.\s*origin|tx\s*\.\s*origin\s*[!=]=\s*([A-Za-z_]\w*)', t):
        if (m.group(1) or m.group(2)) in aliases:
            return True
    return False
