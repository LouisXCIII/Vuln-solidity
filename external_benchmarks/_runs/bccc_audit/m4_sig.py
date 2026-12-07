"""D217 deterministic lab signatures per function (measurement only).
sigs(text, funcs) -> {sig_class: set(1-based file lines)}
Lab definition modules (D/*_definition.py, dos_v2.py) are used as-is; small extra signatures are written here for the classes that have no
text-level lab definition (unchecked low-level call, unprotected selfdestruct, weak access, gas). Signature classes:
  REEN      reentrancy_definition (external .call before a state write on the success path, no guard)
  UNCHK     low-level call / send whose bool result is ignored (statement-level; SWC-104)                     [this file]
  URET      unusedreturn_definition (ERC20 transfer/transferFrom/approve result ignored)
  DOS       dos_definition D1/D2  +  dos_v2 DOS_D1/D2/D3
  DOS_LOOP  simple: loop bounded by <storage>.length / revert-on-failure call inside a loop                     [this file]
  GAS       dos_v2 GAS_G1/G2/GFB/G126  +  send/transfer/call inside a loop                                     [this file]
  CTU       ctu_definition
  INT       integeruo_definition (pre-0.8 or unchecked{}, unchecked arithmetic on attacker-reachable input)
  INT_RAW   simple: any + - * += -= ++ -- on a non-constant in pre-0.8 code outside SafeMath-style checks       [this file]
  TS        timestamp_definition (strict: randomness / short window / ==)
  TS_COND   now / block.timestamp inside an if/require/assert/while condition or a comparison               [this file]
  TOD       tod_definition
  TXO       txorigin_definition
  SD        selfdestruct/suicide in a function without a msg.sender check or only*/auth modifier            [this file]
  ACC       union of SD, TXO and the ACC_* sub-signatures below (all: exposed = public/external/no-visibility, not view/pure,
            no only*/auth* modifier and no msg.sender/tx.origin check in the body)                        [this file]
    ACC_OWN   exposed function writes an owner/admin/minter/implementation-like STATE variable (not a constructor)
    ACC_MINT  exposed non-payable function (no msg.value) raises totalSupply / calls _mint
    ACC_INIT  exposed init*/initialize*/setup* writes state with no initialized-flag / zero-owner / init-once check (SWC-118-like)
    ACC_CTOR  pre-0.5: function named like its contract but different case, or 'function constructor'/'Constructor', that writes
              owner/admin/totalSupply/balances (SWC-118)
    guards  : only*/auth*/...Only modifiers, in-file modifiers whose body reads msg.sender, msg.sender/tx.origin checks, onlyX()/checkOwner() calls;
              ACC_OWN/ACC_INIT also skip init-once bodies (a condition reads a state variable the body writes); SD skips internal/private
    ACC_STATE exposed set*/change*/update*/freeze*/pause*/kill*/mint*/upgrade*/blacklist*... writes state from a parameter or bool
    ACC_DRAIN exposed function sends this.balance
"""
import sys, os, re
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
if D not in sys.path: sys.path.append(D)
import reentrancy_definition as RD, dos_definition as DD, ctu_definition as CD, integeruo_definition as ID
import timestamp_definition as TD, tod_definition as OD, txorigin_definition as XD, unusedreturn_definition as UD
import dos_v2
BLANK = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', re.S)
def blank(t): return BLANK.sub(lambda m: re.sub(r'[^\n]', ' ', m.group()), t)
GUARD_MOD = re.compile(r'\bonly\w*|\b\w+Only\b|\bauth\w*|\bisOwner\b|\bisAdmin\w*|\brestricted\b|\bwhenOwner\b|\bownerOnly\b|\bonlyBy\w*|\bhasRole\b|\brequiresAuth\b|\bisAuthorized\b', re.I)
SENDER_CHK = re.compile(r'msg\.sender\s*[!=]=|[!=]=\s*msg\.sender|\[\s*msg\.sender\s*\]\s*\)|(?:require|assert|if)\s*\([^;]*\bmsg\.sender\b|tx\.origin\s*[!=]=|[!=]=\s*tx\.origin')
UNCHK = re.compile(r'(?:^|[;{}]|\belse\b|\)\s*(?=[A-Za-z_]))\s*([A-Za-z_][\w\.\[\]\(\)]*?)\s*\.\s*(send|call(?:\s*\.\s*(?:value|gas)\s*\([^()]*\))*|delegatecall|callcode)\s*(\{[^}]*\})?\s*\(', re.M)
LOOP = re.compile(r'\b(for|while)\s*\(')
TSR = r'(?:(?<![\w\.])now(?![\w(])|\bblock\s*\.\s*timestamp\b)'
def _paren(t, i):
    d = 0
    for j in range(i, len(t)):
        d += (t[j] == '(') - (t[j] == ')')
        if d == 0: return j
    return len(t) - 1
def _brace(t, i):
    d = 0
    for j in range(i, len(t)):
        d += (t[j] == '{') - (t[j] == '}')
        if d == 0: return j
    return len(t) - 1
def loops(bt):
    """[(start, end)] of loop statements (header + body) in blanked text."""
    out = []
    for m in LOOP.finditer(bt):
        j = _paren(bt, m.end() - 1); k = j + 1
        while k < len(bt) and bt[k].isspace(): k += 1
        e = _brace(bt, k) if k < len(bt) and bt[k] == '{' else bt.find(';', k)
        out.append((m.start(), e if e > 0 else len(bt) - 1, bt[m.end():j]))
    return out
GUARD_NAME = re.compile(r'only|owner|admin|auth|perm|creator|role|minter|governor|operator|manager|whitelist|exists|signer|isCreator|restricted|controller', re.I)
def unguarded(head, body):
    return not GUARD_MOD.search(head) and not SENDER_CHK.search(body)
def sigs(text, funcs, pragma_pre08, only_acc=False):
    """text: file text; funcs: [(a, b)] char spans of function/modifier units. Returns {cls: set(1-based lines)}."""
    bt = blank(text); out = {}
    nl = lambda p: text.count('\n', 0, p) + 1
    def add(c, ln): out.setdefault(c, set()).add(ln)
    try: dres = dos_v2.detect_file(text) if not only_acc else []
    except Exception: dres = []
    for g in dres:
        if g['pid'] in ('DOS_D1', 'DOS_D2', 'DOS_D3'): add('DOS', g['line0'] + 1)
        elif g['pid'] in ('GAS_G1', 'GAS_G2', 'GAS_G126'): add('GAS', g['line0'] + 1)
        elif g['pid'] == 'GAS_GFB': add('GAS_GFB', g['line0'] + 1)
    try: svars = RD.state_variables(text)
    except Exception: svars = set()
    ctr = []
    for m in re.finditer(r'\b(?:contract|library)\s+([A-Za-z_]\w*)[^{;]*\{', bt):
        ctr.append((m.start(), _brace(bt, m.end() - 1), m.group(1)))
    vs = [int(x) for x in re.findall(r'pragma\s+solidity[^;]*?0\.(\d+)', bt)]
    pragma_pre05 = (min(vs) < 5) if vs else True
    gmods = set()
    for m in re.finditer(r'\bmodifier\s+([A-Za-z_]\w*)[^{;]*\{', bt):
        mb = bt[m.end():_brace(bt, m.end() - 1)]
        if SENDER_CHK.search(mb) or re.search(r'\bmsg\.sender\b', mb) or re.search(r'\b(?:require|assert|if)\s*\([^;]*\b(?:is\w*|has\w*|check\w*)\s*\(', mb): gmods.add(m.group(1))
    def guarded_head(head):
        pr = head.find('('); depth = 0; j = pr
        for j in range(pr, len(head)):
            depth += (head[j] == '(') - (head[j] == ')')
            if depth == 0: break
        tail = head[j + 1:] if pr >= 0 else ''
        ids = set(re.findall(r'\b([A-Za-z_]\w*)', re.sub(r'\breturns\s*\((?:[^()]|\([^()]*\))*\)', ' ', tail)))
        return bool(ids & gmods) or any(GUARD_NAME.search(x) for x in ids)
    for a, b in funcs:
        fs = text[a:b + 1]; fb = bt[a:b + 1]; l0 = nl(a)
        head = fb.split('{', 1)[0]; body = fb[len(head):]
        if re.match(r'\s*modifier\b', fb):
            for i, _ in XD.detect(fs, text): add('TXO', l0 + i)
            for m in re.finditer(TSR, fb):
                pass
            continue
        DET = (('REEN', lambda: RD.detect(fs, text, svars)), ('DOS', lambda: DD.detect(fs, text)), ('CTU', lambda: CD.detect(fs, text)),
               ('INT', lambda: ID.detect(fs, text)), ('TS', lambda: TD.detect(fs, text)), ('TOD', lambda: OD.detect(fs, text)),
               ('TXO', lambda: XD.detect(fs, text)), ('URET', lambda: UD.detect(fs, text)))
        for cls, fn in (DET if not only_acc else DET[6:7]):
            try:
                for i, _ in fn(): add(cls, l0 + i)
            except Exception: pass
        if not only_acc:
            # UNCHK: call/send as a bare statement (result ignored)
            for m in UNCHK.finditer(fb):
                st = m.start(1); o = fb.find('(', m.end() - 1); e = _paren(fb, o)
                nxt = fb[e + 1:e + 40]
                # .call.value(x)(args) : skip trailing call groups
                while re.match(r'\s*\(', nxt):
                    o2 = e + 1 + nxt.index('('); e = _paren(fb, o2); nxt = fb[e + 1:e + 40]
                if re.match(r'\s*;', nxt) and not re.search(r'(?:=|return|require\s*\(|assert\s*\(|if\s*\(|!|&&|\|\|)\s*$', fb[max(0, st - 30):st]):
                    add('UNCHK', l0 + fb.count('\n', 0, m.start(2)))
            # loops: DOS_LOOP / GAS
            for s, e, hdr in loops(fb):
                seg = fb[s:e + 1]
                if re.search(r'\b([A-Za-z_]\w*)\s*\.\s*length\b', hdr) and not re.search(r'\b(?:view|pure|constant)\b', head):
                    arr = re.search(r'\b([A-Za-z_]\w*)\s*\.\s*length\b', hdr).group(1)
                    if arr in svars: add('DOS_LOOP', l0 + fb.count('\n', 0, s))
                for m in re.finditer(r'\.\s*transfer\s*\(\s*[^,()]*(?:\([^()]*\)[^,()]*)*\)|\b(?:require|assert)\s*\([^;]*\.\s*(?:send|call)\b|\bif\s*\(\s*!\s*[^;]*\.\s*(?:send|call)\b[^;{]*\)\s*\{?\s*(?:throw|revert)', seg):
                    add('DOS_LOOP', l0 + fb.count('\n', 0, s + m.start()))
                for m in re.finditer(r'\.\s*(?:send|transfer|call)\b', seg):
                    add('GAS', l0 + fb.count('\n', 0, s + m.start()))
            # TS_COND
            for m in re.finditer(r'\b(?:if|require|assert|while)\s*\(', fb):
                e = _paren(fb, m.end() - 1); seg = fb[m.end():e]
                for t in re.finditer(TSR, seg): add('TS_COND', l0 + fb.count('\n', 0, m.end() + t.start()))
            for m in re.finditer(TSR + r'\s*(?:[<>]=?|[!=]=)|(?:[<>]=?|[!=]=)\s*\(?\s*' + TSR, fb):
                add('TS_COND', l0 + fb.count('\n', 0, m.start()))
            # INT_RAW (pre-0.8 only)
            if pragma_pre08:
                for m in re.finditer(r'(?<![\w\.])([A-Za-z_][\w\.\[\]]*)\s*(\+\+|--|[+\-*]=)|(\+\+|--)\s*[A-Za-z_]|[\w\)\]]\s*[+\-*]\s*[A-Za-z_(]', body):
                    ln = l0 + fb.count('\n', 0, len(head) + m.start())
                    line = fb.split('\n')[ln - l0]
                    if re.search(r'\bfor\s*\(', line) and re.search(r'\+\+|--', m.group(0)): continue   # loop counter
                    add('INT_RAW', ln)
        # SD / ACC
        ug = unguarded(head, body) and not guarded_head(head) and not re.search(r'\b(?:_?only\w*|_?check\w*(?:Owner|Admin|Auth)\w*|_?require\w*(?:Owner|Admin|Auth)\w*|_?assert\w*Owner\w*)\s*\(\s*\)\s*;', body, re.I)
        # one-shot guard: a require/assert/if condition reads a state variable that the body also writes (init-once pattern)
        conds = ' '.join(fb[q.end():_paren(fb, q.end() - 1)] for q in re.finditer(r'\b(?:require|assert|if)\s*\(', fb))
        written = {q.group(1) for q in re.finditer(r'\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*=(?!=)', body)} & svars
        oneshot_any = any(re.search(r'\b' + re.escape(v) + r'\b', conds) for v in written)
        for m in re.finditer(r'\b(?:selfdestruct|suicide)\s*\(', fb):
            if ug and not re.search(r'\b(?:internal|private)\b', head): add('SD', l0 + fb.count('\n', 0, m.start()))
        # ---- access-control sub-signatures (D217 top-up). All require: public/external (or no visibility), not view/pure, unguarded.
        fname = (re.match(r'\s*function\s+([A-Za-z_]\w*)', fb) or [None, ''])[1]
        enc = [c for c in ctr if c[0] <= a <= c[1]]
        cname = enc[-1][2] if enc else ''
        exposed = ug and not re.search(r'\b(?:view|pure|constant|internal|private)\b', head)
        old_ctor = pragma_pre05 and fname and fname == cname          # legitimate pre-0.5 constructor
        sw = [m for m in re.finditer(r'\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:\.\s*\w+\s*)?(?:=(?!=)|\+=|-=|\+\+|--)', body) if m.group(1) in svars]
        def addl(c, pos): add(c, l0 + fb.count('\n', 0, pos))
        if exposed and not re.match(r'\s*constructor\b', fb) and not old_ctor:
            for m in re.finditer(r'\b(owner|admin|minter|creator|ceo|cfo|manager|operator|controller|governance|authority|implementation|logic)s?\b\s*(?:\[[^\]]*\])?\s*=(?!=)\s*([^;]*);', fb, re.I):
                oneshot = re.search(r'\b' + re.escape(m.group(1)) + r'\s*==\s*(?:address\s*\(\s*0\s*\)|0x0+\b|0\b)', body)
                if (m.group(1) in svars or m.group(1).lower() in {v.lower() for v in svars}) and not oneshot and not oneshot_any: addl('ACC_OWN', m.start())
            if not re.search(r'\bpayable\b', head) and 'msg.value' not in body:      # buying tokens with ETH is not an ACL bug
                for m in re.finditer(r'\btotalSupply\w*\s*(?:\+=|=\s*totalSupply\w*\s*\+)|\b_mint\s*\(', fb):
                    addl('ACC_MINT', m.start())
            if re.fullmatch(r'_?(?:init\w*|initiali[sz]e\w*|setup\w*)', fname, re.I) and sw and not oneshot_any and \
                    not re.search(r'\b\w*initiali[sz]ed\w*\b|\binitDone\b|==\s*address\s*\(\s*0\s*\)|==\s*0x0\b', body, re.I):
                addl('ACC_INIT', sw[0].start() + len(head))
            if pragma_pre05 and cname and fname and fname != cname and fname.lower() == cname.lower() and sw and re.search(r'\b(?:owner|admin|creator|ceo|minter|manager|totalSupply\w*|balances?\w*|balanceOf)\b\s*(?:\[[^\]]*\])?\s*=(?!=)', body, re.I):
                addl('ACC_CTOR', 0)                                    # wrong-case constructor name -> public function (SWC-118)
            if pragma_pre05 and fname.lower() == 'constructor' and sw and re.search(r'\b(?:owner|admin|creator|ceo|minter|manager|totalSupply\w*|balances?\w*|balanceOf)\b\s*(?:\[[^\]]*\])?\s*=(?!=)', body, re.I):
                addl('ACC_CTOR', 0)                                    # 'function constructor()' in < 0.4.22 is an ordinary public function
            params0 = set(re.findall(r'([A-Za-z_]\w*)\s*(?=[,)])', head.split('(', 1)[-1])) if '(' in head else set()
            if re.fullmatch(r'(?:set|change|update|freeze|unfreeze|pause|unpause|kill|destroy|drain|sweep|emergency|mint|transferOwnership|'
                            r'lock|unlock|enable|disable|grant|revoke|upgrade|addOwner|removeOwner|addAdmin|removeAdmin|addMinter|blacklist|whitelist)\w*', fname, re.I):
                for m in sw:
                    if 'msg.sender' in body[m.start():m.end()]: continue
                    rhs = body[m.end():body.find(';', m.end())]
                    if re.search(r'\b(?:true|false)\b', rhs) or any(re.search(r'\b' + re.escape(q) + r'\b', rhs + body[m.start():m.end()]) for q in params0):
                        addl('ACC_STATE', m.start() + len(head)); break
            params = set(re.findall(r'([A-Za-z_]\w*)\s*(?=[,)])', head.split('(', 1)[-1])) if '(' in head else set()
            for m in re.finditer(r'([A-Za-z_][\w\.]*)\s*\.\s*(?:transfer|send)\s*\(\s*(?:this\s*\.\s*balance|address\s*\(\s*this\s*\)\s*\.\s*balance)', fb):
                rcv = re.sub(r'^address\(|\)$', '', m.group(1))
                if rcv in ('msg.sender', 'tx.origin') or rcv in params: addl('ACC_DRAIN', m.start())   # drain to the caller / caller-chosen address
    for c in ('SD', 'TXO', 'ACC_OWN', 'ACC_MINT', 'ACC_INIT', 'ACC_CTOR', 'ACC_STATE', 'ACC_DRAIN'):
        for ln in out.get(c, ()): add('ACC', ln)
    return out
# folder label -> signature classes that realise it
FOLDER_SIG = {'Reentrancy': ('REEN',), 'DenialOfService': ('DOS', 'DOS_LOOP'), 'CallToUnknown': ('CTU',), 'IntegerUO': ('INT', 'INT_RAW'),
              'Timestamp': ('TS', 'TS_COND'), 'TransactionOrderDependence': ('TOD',), 'UnusedReturn': ('URET',), 'MishandledException': ('UNCHK',),
              'GasException': ('GAS', 'GAS_GFB'), 'WeakAccessMod': ('ACC',), 'ExternalBug': (), 'NonVulnerable': ()}
# strict subset (lab definition modules only) used for the 'strict' columns
FOLDER_SIG_STRICT = {'Reentrancy': ('REEN',), 'DenialOfService': ('DOS',), 'CallToUnknown': ('CTU',), 'IntegerUO': ('INT',), 'Timestamp': ('TS',),
                     'TransactionOrderDependence': ('TOD',), 'UnusedReturn': ('URET',), 'MishandledException': ('UNCHK',), 'GasException': ('GAS',),
                     'WeakAccessMod': ('SD', 'TXO'), 'ExternalBug': (), 'NonVulnerable': ()}
def pre08(text):
    ps = re.findall(r'pragma\s+solidity\s+([^;]*);', blank(text))
    if not ps: return True     # BCCC: unpragma'd files are overwhelmingly 0.4.x
    for p in ps:
        v = re.findall(r'0\.(\d+)', p)
        if v and int(v[0]) >= 8 and not re.search(r'<\s*0\.8', p): return False
    return True
