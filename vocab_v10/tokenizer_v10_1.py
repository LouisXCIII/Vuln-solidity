"""tokenizer v10.1 = tokenizer_v10.py (sha 50614600, pinned by PREREG_V10) + role_infer_v101 + optional keep-name channel.
Same ids and vocab_v10.json; only the role values (and the extra encode() API) differ.
tokenizer_v10 — APPEND-ONLY extension of the frozen v9 vocab (MANIFEST_vocab.json: "ban sau phai la v10 append-only").
Ids 0..4565 keep their exact meaning; the v11 checkpoint embedding rows stay valid.  Three changes, each behind its own flag:

  V10_LITERALS  (ids only)  <NUM> is replaced by the v9 value buckets that already exist in vocab_v9 (ids 4533..4540, dormant in the
                v11 recipe) or, for a curated list of EVM/DeFi-meaningful constants, by an exact-value token <NUMV_x> (new ids);
                <HEX> is split into value classes <HEX_SMALL_x>/<HEX_SEL>/<HEX_B32>/<HEX_MAX>/<HEX_OTHER> (new ids).
  V10_ROLES     (second channel, same length as ids)  role of every identifier from declarations in the WHOLE file
                (role_infer.py): STATE, STATE_CONST, PARAM, LOCAL, RETURN_VAR, FUNC_PUBLIC, FUNC_INTERNAL, MODIFIER, EVENT,
                ERROR, TYPE, MEMBER, UNKNOWN_IDENT; 0 for keywords/operators/literals.  VAR_n / FUNC_n numbering is UNCHANGED.
  V10_NAMECLASS (third channel)  semantic class of an identifier's head noun from a CURATED security lexicon written from the
                Solidity/DeFi domain (not learned from any split): AUTH, BALANCE, FEE, PRICE, DEBT, REWARD, TIME, BLOCK, NONCE,
                FLAG, LIMIT, ACCOUNT, ASSETREF, INDEX; 0 = none.  It is an ADDED channel; the identifier itself is still VAR_n
                (unlike the disabled v9 <SEM_*> ids, which replaced the identifier and were rejected at blind review 0.57).

  V10_KEEPNAMES (optional 4th channel, default OFF) id of the raw name of a VAR_n/FUNC_n slot if it is in keepnames_k10.json
                (names seen >= 20 times in >= 10 different TRAIN families; computed from TRAIN only); 0 otherwise.

Model side (zero-init => identical to v9/v11 at step 0, so the v11 checkpoint warm-starts):
    x = tok_emb(ids) + role_emb(roles) + name_emb(names)      role_emb: nn.Embedding(len(ROLES), D), name_emb: nn.Embedding(15, D)
    [+ keep_emb(keep)  nn.Embedding(len(KEEPNAMES) + 1, D), only in the keep-name ablation arm]

API
    enc = V10Encoder(file_text)                  # parse declarations of the whole file once
    ids, roles, names = enc.encode_lines(line_numbers)   # 1-based line numbers of the window, in order
    ids, roles, names = enc.encode_text_span(lo, hi)
"""
import os, re, json
from numbers import Integral
import load_tok as L
from role_infer_v101 import occurrences, lex, ROLES, R as ROLE_ID

HERE = os.path.dirname(os.path.abspath(__file__))
TK = L.TK
FLAGS = dict(V10_LITERALS=os.environ.get('V10_LITERALS', '1') == '1', V10_ROLES=os.environ.get('V10_ROLES', '1') == '1',
             V10_NAMECLASS=os.environ.get('V10_NAMECLASS', '1') == '1',
             V10_KEEPNAMES=os.environ.get('V10_KEEPNAMES', '0') == '1')      # optional 4th channel, OFF by default (ablation arm)
KEEPNAMES_FILE = os.environ.get('V10_KEEPNAMES_FILE', os.path.join(HERE, 'keepnames_k10.json'))
KEEPNAMES = (json.load(open(KEEPNAMES_FILE))['names'] if FLAGS['V10_KEEPNAMES'] else [])
KEEP_ID = {w: i + 1 for i, w in enumerate(KEEPNAMES)}                 # 0 = not a kept name
CANON_SLOT = re.compile(r'^(?:VAR|FUNC)_\d+$|^<(?:VAR|FUNC)_OVF>$')

# ---------------------------------------------------------------- vocab v10 (append-only)
V9 = json.load(open(L.VOCAB_V9))
TOKEN9 = V9['TOKEN']
NUMV = [4, 8, 6, 18, 20, 24, 27, 32, 36, 64, 68, 100, 128, 160, 255, 256, 365, 1000, 3600, 10000, 86400, 31536000,
        10 ** 6, 10 ** 8, 10 ** 9, 10 ** 12, 10 ** 18, 10 ** 27, 10 ** 36, 2 ** 96, 2 ** 112, 2 ** 128, 2 ** 255]
HEX_SMALL = [0x04, 0x20, 0x24, 0x40, 0x44, 0x60, 0x64, 0x80, 0xa0, 0xc0, 0xe0, 0xff]
NEW_TOKENS = ([f'<NUMV_{v}>' for v in NUMV] + [f'<HEX_SMALL_{v:#x}>' for v in HEX_SMALL] +
              ['<HEX_SMALL_OTHER>', '<HEX_SEL>', '<HEX_B32>', '<HEX_MAX>', '<HEX_OTHER>'])
TOKEN10 = dict(TOKEN9); nxt = max(TOKEN9.values()) + 1
for t in NEW_TOKENS:
    TOKEN10[t] = nxt; nxt += 1
NUM_UNITS = {'wei', 'gwei', 'szabo', 'finney', 'ether', 'seconds', 'minutes', 'hours', 'days', 'weeks', 'years'}

NAMECLASSES = ['NONE', 'AUTH', 'BALANCE', 'FEE', 'PRICE', 'DEBT', 'REWARD', 'TIME', 'BLOCK', 'NONCE', 'FLAG', 'LIMIT', 'ACCOUNT',
               'ASSETREF', 'INDEX']
_LEX = {
    'AUTH': 'owner admin admins governance governor gov role roles auth authorized authority operator operators guardian keeper '
            'keepers minter minters manager controller whitelist whitelisted allowlist blacklist blacklisted signer signers '
            'delegate council multisig timelock',
    'BALANCE': 'balance balances amount amounts amt shares share supply deposit deposits deposited assets total totals reserve '
               'reserves liquidity principal funds bal value values',
    'FEE': 'fee fees rate rates ratio bps percent percentage tax commission spread premium',
    'PRICE': 'price prices oracle oracles twap feed feeds quote answer exchange',
    'DEBT': 'debt debts borrow borrowed borrows loan loans collateral liquidation liquidate liquidated health ltv margin '
            'position positions insolvent bad repay',
    'REWARD': 'reward rewards stake stakes staking staked emission emissions claim claimed claimable vesting vest vested '
              'unlock unlocked yield interest accrued accrual',
    'TIME': 'time timestamp timestamps deadline expiry expiration expire expires duration period epoch epochs start end '
            'delay cooldown since until elapsed date',
    'BLOCK': 'block blocks blocknumber height',
    'NONCE': 'nonce nonces signature signatures sig digest salt permit hash',
    'FLAG': 'paused pause locked lock unlocked initialized initializing enabled disabled active status finalized settled '
            'frozen open closed killed stopped entered',
    'LIMIT': 'min max minimum maximum limit limits cap caps threshold slippage bound bounds floor ceiling',
    'ACCOUNT': 'to from recipient receiver sender user users account accounts beneficiary spender caller who holder holders',
    'ASSETREF': 'token tokens asset underlying pool pools vault vaults pair pairs router market markets strategy strategies '
                'lp nft',
    'INDEX': 'index idx id ids count length len num i j k',
}
WORD2CLASS = {w: NAMECLASSES.index(c) for c, ws in _LEX.items() for w in ws.split()}


def name_class(ident):
    pieces = [p.lower() for p in re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', ident).replace('$', '_').split('_') if p]
    for p in reversed(pieces):          # head noun last (camelCase / snake_case): lastDepositBlock -> BLOCK
        p = re.sub(r'\d+$', '', p)
        if p in WORD2CLASS: return WORD2CLASS[p]
    return 0


def literal_token(lit, unit=None):
    """map one numeric / hex literal (source text) to a v10 token string"""
    if lit.lower().startswith('0x'):
        h = lit[2:]
        if len(h) == 40: return '<ADDR>'
        v = int(h, 16)
        if v <= 0xff:
            return f'<HEX_SMALL_{v:#x}>' if v in HEX_SMALL else '<HEX_SMALL_OTHER>'
        if set(h.lower()) == {'f'}: return '<HEX_MAX>'
        if len(h) == 8: return '<HEX_SEL>'
        if len(h) == 64: return '<HEX_B32>'
        return '<HEX_OTHER>'
    txt = lit.replace('_', '') + ((' ' + unit) if unit else '')
    try:
        from fractions import Fraction
        num = lit.replace('_', '')
        if 'e' in num or 'E' in num:
            m, e = re.split('[eE]', num); v = Fraction(m) * (Fraction(10) ** int(e))
        else:
            v = Fraction(num)
        if unit and unit in TK._V9_UNIT_SCALE: v *= TK._V9_UNIT_SCALE[unit]
        if v.denominator == 1 and int(v) in NUMV: return f'<NUMV_{int(v)}>'
    except Exception:
        pass
    return TK.v9_num_bucket(txt)


class V10Encoder:
    _canon = None; _raw = None

    def __init__(self, file_text):
        if V10Encoder._canon is None:
            V10Encoder._canon, V10Encoder._raw = L.make(True), L.make(False)
        self.lines = file_text.split('\n')
        self.occ = occurrences(file_text)                       # (line, name, role) for identifiers
        self.lits = []                                          # (line, literal, unit)
        toks = list(lex(file_text))
        for k, (ln, t) in enumerate(toks):
            if re.match(r'^(0x[0-9a-fA-F]+|\d)', t):
                nxt_t = toks[k + 1][1] if k + 1 < len(toks) else None
                self.lits.append((ln, t, nxt_t if nxt_t in NUM_UNITS else None))
        self.stats = dict(ident_aligned=0, ident_unaligned=0, lit_aligned=0, lit_unaligned=0)

    def _validated_line_numbers(self, line_numbers):
        try:
            requested = list(line_numbers)
        except TypeError as exc:
            raise ValueError('line_numbers must be an iterable of 1-based integers') from exc
        bad_types = [ln for ln in requested if isinstance(ln, bool) or not isinstance(ln, Integral)]
        if bad_types:
            raise ValueError('line_numbers contains non-integers: %r' % bad_types[:5])
        normalized = sorted(set(int(ln) for ln in requested))
        invalid = [ln for ln in normalized if ln < 1 or ln > len(self.lines)]
        if invalid:
            raise ValueError(
                'line_numbers outside valid range 1..%d: %r' % (len(self.lines), invalid[:5])
            )
        return normalized

    def encode_lines(self, line_numbers):
        # Source-order normalization is required because declaration/literal
        # occurrences are recorded in source order.  Duplicate lines must not
        # duplicate the token stream or shift side-channel alignment.
        line_numbers = self._validated_line_numbers(line_numbers)
        text = '\n'.join(self.lines[ln - 1] for ln in line_numbers)
        lnset = set(line_numbers)
        canon = list(self._canon.tokenize(text)); raw = list(self._raw.tokenize(text))
        if len(canon) != len(raw):
            raise ValueError('canonical/raw streams not aligned (%d vs %d)' % (len(canon), len(raw)))
        occ = [o for o in self.occ if o[0] in lnset]
        lits = [o for o in self.lits if o[0] in lnset]
        oi = li = 0
        toks, roles, names = [], [], []
        for c, x in zip(canon, raw):
            role, ncls, tok = 0, 0, c
            if re.match(r'^[A-Za-z_$][\w$]*$', x) and x not in ('VULN_START', 'VULN_END'):
                # sequential alignment by name (look ahead a few occurrences to survive preprocessor differences)
                hit = None
                for k in range(oi, min(oi + 8, len(occ))):
                    if occ[k][1] == x: hit = k; break
                if hit is not None:
                    role = occ[hit][2]; oi = hit + 1; self.stats['ident_aligned'] += 1
                elif x not in TOKEN9:
                    self.stats['ident_unaligned'] += 1
                if role != 0 and FLAGS['V10_NAMECLASS']: ncls = name_class(x)
            elif c in ('<NUM>', '<HEX>', '<ADDR>') and FLAGS['V10_LITERALS']:
                want_hex = c != '<NUM>'
                hit = None
                for k in range(li, min(li + 6, len(lits))):
                    if lits[k][1].lower().startswith('0x') == want_hex: hit = k; break
                if hit is not None:
                    tok = literal_token(lits[hit][1], lits[hit][2]); li = hit + 1; self.stats['lit_aligned'] += 1
                else:
                    self.stats['lit_unaligned'] += 1
            toks.append(tok); roles.append(role if FLAGS['V10_ROLES'] else 0); names.append(ncls)
        # use the project's own id mapping for every token v9 knows (identical ids), new tokens from TOKEN10
        base = self._canon.encode_tokens(canon, add_special_tokens=False)
        ids = [TOKEN10[t] if t in NEW_TOKENS or (t.startswith('<NUM_') and t in TOKEN10) else b for t, b in zip(toks, base)]
        return ids, roles, names, toks

    def encode_text_span(self, lo, hi):
        if isinstance(lo, bool) or isinstance(hi, bool) or not isinstance(lo, Integral) or not isinstance(hi, Integral):
            raise ValueError('lo and hi must be 1-based integers')
        if lo > hi:
            raise ValueError('lo must be <= hi')
        return self.encode_lines(range(int(lo), int(hi) + 1))

    def encode(self, line_numbers):
        """all channels as a dict; 'keep' is the optional keep-name channel (0 unless V10_KEEPNAMES=1 and the canonical
        slot's raw name, leading '_' stripped, is in the keep-list; the id stays VAR_n/FUNC_n, so aliasing is unchanged)"""
        line_numbers = self._validated_line_numbers(line_numbers)
        ids, roles, names, toks = self.encode_lines(line_numbers)
        keep = [0] * len(ids)
        if FLAGS['V10_KEEPNAMES']:
            raw = list(self._raw.tokenize('\n'.join(self.lines[ln - 1] for ln in line_numbers)))
            for k, (c, x) in enumerate(zip(toks, raw)):
                if CANON_SLOT.match(c): keep[k] = KEEP_ID.get(x.lstrip('_') or x, 0)
        return dict(ids=ids, roles=roles, names=names, keep=keep, toks=toks)


def write_vocab(path):
    meta = dict(V9['metadata'])
    meta.update(
        version='10.1-append',
        total_tokens=len(TOKEN10),
        token_count=len(TOKEN10),
        waiting_count=len(V9['WAITING']),
        max_index=max(TOKEN10.values()),
        v10=dict(
            base='vocab_v9.json md5 8f47787d882160dfc92edfe2cbfc3b8e',
            first_new_id=4566,
            last_new_id=max(TOKEN10.values()),
            embedding_rows_needed=max(TOKEN10.values()) + 1,
            new_tokens=NEW_TOKENS,
            roles=ROLES,
            nameclasses=NAMECLASSES,
            flags=[f for f in FLAGS if f != 'V10_KEEPNAMES'],
            source='spec/domain lists only; no split was read to choose tokens',
        ),
    )
    data = dict(
        metadata=meta,
        TOKEN=TOKEN10,
        WAITING=V9['WAITING'],
        ROLES=ROLES,
        NAMECLASSES=NAMECLASSES,
        NAMECLASS_LEXICON=_LEX,
    )
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, indent=1, ensure_ascii=False)


if __name__ == '__main__':
    demo = open(os.path.join(HERE, 'demo.sol')).read() if os.path.exists(os.path.join(HERE, 'demo.sol')) else None
