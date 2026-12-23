"""flow_exec.py - does the consequence that a Timestamp, TOD or DoS alert claims appear when the function is run?

A second look at an alert that uses no language model and none of the graders' definitions. The runtime code of one contract runs in the
small interpreter below; a stranger calls the alerted function. NO BRANCH IS EVER FORCED: the state (storage, answers of other contracts,
arguments) is searched for, and a run only counts if the whole call ends without reverting. Three narrow comparisons of two runs:

  time_changes_outcome   same state, same call, block time 1 to 40 seconds later: who is paid, how much, which token or a stored value changes at least three times
                         (values that only move along with the clock, such as a stored time stamp, do not count)
  bad_price_accepted     the call swaps or adds liquidity with a minimum of 0 or 1, or with a minimum taken from the same pool, and still
                         ends when the pool pays much less
  copy_gets_prize        a second stranger sends the same call data in the same state and is paid instead of the first
  receiver_blocks        somebody else, taken from storage, is paid inside the call; when only that payment fails, the whole call reverts

SEEN means the comparison came out as claimed in one state. NOT_SEEN proves nothing: the state may not have been found.
What the search may not do: put the stranger's address in a storage slot, or set a yes/no value stored under the stranger's address (a role or an
allowlist entry). A state it finds is possible in the code's own terms, but it was not shown to be reachable on chain.
"""
import random
import re

from eth_abi import encode
from eth_hash.auto import keccak

M = 1 << 256
MASK = M - 1
SIGN = 1 << 255
ADDR = (1 << 160) - 1
SELF, CALLER, SECOND, SIGNER = 0x5E1F << 100, 0xCA11E4 << 100, 0xCA11E5 << 100, 0x516E4 << 120
OTHER = [0xA11CE << 100, 0xB0B << 104, 0xCAFE << 108, 0xD00D << 110]
NOW, BLOCK, STEPS, MEM_CAP = 1_700_000_000, 18_000_000, 60_000, 1 << 17
NONE = frozenset()
signed = lambda x: x - M if x & SIGN else x
sel = lambda s: int.from_bytes(keccak(s.encode())[:4], 'big')

SWAP_IN = {sel('swapExactTokensForTokens(uint256,uint256,address[],address,uint256)'): (1, 0), sel('swapExactTokensForETH(uint256,uint256,address[],address,uint256)'): (1, 0),
           sel('swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)'): (1, 0),
           sel('swapExactTokensForETHSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)'): (1, 0),
           sel('swapExactETHForTokens(uint256,address[],address,uint256)'): (0, None), sel('swapExactETHForTokensSupportingFeeOnTransferTokens(uint256,address[],address,uint256)'): (0, None),
           sel('swapExactTokensForAVAX(uint256,uint256,address[],address,uint256)'): (1, 0), sel('swapExactTokensForAVAXSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)'): (1, 0),
           sel('swapExactAVAXForTokens(uint256,address[],address,uint256)'): (0, None), sel('swapExactAVAXForTokensSupportingFeeOnTransferTokens(uint256,address[],address,uint256)'): (0, None),
           sel('exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))'): (6, 5), sel('exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))'): (5, 4),
           sel('exchange(int128,int128,uint256,uint256)'): (3, 2), sel('exchange(uint256,uint256,uint256,uint256)'): (3, 2), sel('exchange_underlying(int128,int128,uint256,uint256)'): (3, 2)}
LIQ = {sel('addLiquidityETH(address,uint256,uint256,uint256,address,uint256)'): (2, 3), sel('addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)'): (4, 5),
       sel('removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)'): (3, 4), sel('removeLiquidityETH(address,uint256,uint256,uint256,address,uint256)'): (2, 3),
       sel('removeLiquidityETHSupportingFeeOnTransferTokens(address,uint256,uint256,uint256,address,uint256)'): (2, 3)}
PAIR_SWAP = {sel('swap(uint256,uint256,address,bytes)')}
QUOTE = {sel('getAmountsOut(uint256,address[])'), sel('getAmountsIn(uint256,address[])')}
RESERVES, DECIMALS = sel('getReserves()'), sel('decimals()')
BALANCE, TRANSFER, FROM = sel('balanceOf(address)'), sel('transfer(address,uint256)'), sel('transferFrom(address,address,uint256)')
HOOKS = {0x150b7a02, 0xf23a6e61, 0xbc197c81}
MOVES = {TRANSFER: 0, FROM: 1, 0x42842e0e: 1, 0xb88d4fde: 1, 0xf242432a: 1, sel('mint(address,uint256)'): 0, sel('mint(address)'): 0, sel('safeMint(address,uint256)'): 0}


class Fail(Exception):
    pass


def decode(code):
    ins, pc = {}, 0
    while pc < len(code):
        op = code[pc]
        n = op - 0x5F if 0x5F <= op <= 0x7F else 0
        ins[pc] = (op, int.from_bytes(code[pc + 1:pc + 1 + n].ljust(n, b'\0'), 'big'), pc + 1 + n)
        pc += 1 + n
    return ins


class World:
    """One chosen state: every value that is read for the first time gets a default, and the search may replace it (`fix`)."""
    def __init__(self, style, fix=None):
        self.style, self.fix = style, dict(fix or {})

    def slot(self, key, own):
        if ('S', key) in self.fix:
            return self.fix['S', key]
        return 0 if own else self.style

    def word(self, key, default):
        return self.fix.get(key, default)


class Run:
    """One call. `price` scales what pools pay, `refuse` is a payee that rejects ETH or tokens."""
    def __init__(self, ins, code, imm, world, data, value, caller=CALLER, now=NOW, price=1.0, refuse=None):
        self.ins, self.code, self.imm, self.w, self.caller, self.now, self.price, self.refuse = ins, code, imm, world, caller, now, price, refuse
        self.storage, self.tstorage, self.owned, self.effects, self.branches, self.reads = {}, {}, {}, [], [], {}
        self.steps, self.spent, self.got, self.swaps, self.bal, self.calls, self.quoted = 0, 0, 0, [], {}, 0, False
        self.value, self.boolean = value, set()
        self.data0 = data
        self.last_cmp = None

    def go(self):
        try:
            self.out = self.frame(self.data0, self.value, self.caller, 0, tuple(('A', i) for i in range(0, max(0, len(self.data0) - 4), 32)))
            self.ok = True
        except (Fail, IndexError, OverflowError, RecursionError) as e:
            self.ok, self.out = False, b''
            self.why = str(e)
        return self

    def frame(self, data, value, sender, depth, argkeys):
        ins, s, t, mem, mt = self.ins, [], [], bytearray(), {}
        pc, ret, rt = 0, b'', NONE
        if depth > 3:
            raise Fail('depth')

        def touch(o, n):
            if n:
                if o + n > MEM_CAP: raise Fail('memory')
                if len(mem) < o + n: mem.extend(bytes((o + n + 31) // 32 * 32 - len(mem)))

        def mtaint(o, n):
            if not mt: return NONE
            if n <= 64:
                r = NONE
                for k in range(o - 31, o + n):
                    if k in mt: r = r | mt[k]
                return r
            return frozenset().union(*[v for k, v in mt.items() if o - 31 <= k < o + n])

        def cap(x):
            return x if len(x) <= 10 else frozenset(sorted(x, key=repr)[:10])

        while True:
            if pc not in ins: return b''
            op, imm, nxt = ins[pc]
            self.steps += 1
            if self.steps > STEPS: raise Fail('steps')
            if 0x5F <= op <= 0x7F:
                if imm == 0 and pc + 1 in self.imm:
                    k = ('I', self.imm[pc + 1]); s.append(self.w.word(k, OTHER[0])); t.append(frozenset([k]))
                else:
                    s.append(imm); t.append(NONE)
            elif 0x80 <= op <= 0x8F: k = -(op - 0x7F); s.append(s[k]); t.append(t[k])
            elif 0x90 <= op <= 0x9F:
                k = -(op - 0x8E); s[-1], s[k] = s[k], s[-1]; t[-1], t[k] = t[k], t[-1]
            elif op == 0x5B: pass
            elif op == 0x50: s.pop(); t.pop()
            elif op in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0A, 0x0B, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1C, 0x1D):
                a, b, ta, tb = s.pop(), s.pop(), t.pop(), t.pop()
                u = ta | tb if ta and tb else ta or tb
                if op == 0x01: r = (a + b) & MASK
                elif op == 0x02: r = a * b & MASK
                elif op == 0x03:
                    r = (a - b) & MASK
                    if u: self.last_cmp = (a, ta, b, tb, op)
                elif op == 0x04: r = a // b if b else 0
                elif op == 0x05:
                    x, y = signed(a), signed(b); q = abs(x) // abs(y) if y else 0; r = (-q if (x < 0) != (y < 0) else q) & MASK
                elif op == 0x06: r = a % b if b else 0
                elif op == 0x07: x, y = signed(a), signed(b); q = abs(x) % abs(y) if y else 0; r = (-q if x < 0 else q) & MASK
                elif op == 0x0A: r = pow(a, b, M)
                elif op == 0x0B:
                    r = b
                    if a < 31:
                        bit = 8 * a + 7
                        r = b | (MASK ^ ((1 << bit) - 1)) if b >> bit & 1 else b & ((1 << bit) - 1)
                elif op in (0x10, 0x11, 0x12, 0x13, 0x14):
                    r = int(a < b if op == 0x10 else a > b if op == 0x11 else signed(a) < signed(b) if op == 0x12 else signed(a) > signed(b) if op == 0x13 else a == b)
                    if u: self.last_cmp = (a, ta, b, tb, op)
                elif op == 0x16:
                    r = a & b
                    if u and (a == 0xFF or b == 0xFF): self.boolean |= u
                elif op == 0x17: r = a | b
                elif op == 0x18: r = a ^ b
                elif op == 0x1A: r = b >> 8 * (31 - a) & 255 if a < 32 else 0
                elif op == 0x1B: r = b << a & MASK if a < 256 else 0
                elif op == 0x1C: r = b >> a if a < 256 else 0
                else: r = (signed(b) >> min(a, 256)) & MASK
                s.append(r); t.append(cap(u))
            elif op in (0x08, 0x09):
                a, b, n = s.pop(), s.pop(), s.pop(); u = t.pop() | t.pop() | t.pop()
                s.append(((a + b) if op == 8 else a * b) % n if n else 0); t.append(cap(u))
            elif op == 0x15: s[-1] = int(s[-1] == 0)
            elif op == 0x19: s[-1] ^= MASK
            elif op == 0x20:
                o, n = s.pop(), s.pop(); t.pop(); t.pop(); touch(o, n); d = bytes(mem[o:o + n]); u = mtaint(o, n); h = int.from_bytes(keccak(d), 'big')
                # a mapping cell of the stranger: keccak(caller . slot), or a cell inside such a cell
                if n == 64 and (int.from_bytes(d[:32], 'big') in (CALLER, SECOND) or int.from_bytes(d[32:], 'big') in self.owned): self.owned[h] = 1
                s.append(h); t.append(cap(u))
            elif op == 0x30: s.append(SELF); t.append(NONE)
            elif op == 0x31:
                a = s.pop() & ADDR; t.pop(); s.append(self.ether() if a == SELF else 10 ** 18); t.append(NONE)
            elif op == 0x32: s.append(self.caller); t.append(NONE)
            elif op == 0x33: s.append(sender); t.append(NONE)
            elif op == 0x34: s.append(value); t.append(frozenset([('V',)]) if depth == 0 else NONE)
            elif op == 0x35:
                o = s.pop(); t.pop(); s.append(int.from_bytes(data[o:o + 32].ljust(32, b'\0'), 'big') if o < 1 << 20 else 0)
                i = (o - 4) // 32; t.append(frozenset([('A', i * 32)]) if o >= 4 and argkeys and i < len(argkeys) else NONE)
            elif op == 0x36: s.append(len(data)); t.append(NONE)
            elif op in (0x37, 0x39, 0x3C, 0x3E):
                if op == 0x3C: s.pop(); t.pop()
                d, o, n = s.pop(), s.pop(), s.pop(); t.pop(), t.pop(), t.pop()
                if n > MEM_CAP: raise Fail('memory')
                src = {0x37: data, 0x39: self.code, 0x3C: b'', 0x3E: ret}[op]
                if op == 0x3E and o + n > len(src): raise Fail('returndatacopy')
                touch(d, n); mem[d:d + n] = src[o:o + n].ljust(n, b'\0')
                for k in [k for k in mt if d <= k < d + n]: del mt[k]
                if op == 0x37 and argkeys:
                    for k in range(0, n, 32):
                        i = (o + k - 4) // 32
                        if 0 <= i < len(argkeys): mt[d + k] = frozenset([argkeys[i]])
                if op == 0x3E and rt:
                    for k in range(0, n, 32): mt[d + k] = rt
            elif op == 0x38: s.append(len(self.code)); t.append(NONE)
            elif op == 0x3A: s.append(10 ** 9); t.append(NONE)
            elif op == 0x3B: a = s.pop() & ADDR; t.pop(); s.append(0 if a in (CALLER, SECOND) or a < 10 else 1000); t.append(NONE)
            elif op == 0x3D: s.append(len(ret)); t.append(NONE)
            elif op == 0x3F: a = s.pop() & ADDR; t.pop(); s.append(0xC5D2460186F7233C927E7DB2DCC703C0E500B653CA82273B7BFAD8045D85A470 if a in (CALLER, SECOND) else 1); t.append(NONE)
            elif op == 0x40: n = s.pop(); t.pop(); s.append(int.from_bytes(keccak(b'block' + n.to_bytes(32, 'big')), 'big') if BLOCK - 256 <= n < BLOCK else 0); t.append(NONE)
            elif op == 0x41: s.append(0xC01B); t.append(NONE)
            elif op == 0x42: s.append(self.now); t.append(NONE)
            elif op == 0x43: s.append(BLOCK); t.append(NONE)
            elif op in (0x44, 0x4A): s.append(0x9E3779B97F4A7C15F39CC0605CEDC8341082276BF3A27251F86C6A11D0C18E95); t.append(NONE)
            elif op == 0x48: s.append(10 ** 9); t.append(NONE)
            elif op == 0x45: s.append(30_000_000); t.append(NONE)
            elif op == 0x46: s.append(1); t.append(NONE)
            elif op == 0x47: s.append(self.ether()); t.append(NONE)
            elif op == 0x51: o = s.pop(); t.pop(); touch(o, 32); s.append(int.from_bytes(mem[o:o + 32], 'big')); t.append(mt[o] if o in mt else mtaint(o, 32))
            elif op == 0x52:
                o, x = s.pop(), s.pop(); t.pop(); u = t.pop(); touch(o, 32); mem[o:o + 32] = x.to_bytes(32, 'big')
                if u: mt[o] = u
                elif o in mt: del mt[o]
            elif op == 0x53: o, x = s.pop(), s.pop(); t.pop(), t.pop(); touch(o, 1); mem[o] = x & 255
            elif op == 0x54:
                k = s.pop(); tk = t.pop()
                if k not in self.storage: self.storage[k] = self.reads[k] = self.w.slot(k, k in self.owned or k - 1 in self.owned)
                s.append(self.storage[k]); t.append(cap(frozenset([('S', k)]) | tk) if k in self.reads else NONE)
            elif op == 0x55: k, x = s.pop(), s.pop(); t.pop(), t.pop(); self.storage[k] = x; self.effects.append(('store', k, x))
            elif op == 0x56:
                nxt = s.pop(); t.pop()
                if ins.get(nxt, (0,))[0] != 0x5B: raise Fail('jump')
            elif op == 0x57:
                a, c = s.pop(), s.pop(); t.pop(); u = t.pop()
                self.branches.append((depth, pc, bool(c), u, self.last_cmp if u else None))
                if c:
                    if ins.get(a, (0,))[0] != 0x5B: raise Fail('jump')
                    nxt = a
            elif op == 0x58: s.append(pc); t.append(NONE)
            elif op == 0x59: s.append(len(mem)); t.append(NONE)
            elif op == 0x5A: s.append(10 ** 7 - self.steps); t.append(NONE)
            elif op == 0x5C: s.append(self.tstorage.get(s.pop(), 0)); t.pop(); t.append(NONE)
            elif op == 0x5D: k, x = s.pop(), s.pop(); t.pop(), t.pop(); self.tstorage[k] = x
            elif op == 0x5E:
                d, o, n = s.pop(), s.pop(), s.pop(); t.pop(), t.pop(), t.pop(); touch(d, n); touch(o, n); u = mtaint(o, n); mem[d:d + n] = bytes(mem[o:o + n])
                if u and n: mt[d] = u
            elif 0xA0 <= op <= 0xA4:
                o, n = s.pop(), s.pop(); t.pop(), t.pop(); touch(o, n)
                for _ in range(op - 0xA0): s.pop(); t.pop()
            elif op in (0xF0, 0xF5):
                s.pop(), s.pop(), s.pop(); t.pop(), t.pop(), t.pop()
                if op == 0xF5: s.pop(); t.pop()
                self.calls += 1; ret, rt = b'', NONE; s.append((0xC4EA7E << 100) + self.calls); t.append(NONE)
            elif op in (0xF1, 0xF2, 0xF4, 0xFA):
                s.pop(); to = s.pop() & ADDR; v = s.pop() if op in (0xF1, 0xF2) else 0
                o, n, ro, rn = s.pop(), s.pop(), s.pop(), s.pop()
                for _ in range(7 if op in (0xF1, 0xF2) else 6): t.pop()
                touch(o, n); touch(ro, rn); d = bytes(mem[o:o + n])
                ok, ret, rt = self.call(op, to, v, d, depth, sender, value)
                k = min(rn, len(ret)); mem[ro:ro + k] = ret[:k]
                for q in [q for q in mt if ro <= q < ro + k]: del mt[q]
                if rt:
                    for q in range(0, k, 32): mt[ro + q] = rt
                s.append(int(ok)); t.append(NONE)
            elif op == 0x00: return b''
            elif op == 0xF3: o, n = s.pop(), s.pop(); touch(o, n); return bytes(mem[o:o + n])
            elif op == 0xFF: self.effects.append(('pay', s.pop() & ADDR, 'all')); return b''
            elif op == 0xFD: raise Fail('revert')
            else: raise Fail('opcode %#x' % op)
            pc = nxt

    def ether(self):
        return max(0, self.w.word(('E',), 10 ** 21) + self.value + self.got - self.spent)

    def call(self, op, to, v, d, depth, sender, value):
        """What another contract answers. -> ok, data, taint"""
        W = lambda *x: b''.join((y & MASK).to_bytes(32, 'big') for y in x)
        if to == 1: return True, W(SIGNER), NONE                              # a signature by somebody who is not the stranger
        if to == 2: return True, keccak(b'2' + d), NONE
        if to == 3: return True, keccak(b'3' + d)[:20].rjust(32, b'\0'), NONE
        if to == 4: return True, d, NONE
        f = int.from_bytes(d[:4], 'big') if len(d) >= 4 else None
        arg = lambda i: int.from_bytes(d[4 + 32 * i:36 + 32 * i].ljust(32, b'\0'), 'big')
        if v:
            if v > self.ether(): return False, b'', NONE
            if to != SELF: self.spent += v
        if to == SELF and d and op != 0xF4:
            keep = dict(self.storage), len(self.effects), self.spent, dict(self.bal)
            try:
                return True, self.frame(d, v, SELF, depth + 1, ()), NONE
            except (Fail, IndexError) as e:
                if str(e) == 'steps': raise
                self.storage, self.spent, self.bal = keep[0], keep[2], keep[3]; del self.effects[keep[1]:]
                return False, b'', NONE
        if v or f in MOVES:
            payee = arg(MOVES[f]) & ADDR if f in MOVES else to
            if payee == self.refuse and (v and f is None): return False, b'', NONE
        if v and f is None or v and f not in SWAP_IN and f not in LIQ: self.effects.append(('pay', to, v))
        price = self.price
        fresh = any(0 < arg(i) - (0xC4EA7E << 100) <= self.calls for i in range(12))     # trades a token created in this very call
        if f in SWAP_IN:
            lo, amt = SWAP_IN[f]; x = arg(amt) if amt is not None else v; out = int(x * price * 0.997)
            if arg(lo) > out: return False, b'', NONE
            self.swaps.append(('swap', arg(lo), x, self.quoted, fresh))
            if f in ETH_OUT and arg(3) & ADDR == SELF: self.got += out
            elif to != SELF: self.bal[None] = self.bal.get(None, 0) + out
            return True, W(32, 2, x, out), NONE
        if f in LIQ:
            a, b = LIQ[f]
            self.swaps.append(('liq', max(arg(a), arg(b)), 0, self.quoted, fresh))
            if max(arg(a), arg(b)) > 10 ** 20 * price: return False, b'', NONE
            return True, W(10 ** 18, int(10 ** 18 * price), 10 ** 18), NONE
        if f in PAIR_SWAP: self.swaps.append(('pair', 0, max(arg(0), arg(1)), self.quoted, fresh)); return True, b'', NONE
        if f in QUOTE:
            self.quoted = True; x = arg(0); return True, W(32, 2, *((x, int(x * price * 0.997)) if f == min(QUOTE, key=lambda q: q != sel('getAmountsOut(uint256,address[])')) else (int(x / price * 1.003), x))), NONE
        if f == RESERVES: self.quoted = True; return True, W(10 ** 24, int(10 ** 24 * price), self.now), NONE
        if f in HOOKS: return True, d[:4].ljust(32, b'\0'), NONE
        if f in MOVES: self.effects.append(('move', to, f, d[4:]))
        elif op != 0xFA and f is not None: self.effects.append(('call', to, f, d[4:]))
        if f is None: return True, b'', NONE
        key = ('C', to, f) if f != BALANCE else ('C', to, f, arg(0) & ADDR)
        dflt = 1 if f in MOVES else 18 if f == DECIMALS else 10 ** 21 if f == BALANCE else 1 if op in (0xF1, 0xF4) else OTHER[1]
        x = self.w.word(key, dflt)
        if f == BALANCE and arg(0) & ADDR == SELF: x += self.bal.get(None, 0)
        return True, W(x, x, x, x, 0, 0, 0, 0), frozenset([key])


ETH_OUT = {sel(x) for x in ('swapExactTokensForETH(uint256,uint256,address[],address,uint256)', 'swapExactTokensForETHSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)',
                            'swapExactTokensForAVAX(uint256,uint256,address[],address,uint256)', 'swapExactTokensForAVAXSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)')}


def typ(p):
    return '(' + ','.join(map(typ, p['components'])) + ')' + p['type'][5:] if p['type'].startswith('tuple') else p['type']


def argument(t, comps, rnd):
    m = re.match(r'(.*)\[(\d*)\]$', t)
    if m: return [argument(m[1], comps, rnd) for _ in range(int(m[2] or 1))]
    if t == 'address': return '0x%040x' % rnd.choice([CALLER, OTHER[0], OTHER[1], OTHER[2]])
    if t == 'bool': return rnd.random() < .5
    if t.startswith('uint'): return min(rnd.choice([1, 1, 0, 2, 5, 1000, 10 ** 18]), (1 << int(t[4:] or 256)) - 1)
    if t.startswith('int'): return rnd.choice([1, 0, 2])
    if t == 'bytes': return b''
    if t == 'string': return 'x'
    if t.startswith('bytes'): return b'\1' * int(t[5:])
    if t == 'tuple': return tuple(argument(c['type'], c.get('components'), rnd) for c in comps)
    raise ValueError(t)


FILL = [0, 1, 2, 3, 100, 10 ** 18, 10 ** 21, 10 ** 24, NOW, NOW - 86400 * 30, NOW + 86400 * 30, OTHER[0], OTHER[1], (1 << 160) | OTHER[0], 257]


def repair(run, world, data, value, rnd, role=False):
    """Change one value that the last branches of a failed (or uninteresting) run depended on."""
    B = [b for b in run.branches if b[3]]
    if not B: return None
    j = len(B) - 1 - min(int(rnd.expovariate(0.6)), len(B) - 1) if not run.ok else rnd.randrange(len(B))
    _, _, _, u, cmp = B[j]
    keys = [k for k in u if k[0] != 'A' or k[1] < len(data) - 4]
    if not keys: return None
    k = rnd.choice(sorted(keys, key=repr))
    vals = list(FILL)
    if cmp:
        a, ta, b, tb, _ = cmp
        near = [x for v in ((b,) if k in ta else ()) + ((a,) if k in tb else ()) for x in (v, v + 1, v - 1, v * 2, v * 10 ** 6)]
        vals += near * 4
    v = rnd.choice(vals) & MASK
    old = world.fix.get(k)
    if k[0] in 'SCI' and old is not None and rnd.random() < .3: v = (old & ~(0xFF << 160) | (rnd.choice([0, 1]) << 160)) if rnd.random() < .5 else old ^ 1
    if not role and k[0] != 'A' and any((v >> sh) & ADDR in (CALLER, SECOND) for sh in (0, 8, 16, 96)): return None
    if not role and k[0] == 'S' and (k[1] in run.owned) and k in run.boolean: return None                  # a role or allowlist entry of the stranger
    w = World(world.style, world.fix)
    if k[0] == 'A':
        i = 4 + k[1]; return w, data[:i] + v.to_bytes(32, 'big') + data[i + 32:], value
    if k[0] == 'V': return w, data, min(v, 10 ** 24)
    w.fix[k] = v
    return w, data, value


def time_view(run, now):
    """Effects that matter, without values that merely follow the clock."""
    out = []
    for e in run.effects:
        if e[0] == 'store':
            v = e[2]
            for sh in range(0, 225, 8):                                         # a time stamp packed somewhere in the word
                if (v >> sh) & 0xFFFFFFFF == now: v &= ~(0xFFFFFFFF << sh)
            out.append(('store', e[1], v))
        else: out.append(e)
    return out


def time_changes_outcome(mk, base):
    """The outcome must go back and forth as the clock moves on (a draw), not switch once (a deadline) or drift (interest)."""
    def key(r): return repr(time_view(r, r.now)) if r.ok else 'reverts'
    def same(r, last, d):
        if not (r.ok and last.ok): return r.ok == last.ok
        a, b = time_view(last, last.now), time_view(r, r.now)
        if len(a) != len(b): return False
        for x, y in zip(a, b):
            if x == y: continue
            if x[0] == y[0] in ('store', 'pay') and x[1] == y[1] and 'all' not in (x[2], y[2]):
                gap = abs(y[2] - x[2])
                if gap == d or x[2] > 10 ** 6 and gap * 10 ** 4 < x[2] < 1 << 200: continue
            return False
        return True
    if not any(e[0] in ('pay', 'move', 'store') for e in base.effects): return False
    last, turns = base, 0
    for d in range(1, 41):
        r = mk(now=NOW + d).go()
        if not same(r, last, 1): turns += 1
        if turns >= 3: return True
        if d == 12 and not turns: return False
        last = r
    return False


def bad_price_accepted(mk, base):
    """A real amount is traded with a useless bound, and the call still ends when the pool pays half or a twentieth."""
    claims = [x for x in base.swaps if x[0] != 'pair' and (x[1] <= 1 or x[3]) and (x[0] == 'liq' or x[2] >= 1000) and not x[4]]
    if not claims: return False
    for p in (0.5, 0.05):
        r = mk(price=p).go()
        if r.ok and len(r.swaps) >= len(base.swaps): return True
    return False


def paid_to(run, who):
    return sum(1 for e in run.effects if e[0] == 'pay' and e[1] == who or e[0] == 'move' and int.from_bytes(e[3][32 * MOVES[e[2]]:32 * MOVES[e[2]] + 32], 'big') & ADDR == who)


def copy_gets_prize(mk, base):
    if not paid_to(base, CALLER): return False
    r = mk(caller=SECOND).go()
    return r.ok and paid_to(r, SECOND) >= paid_to(base, CALLER)


def receiver_blocks(mk, base):
    held = {(v >> sh) & ADDR for v in base.reads.values() for sh in (0, 8, 16, 96)}
    for who in {e[1] for e in base.effects if e[0] == 'pay' and e[2] != 'all'} - {CALLER, SELF, 0}:
        if who in held and not mk(refuse=who).go().ok: return True
    return False


CHECKS = {'Timestamp': time_changes_outcome, 'TOD': bad_price_accepted, 'HASH_PRIZE': copy_gets_prize, 'DoS': receiver_blocks}


def confirm(art, function, check, runs=700, seed=7, nparams=None, role=False):
    """art: {abi, code, ids, imm: [(byte offset, name)]}. -> (verdict, detail)
    SEEN: a stranger. SEEN_ROLE (asked for with role=True): only when the caller may also be an address in storage or hold a role."""
    first = _confirm(art, function, check, runs, seed, nparams, False)
    if first[0] != 'NOT_SEEN' or not role: return first
    second = _confirm(art, function, check, runs, seed + 1, nparams, True)
    return ('SEEN_ROLE', second[1]) if second[0] == 'SEEN' else (first[0], dict(first[1], finished_with_role=second[1].get('finished')))


def _confirm(art, function, check, runs, seed, nparams, role):
    rnd = random.Random(seed); test = CHECKS[check]
    ins, imm = decode(art['code']), dict(art.get('imm') or [])
    fns = [a for a in art['abi'] if (a.get('type') == 'function' and a.get('name') == function and (nparams is None or len(a['inputs']) == nparams)) or (function in ('', 'fallback', 'receive') and a.get('type') in ('fallback', 'receive'))]
    if not fns: return 'NO_FUNCTION', ''
    finished, best = 0, 0
    for f in fns:
        ins_ = f.get('inputs') or []
        if f.get('type') == 'function':
            s4 = art['ids'].get('%s(%s)' % (function, ','.join(map(typ, ins_))))
            if not s4: continue
            head = bytes.fromhex(s4)
        else: head = b''
        pay = f.get('payable') or f.get('stateMutability') == 'payable'
        for restart in range(7):
            style = [0, 1, 0, 10 ** 21, OTHER[0], 0, 1][restart]
            world = World(style)
            try: data = head + encode([typ(p) for p in ins_], [argument(p['type'], p.get('components'), rnd) for p in ins_])
            except Exception as e: return 'NO_ARGUMENTS', repr(e)[:80]
            value = rnd.choice([0, 10 ** 17, 10 ** 18]) if pay else 0
            cur, score, seen = None, -1, set()
            for _ in range(max(1, runs // 7 // len(fns))):
                if cur is None: w, d, v = world, data, value
                else:
                    x = repair(cur, world, data, value, rnd, role)
                    if x is None: continue
                    w, d, v = x
                    if not pay: v = 0
                mk = lambda **k: Run(ins, art['code'], imm, w, d, v, **k)
                r = mk().go()
                if r.ok:
                    finished += 1
                    if test(mk, r): return 'SEEN', dict(restart=restart, value=v, fixed=len(w.fix))
                new = {(b[1], b[2]) for b in r.branches} - seen; seen |= new
                sc = len(r.branches) + (1000 if r.ok else 0)
                if cur is None or new or sc >= score or rnd.random() < .05: cur, score, world, data, value = r, sc, w, d, v
    return 'NOT_SEEN', dict(finished=finished)
