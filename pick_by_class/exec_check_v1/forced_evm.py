"""A small EVM interpreter that can (a) try the other side of a branch and (b) answer every external call itself.

pyrevm runs a contract as it is, so a function behind onlyOwner, a flag or a balance check is never reached from empty storage.
Here the search takes the natural side of each JUMPI first and goes back to the latest untried side when a path fails. Such a side
is called FORCED: the path then assumes a state (caller is the owner, the sale is open, ...) that was not shown to be reachable.
There is no gas, and calls never enter another contract: `world.call` decides what they return. Not a general-purpose EVM.
"""
import functools

from eth_hash.auto import keccak

M = 1 << 256
MASK = M - 1
SIGN = 1 << 255
ADDR = (1 << 160) - 1
MEM_CAP = 1 << 18
SELF, CALLER = 0x5E1F << 100, 0xCA11E4 << 100

signed = lambda x: x - M if x & SIGN else x


class Fail(Exception):
    """Revert, invalid opcode, or anything this interpreter will not run."""


class State:
    __slots__ = ('pc', 'stack', 'mem', 'storage', 'tstorage', 'ret', 'world', 'effects', 'path', 'steps')

    def __init__(self, world):
        self.pc, self.stack, self.mem, self.storage, self.tstorage, self.ret = 0, [], bytearray(), {}, {}, b''
        self.world, self.effects, self.path, self.steps = world, [], [], 0

    def copy(self):
        s = State.__new__(State)
        s.pc, s.stack, s.mem, s.storage, s.tstorage, s.ret = self.pc, self.stack[:], self.mem[:], dict(self.storage), dict(self.tstorage), self.ret
        s.world, s.effects, s.path, s.steps = self.world.copy(), self.effects[:], self.path[:], self.steps
        return s


@functools.lru_cache(maxsize=64)
def decode(code):
    """-> ({pc: (op, immediate, next pc)}, {pc: instruction index}); solc source maps count instructions."""
    ins, index, pc = {}, {}, 0
    while pc < len(code):
        op = code[pc]
        n = op - 0x5F if 0x5F <= op <= 0x7F else 0
        ins[pc] = (op, int.from_bytes(code[pc + 1:pc + 1 + n].ljust(n, b'\0'), 'big'), pc + 1 + n)
        index[pc] = len(index)
        pc += 1 + n
    return ins, index


def _touch(mem, off, n):
    if not n: return
    if off + n > MEM_CAP: raise Fail('memory')
    if len(mem) < off + n: mem.extend(bytes((off + n + 31) // 32 * 32 - len(mem)))


def _slice(data, off, n):
    if n > MEM_CAP: raise Fail('memory')
    return bytes(data[off:off + n]).ljust(n, b'\0')


def _exec(st, code, calldata, value, stop, limit):
    """Run until a JUMPI ('branch', cond, target), a pc in `stop` ('stop',) or the end ('end', data). Raises Fail."""
    ins, _ = decode(code)
    s, mem = st.stack, st.mem
    push, pop = s.append, s.pop
    while True:
        pc = st.pc
        if pc in stop: return ('stop',)
        if pc not in ins: return ('end', b'')
        op, imm, st.pc = ins[pc]
        st.steps += 1
        if st.steps > limit: raise Fail('steps')
        try:
            if 0x5F <= op <= 0x7F: push(imm)
            elif 0x80 <= op <= 0x8F: push(s[-(op - 0x7F)])
            elif 0x90 <= op <= 0x9F:
                k = -(op - 0x8E); s[-1], s[k] = s[k], s[-1]
            elif op == 0x5B: pass
            elif op == 0x50: pop()
            elif op == 0x01: push((pop() + pop()) & MASK)
            elif op == 0x02: push(pop() * pop() & MASK)
            elif op == 0x03: a = pop(); push((a - pop()) & MASK)
            elif op == 0x04: a, b = pop(), pop(); push(a // b if b else 0)
            elif op == 0x05:
                a, b = signed(pop()), signed(pop()); q = abs(a) // abs(b) if b else 0
                push((-q if (a < 0) != (b < 0) else q) & MASK)
            elif op == 0x06: a, b = pop(), pop(); push(a % b if b else 0)
            elif op == 0x07:
                a, b = signed(pop()), signed(pop()); r = abs(a) % abs(b) if b else 0
                push((-r if a < 0 else r) & MASK)
            elif op == 0x08: a, b, n = pop(), pop(), pop(); push((a + b) % n if n else 0)
            elif op == 0x09: a, b, n = pop(), pop(), pop(); push(a * b % n if n else 0)
            elif op == 0x0A: a = pop(); push(pow(a, pop(), M))
            elif op == 0x0B:
                k, x = pop(), pop()
                if k < 31:
                    bit = 8 * k + 7
                    x = x | (MASK ^ ((1 << bit) - 1)) if x >> bit & 1 else x & ((1 << bit) - 1)
                push(x)
            elif op == 0x10: a = pop(); push(int(a < pop()))
            elif op == 0x11: a = pop(); push(int(a > pop()))
            elif op == 0x12: a = signed(pop()); push(int(a < signed(pop())))
            elif op == 0x13: a = signed(pop()); push(int(a > signed(pop())))
            elif op == 0x14: push(int(pop() == pop()))
            elif op == 0x15: push(int(pop() == 0))
            elif op == 0x16: push(pop() & pop())
            elif op == 0x17: push(pop() | pop())
            elif op == 0x18: push(pop() ^ pop())
            elif op == 0x19: push(pop() ^ MASK)
            elif op == 0x1A: i, x = pop(), pop(); push(x >> 8 * (31 - i) & 255 if i < 32 else 0)
            elif op == 0x1B: k, x = pop(), pop(); push(x << k & MASK if k < 256 else 0)
            elif op == 0x1C: k, x = pop(), pop(); push(x >> k if k < 256 else 0)
            elif op == 0x1D: k, x = pop(), signed(pop()); push((x >> min(k, 256)) & MASK)
            elif op == 0x20:
                o, n = pop(), pop(); _touch(mem, o, n); push(int.from_bytes(keccak(bytes(mem[o:o + n])), 'big'))
            elif op == 0x30: push(SELF)
            elif op == 0x31: push(st.world.ether(pop() & ADDR))
            elif op == 0x32 or op == 0x33: push(CALLER)
            elif op == 0x34: push(value)
            elif op == 0x35: push(int.from_bytes(_slice(calldata, pop(), 32), 'big'))
            elif op == 0x36: push(len(calldata))
            elif op in (0x37, 0x39, 0x3C, 0x3E):
                if op == 0x3C: pop()
                d, o, n = pop(), pop(), pop()
                src = {0x37: calldata, 0x39: code, 0x3C: b'', 0x3E: st.ret}[op]
                if op == 0x3E and o + n > len(src): raise Fail('returndatacopy')
                data = _slice(src, o, n); _touch(mem, d, n); mem[d:d + n] = data
            elif op == 0x38: push(len(code))
            elif op == 0x3A: push(10 ** 9)
            elif op == 0x3B: pop(); push(1000)                          # every address has code
            elif op == 0x3D: push(len(st.ret))
            elif op == 0x3F: pop(); push(1)
            elif op == 0x40: push(int.from_bytes(keccak(pop().to_bytes(32, 'big')), 'big'))
            elif op == 0x41: push(0xC01B)
            elif op == 0x42: push(1_700_000_000)
            elif op == 0x43: push(18_000_000)
            elif op in (0x44, 0x48, 0x4A): push(10 ** 9)
            elif op == 0x45: push(30_000_000)
            elif op == 0x46: push(1)
            elif op == 0x47: push(st.world.ether(SELF))
            elif op == 0x51: o = pop(); _touch(mem, o, 32); push(int.from_bytes(mem[o:o + 32], 'big'))
            elif op == 0x52: o, x = pop(), pop(); _touch(mem, o, 32); mem[o:o + 32] = x.to_bytes(32, 'big')
            elif op == 0x53: o, x = pop(), pop(); _touch(mem, o, 1); mem[o] = x & 255
            elif op == 0x54: k = pop(); push(st.storage.get(k, st.world.default))
            elif op == 0x55: k, x = pop(), pop(); st.storage[k] = x; st.effects.append(('sstore', k, x))
            elif op == 0x56:
                st.pc = pop()
                if ins.get(st.pc, (0,))[0] != 0x5B: raise Fail('jump')
            elif op == 0x57: t, c = pop(), pop(); return ('branch', bool(c), t)
            elif op == 0x58: push(pc)
            elif op == 0x59: push(len(mem))
            elif op == 0x5A: push(10 ** 7)
            elif op == 0x5C: push(st.tstorage.get(pop(), 0))
            elif op == 0x5D: k, x = pop(), pop(); st.tstorage[k] = x
            elif op == 0x5E:
                d, o, n = pop(), pop(), pop(); _touch(mem, d, n); _touch(mem, o, n); mem[d:d + n] = bytes(mem[o:o + n])
            elif 0xA0 <= op <= 0xA4:
                o, n = pop(), pop(); _touch(mem, o, n)
                st.effects.append(('log', tuple(pop() for _ in range(op - 0xA0)), bytes(mem[o:o + n])))
            elif op in (0xF0, 0xF5):
                pop(); o, n = pop(), pop(); _touch(mem, o, n)
                if op == 0xF5: pop()
                st.ret = b''; st.effects.append(('create', bytes(mem[o:o + n]))); push(0xC4EA7E << 100)
            elif op in (0xF1, 0xF2, 0xF4, 0xFA):
                pop(); to = pop() & ADDR; v = pop() if op in (0xF1, 0xF2) else 0
                o, n, ro, rn = pop(), pop(), pop(), pop(); _touch(mem, o, n); _touch(mem, ro, rn)
                ok, st.ret, note = st.world.call(pc, to, v, bytes(mem[o:o + n]))
                k = min(rn, len(st.ret)); mem[ro:ro + k] = st.ret[:k]
                if note: st.effects.append(note)
                push(int(ok))
            elif op == 0x00: return ('end', b'')
            elif op == 0xF3: o, n = pop(), pop(); _touch(mem, o, n); return ('end', bytes(mem[o:o + n]))
            elif op == 0xFF: st.effects.append(('selfdestruct', pop() & ADDR)); return ('end', b'')
            elif op == 0xFD: raise Fail('revert')
            else: raise Fail('opcode %#x' % op)
        except IndexError:
            raise Fail('stack')


def _branch(st, code, taken, target):
    if taken:
        if decode(code)[0].get(target, (0,))[0] != 0x5B: raise Fail('jump')
        st.pc = target


def search(start, code, calldata, value, goal_pcs=(), max_steps=40_000, budget=400_000, flips_per_pc=4):
    """First path from `start` that reaches a pc in goal_pcs, or that ends without reverting if there are none. -> State or None.
    Every branch is logged in State.path as (pc, natural side, side taken)."""
    todo, flips, spent = [(start.copy(), None)], {}, 0
    while todo and spent < budget:
        st, forced = todo.pop()
        base = st.steps
        try:
            while True:
                if forced:
                    _branch(st, code, *forced); forced = None
                got = _exec(st, code, calldata, value, goal_pcs, start.steps + max_steps)
                if got[0] == 'stop': return st
                if got[0] == 'end':
                    if goal_pcs: break
                    st.effects.append(('return', got[1])); return st
                _, cond, target = got
                at = st.pc - 1
                if flips.get(at, 0) < flips_per_pc:
                    other = st.copy(); other.path.append((at, cond, not cond)); todo.append((other, (not cond, target)))
                    flips[at] = flips.get(at, 0) + 1
                st.path.append((at, cond, cond))
                _branch(st, code, cond, target)
        except Fail:
            pass
        spent += st.steps - base
    return None


def replay(start, code, calldata, value, path, max_steps=40_000):
    """Run from `start` along the forced sides of `path`, but only while every branch condition comes out as it did there.
    From the first condition that differs, nothing is forced. -> (State, 'end' or 'fail', diverged)"""
    st, i, diverged = start.copy(), len(start.path), False
    try:
        while True:
            got = _exec(st, code, calldata, value, (), start.steps + max_steps)
            if got[0] == 'end': st.effects.append(('return', got[1])); return st, 'end', diverged
            _, cond, target = got
            at, taken = st.pc - 1, cond
            if not diverged:
                if i < len(path) and path[i][:2] == (at, cond): taken = path[i][2]
                else: diverged = True
            i += 1
            st.path.append((at, cond, taken)); _branch(st, code, taken, target)
    except Fail:
        return st, 'fail', diverged
