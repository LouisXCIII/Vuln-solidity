"""Check a REEN_V14 alert by running the function: does a second entry, made at the moment of the external call, pass the same checks?

A narrow property check, not an attack: one contract, one function, no value is computed.
  1. run the function to the external call (forced_evm search; a branch may be forced when storage is not set up);
  2. start the function again, same caller and arguments, from the storage as it is at that moment, and follow it;
  3. let the second run finish, then let the first run finish on the storage the second one left.
  STALE         a slot read before the call and not written before it is written after it; the second run takes the same side of every
                branch up to the same call; both runs finish
  BLOCKED       the second run leaves the first run's path before the call, or a run reverts afterwards
  FRESH         no slot read before the call is written only after it
  INCONCLUSIVE  the call was not reached or the first run never finished
`forced` = branches taken against their condition before the call; a high number means an unusual state had to be assumed.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "exec_check_v1"))
import forced_evm as E

HOOK = {bytes.fromhex(h) for h in ('150b7a02', 'f23a6e61', 'bc197c81')}


class World:
    default = 0

    def __init__(self, default): self.default, self.spent = default, 0
    def copy(self):
        w = World(self.default); w.spent = self.spent
        return w
    def ether(self, who): return 10 ** 24 - self.spent if who == E.SELF else 10 ** 18
    def call(self, pc, to, value, data):
        self.spent += value
        out = data[:4].ljust(32, b'\0') if data[:4] in HOOK else (1).to_bytes(32, 'big') * 4 if len(data) >= 4 else b''
        return True, out, None


class Reads(dict):
    """storage that remembers which slots were read"""
    def __init__(self, d, seen): super().__init__(d); self.seen = seen
    def get(self, k, dflt=None): self.seen.add(k); return super().get(k, dflt)


def finish(st, code, cd, value):
    return E.search(st, code, cd, value)


def run(code, target, calldata, values):
    """calldata(num) -> bytes; target: pcs of the external call. -> (verdict, detail)"""
    best = ('INCONCLUSIVE', dict(why='call not reached'))
    for value in values:
        for default, num in ((0, 1), (1, 1), (1000, 1), (10 ** 6, 1000), (0, 1000), (10 ** 18, 10 ** 18)):
            try: cd = calldata(num)
            except (ValueError, OverflowError): continue
            a = E.search(E.State(World(default)), code, cd, value, target)
            if not a: continue
            forced = sum(c != t for _, c, t in a.path)
            # replay up to the call to learn which slots were read
            seen = set(); r = E.State(World(default)); r.storage = Reads({}, seen)
            follow(r, code, cd, value, a.path, target)
            done = finish(past(a), code, cd, value)
            if not done: best = ('INCONCLUSIVE', dict(why='first run never finished', forced=forced)); continue
            early = {e[1] for e in a.effects if e[0] == 'sstore'}
            stale = {k for k in seen if k not in early and done.storage.get(k, default) != a.storage.get(k, default)}
            info = dict(forced=forced, setup=[default, num, value], stale=len(stale))
            if not stale: best = better(best, ('FRESH', info)); continue
            b = E.State(a.world.copy()); b.storage = dict(a.storage)
            b, end = follow(b, code, cd, value, a.path, target)
            if end != 'call': best = better(best, ('BLOCKED', dict(info, why='second run ' + end))); continue
            inner = finish(past(b), code, cd, value)
            if not inner: best = better(best, ('BLOCKED', dict(info, why='second run reverts later'))); continue
            c = past(a); c.storage = dict(inner.storage); c.world = inner.world.copy()
            if not natural(c, code, cd, value, done.path[len(a.path):]): best = better(best, ('BLOCKED', dict(info, why='first run reverts after'))); continue
            best = better(best, ('STALE', info))
            if forced == 0: return best
    return best


RANK = ['INCONCLUSIVE', 'FRESH', 'BLOCKED', 'STALE']


def better(x, y):
    kx, ky = (RANK.index(x[0]), -x[1].get('forced', 99)), (RANK.index(y[0]), -y[1].get('forced', 99))
    return y if ky > kx else x


def past(st):
    """The state stands on the CALL; the search must not stop there again."""
    return st.copy()


def follow(st, code, cd, value, path, target):
    """Take the forced sides of `path` while every condition comes out as it did there. -> (state, 'call' | 'diverged' | 'fail')"""
    i = 0
    try:
        while True:
            got = E._exec(st, code, cd, value, target, 200_000)
            if got[0] == 'stop': return st, 'call' if i == len(path) else 'diverged'
            if got[0] == 'end': return st, 'diverged'
            _, cond, to = got
            if i >= len(path) or path[i][:2] != (st.pc - 1, cond): return st, 'diverged'
            taken = path[i][2]; i += 1
            st.path.append((st.pc - 1, cond, taken)); E._branch(st, code, taken, to)
    except E.Fail:
        return st, 'fail'


def natural(st, code, cd, value, path):
    """Finish without a branch flip that the undisturbed first run did not need."""
    flips = {(pc, c) for pc, c, t in path if c != t}
    try:
        while True:
            got = E._exec(st, code, cd, value, (), st.steps + 200_000)
            if got[0] == 'end': return True
            _, cond, to = got
            E._branch(st, code, (not cond) if (st.pc - 1, cond) in flips else cond, to)
    except E.Fail:
        return False
