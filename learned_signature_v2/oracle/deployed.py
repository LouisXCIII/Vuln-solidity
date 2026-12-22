"""Deployed contracts as packages for label_by_running.py.

Source: a clone of github.com/tintinweb/smart-contract-sanctuary-ethereum (015d010). Read contracts/mainnet 00 to df only: e0 to ff stay
unopened for a later test (pick_by_class/rules_v14/PREREG_round2.md). Rows made from it are EXPERIMENT-ONLY.
A contract verified as several files is stored there as one text with its import lines left in, and in any order. `one_file` makes it compile.
Exact copies are left out; the rest is taken in the order of the content hash, so any prefix is a random sample.

usage: deployed.py CLONE OUTDIR N [--shard I K]     writes OUTDIR/*.json.gz and OUTDIR/todo.json
"""
import argparse, gzip, hashlib, json, os, re, subprocess, sys, threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from label_by_running import strip

LAST = 0xdf
DEFINITION = re.compile(r'\b(?:abstract\s+)?(?:contract|library|interface)\s+(\w+)([^{};]*)\{')
STRING_OR_BRACE = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|[{}]')


def _end(text, start):
    depth = 0
    for m in STRING_OR_BRACE.finditer(text, start):
        if m[0] == '{': depth += 1
        elif m[0] == '}':
            depth -= 1
            if depth == 0: return m.end()
    return len(text)


def one_file(text):
    """Comments and imports blanked, one ABI coder pragma, bases before the contracts that inherit from them. Lines are kept if no order changes."""
    text = strip(text)
    text = re.sub(r'^([ \t]*)import\b[^;]*;', lambda m: re.sub(r'[^\n]', ' ', m[0]), text, flags=re.M)
    seen = []
    text = re.sub(r'\bpragma\s+(?:experimental\s+ABIEncoderV2|abicoder\s+v\d)\s*;', lambda m: ' ' * len(m[0]) if seen else seen.append(1) or m[0], text)
    blocks, at = [], 0
    while True:
        m = DEFINITION.search(text, at)
        if not m: break
        at = _end(text, m.end() - 1); blocks.append((m.start(), at, m[1], re.findall(r'\w+', re.sub(r'\([^()]*(?:\([^()]*\)[^()]*)*\)', '', re.sub(r'^\s*is\b', '', m[2])))))
    where = {b[2]: k for k, b in enumerate(blocks)}
    if all(where.get(base, -1) < k for k, b in enumerate(blocks) for base in b[3]): return text
    order, state = [], {}
    def visit(k):
        if state.get(k): return
        state[k] = 1
        for base in blocks[k][3]:
            if base in where: visit(where[base])
        order.append(k)
    for k in range(len(blocks)): visit(k)
    rest, last = [], 0
    for start, end, *_ in blocks: rest.append(text[last:start]); last = end
    return '\n'.join(rest + [text[last:]] + [text[blocks[k][0]:blocks[k][1]] for k in order])


def read(clone, shard=(0, 1)):
    """(path, content hash, text) of every contract in the folders that may be read; no exact copies within the shard."""
    listing = subprocess.run(['git', '-C', clone, 'ls-tree', '-r', 'HEAD', 'contracts/mainnet'], capture_output=True, text=True, check=True).stdout.splitlines()
    files = [(l.split()[2], l.split('\t', 1)[1]) for l in listing if l.endswith('.sol')]
    files = [(b, p) for b, p in files if int(p.split('/')[2], 16) <= LAST and int(p.split('/')[2], 16) % shard[1] == shard[0]]
    cat, seen = subprocess.Popen(['git', '-C', clone, 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE), set()
    def feed():
        for b, _ in files: cat.stdin.write((b + '\n').encode())
        cat.stdin.close()
    threading.Thread(target=feed, daemon=True).start()
    for _, p in files:
        size = int(cat.stdout.readline().split()[2]); text = cat.stdout.read(size).decode('utf-8', 'replace'); cat.stdout.read(1)
        h = hashlib.sha256(re.sub(r'\s+', '', re.sub(r'pragma[^;]+;', '', strip(text))).encode()).hexdigest()
        if h not in seen: seen.add(h); yield p.split('/', 2)[2], h, text


def write(contracts, folder):
    """contracts: (path, text) -> package files of 50 and their todo list."""
    os.makedirs(folder, exist_ok=True); todo, contracts = [], list(contracts)
    for a in range(0, len(contracts), 50):
        name = 'deployed%03d' % (a // 50); f = os.path.join(folder, name + '@0.0.0.json.gz')
        with gzip.open(f, 'wt') as o: json.dump(dict(name=name, version='0.0.0', deps={}, sol={p: one_file(t) for p, t in contracts[a:a + 50]}), o)
        todo += [dict(scope=p.split('/')[-1][:40], pkg=f, path=p) for p, _ in contracts[a:a + 50]]
    with open(os.path.join(folder, 'todo.json'), 'w') as o: json.dump(todo, o)
    return len(todo)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('clone'); ap.add_argument('out'); ap.add_argument('n', type=int); ap.add_argument('--shard', nargs=2, type=int, default=(0, 1))
    a = ap.parse_args(); best = {}
    for p, h, t in read(a.clone, a.shard):
        if h not in best and re.search(r'\.(transfer|transferFrom|send)\s*\(', strip(t)): best[h] = (p, t)
        if len(best) > 4 * a.n + 1000: best = dict(sorted(best.items())[:a.n])
    print(write([x for _, x in sorted(best.items())[:a.n]], a.out), 'contracts')


if __name__ == '__main__': main()
