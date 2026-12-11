r"""time_context.py - G73. Timestamp: how the block value is USED (SWC-116's own 15-second criterion).

Fixed before measuring, strongest use wins per function:
  RANDOM    the block value feeds keccak256/sha3/sha256, a modulo, or blockhash - a miner/attacker can steer it
  EQUALITY  == / != against a block value - true in exactly one block
  DEADLINE  < <= > >= against a block value - shifting by ~15 s rarely matters
  OTHER     assigned or used in arithmetic only
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from ab_rule import BENCH, IO, blank
from consensus_tier import wil

BV = r'(?:\bnow\b|block\s*\.\s*(?:timestamp|number|difficulty|coinbase|gaslimit|prevrandao)|\bblockhash\s*\()'
RANDOM = re.compile(r'(?:keccak256|sha3|sha256|ripemd160)\s*\([^;]*' + BV + r'|' + BV + r'[^;]*%|%[^;]*' + BV + r'|\bblockhash\s*\(|block\s*\.\s*(?:difficulty|coinbase|prevrandao)')
EQ = re.compile(BV + r'[\w.\s()]*\s(?:==|!=)|(?:==|!=)\s*' + BV)
CMPR = re.compile(BV + r'[\w.\s()]*\s*(?:<=?|>=?)(?!=)|(?:<=?|>=?)\s*[^;&|]*?' + BV)


def use(body):
    if RANDOM.search(body): return 'RANDOM'
    if EQ.search(body): return 'EQUALITY'
    if CMPR.search(body): return 'DEADLINE'
    return 'OTHER'


def main():
    for b, (tag, root) in BENCH.items():
        if b == 'cve': continue
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'Timestamp' in (r.get('gold') or []); pos += g
            if not any(f.startswith('Timestamp/') for f in r['fired']): continue
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: files[p] = blank(open(root + p, encoding='utf-8', errors='replace').read()).split('\n')
                except OSError: files[p] = None
            if not files[p]: continue
            k = use('\n'.join(files[p][s - 1:t]))
            c[('OR', g)] += 1; c[(k, g)] += 1
            if k in ('RANDOM', 'EQUALITY'): c[('RANDOM+EQUALITY', g)] += 1
        print('%-9s pos %3d' % (b, pos))
        for k in ('OR', 'RANDOM', 'EQUALITY', 'DEADLINE', 'OTHER', 'RANDOM+EQUALITY'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-16s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()
