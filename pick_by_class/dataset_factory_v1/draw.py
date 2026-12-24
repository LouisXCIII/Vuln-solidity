"""draw.py WORK N : the next N files that this line has never opened, from folders where that is allowed, and their sources.
WORK/order.txt  fixed random order of all allowed files (seed below), made once       WORK/used.txt  files already opened
Never drawn: the chain folders kept for the final measurement, the 16 folders kept for CallToUnknown / AccessControl, addresses of held incidents."""
import json, os, random, re, subprocess, sys, urllib.parse
SEED = 20261224
ETH = ('ethereum', '015d0105102504dc8733a18c3543f87f1829a5e8')
KEPT = set('1e 2d 4a 5a 68 79 82 83 90 ae af b9 df ef f4 f8'.split())
LAST = '9f'                                                       # Ethereum b0-ff is set aside; BSC and Tron are not drawn at all
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(HERE, '..', '..')
HELD_REF = 'origin/claude/project-thread-iu9deh'                  # PR 22


def sh(*a): return subprocess.run(a, capture_output=True, text=True, check=True).stdout


def held():
    out = set()
    for f in ('split.jsonl', 'split_sourcify.jsonl'):
        for l in sh('git', '-C', ROOT, 'show', HELD_REF + ':pick_by_class/real_attacks_v1/' + f).split('\n'):
            if l and json.loads(l).get('split') != 'dev': out |= {x.lower() for x in re.findall('0x([0-9a-fA-F]{40})', l)}
    if len(out) < 200: sys.exit('refused: the list of held incidents looks incomplete (%d)' % len(out))
    return out


def main():
    w, n = sys.argv[1], int(sys.argv[2]); os.makedirs(w + '/src', exist_ok=True); order = w + '/order.txt'
    if not os.path.exists(order):
        c = w + '/clone_' + ETH[0]
        if not os.path.isdir(c): sh('git', 'clone', '-q', '--filter=blob:none', '--no-checkout', '--depth', '1', 'https://github.com/tintinweb/smart-contract-sanctuary-' + ETH[0], c)
        if sh('git', '-C', c, 'rev-parse', 'HEAD').strip() != ETH[1]: sys.exit('refused: the source repository moved')
        h = held(); L = [p for p in sh('git', '-C', c, 'ls-tree', '-r', '--name-only', 'HEAD', 'contracts/mainnet').split('\n') if p.endswith('.sol')]
        L = [p for p in L if p.split('/')[2] <= LAST and p.split('/')[2] not in KEPT and p.split('/')[-1][:40].lower() not in h]
        random.Random(SEED).shuffle(L); open(order, 'w').write('\n'.join(L))
    used = set(open(w + '/used.txt').read().split('\n')) if os.path.exists(w + '/used.txt') else set()
    B = [p for p in open(order).read().split('\n') if p not in used][:n]
    dst = lambda p: '%s/src/%s.sol' % (w, p.split('/')[-1][:40].lower())
    for _ in range(3):                                            # a stalled transfer is cut after 40 s and asked for again
        M = [p for p in B if not os.path.exists(dst(p))]
        if not M: break
        with open(w + '/fetch.cfg', 'w') as o:
            for p in M: o.write('url="https://raw.githubusercontent.com/tintinweb/smart-contract-sanctuary-%s/%s/%s"\noutput="%s"\n' % (ETH + (urllib.parse.quote(p), dst(p))))
        subprocess.run(['curl', '-sf', '--parallel', '--parallel-max', '60', '--max-time', '40', '--remove-on-error', '--retry', '3', '-K', w + '/fetch.cfg'])
    open(w + '/batch.txt', 'w').write('\n'.join(B)); open(w + '/used.txt', 'a').write('\n'.join(B) + '\n')
    print('drawn', len(B), 'not fetched', sum(not os.path.exists(dst(p)) for p in B), 'left', len(open(order).read().split('\n')) - len(used) - len(B))


main()
