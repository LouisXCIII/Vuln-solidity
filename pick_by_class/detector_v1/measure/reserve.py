"""reserve.py SANCTUARY_BSC_CLONE OUT.txt READ.txt..: the registered order of the reserved contracts. Uses file names only; no contract is opened.

Pool: contracts/mainnet folders c0 to ff of smart-contract-sanctuary-bsc @ 74cf9ca. Out: every address of a real incident of PR 22 (development and held),
every address named in one of the READ lists (files another thread has opened). Order: sorted, then random.Random(20261224).shuffle."""
import hashlib
import random
import re
import subprocess
import sys

COMMIT, SEED = '74cf9ca', 20261224
clone, out, lists = sys.argv[1], sys.argv[2], sys.argv[3:]
names = subprocess.run(['git', '-C', clone, 'ls-tree', '-r', '--name-only', COMMIT, 'contracts/mainnet/'], capture_output=True, text=True, check=True).stdout.split('\n')
pool = sorted(p for p in names if p.endswith('.sol') and p.split('/')[2] >= 'c0')
address = lambda p: re.match(r'(?:0x)?([0-9a-fA-F]{40})', p.split('/')[-1])
gone = set()
for f in lists:
    for l in open(f): gone |= {x.lower() for x in re.findall(r'(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{40})(?![0-9a-fA-F])', l)}
keep = [p for p in pool if address(p) and address(p)[1].lower() not in gone]
random.Random(SEED).shuffle(keep)
text = '\n'.join(keep) + '\n'
open(out, 'w').write(text)
print('pool', len(pool), 'left out', len(pool) - len(keep), 'registered', len(keep), 'sha256', hashlib.sha256(text.encode()).hexdigest())
