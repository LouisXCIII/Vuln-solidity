"""SOLC_DIR=DIR python3 -I freeze.py: writes FROZEN.json (files, compilers, Python packages). Run once per version, right before the commit that freezes it."""
import hashlib
import importlib.metadata
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(HERE, '..'))
import detector as D

solc = {'%d.%d.%d' % v: hashlib.sha256(open(p, 'rb').read()).hexdigest() for v, p in sorted(D.U.installed().items())}
out = dict(version='detector_v1', sha256=D.fingerprint(), solc_sha256=solc, python='%d.%d' % sys.version_info[:2],
           packages={p: importlib.metadata.version(p) for p in ('pyrevm', 'eth-abi', 'eth-hash', 'pycryptodome')},
           seconds=dict(rule=D.RULE_SECONDS, filter=D.FILTER_SECONDS, compile=D.COMPILE_SECONDS))
json.dump(out, open(os.path.join(HERE, '..', 'FROZEN.json'), 'w'), indent=1); print(len(out['sha256']), 'files,', len(solc), 'compilers')
