r"""build_labels.py - a label table for the pre-2025 DeFiHackLabs exploits.

WHY (2026-12-08, see ROOTCAUSE_LEDGER.md G9)
-------------------------------------------
G9 established that dev-half agreement across N audit directories inside DAppSCAN does not predict
generalisation: INT_V13_CHECK_ARITH had 5 new annotated functions from 5 DISTINCT audit directories -
five independent auditors on five unrelated projects - and scored lift 0.6, worse than random, on
Salzano. RESULTS_discrimination_v3 reached the same wall from the other direction. The conclusion is
that a THIRD independent corpus is now a bigger lever on rule quality than another rule.

DeFiHackLabs before 2025 is T1-EXPLOIT and permitted (pick_by_class/HANDOFF.md:99). From 2025 onward it
is on the never-read list (HANDOFF.md:85) and this script refuses those directories.

What makes it different from both existing benchmarks: every label is a CONFIRMED EXPLOIT with an
on-chain transaction, not an auditor's opinion. A rule that fires here is not arguably-a-false-positive.

WHAT THIS SCRIPT PRODUCES, AND WHAT IT CANNOT
---------------------------------------------
Produces, from the PoC files alone, with no network access:
  - the victim contract: chain + address, from each PoC's `// Vulnerable Contract :` header
  - the exploited entry points: the functions the PoC's testExploit() actually calls on the victim's
    interface, which is the unit the L1 anchor metric uses
  - the date, from the directory name
  - the PoC path, so any label can be traced back

Cannot produce: the victim's SOURCE. That needs a verified-source fetch per address, and the key for it
is the user's to supply.

A caveat recorded up front, not discovered later: the function the attacker CALLS is the entry point,
which is not always the function containing the flaw - an exploit may call `deposit()` whose callee
mis-accounts. So these labels are sound for an L2-style "did any anchor fire in the attacked function"
and weaker for L1. Do not report them as line-level ground truth. An earlier read of this corpus
suggested the Etherscan links carried `#code Line261` anchors; measured, exactly **1 of 596** PoCs does.
"""
import os
import re
import json
import argparse
import collections

PRE2025 = re.compile(r'^(201\d|202[0-4])-')
VULN_HDR = re.compile(r'//\s*Vulnerab\w*\s*Contract\w*\s*:?\s*(.*)', re.I)
ADDR_IN_URL = re.compile(r'/(?:address|token)/(0x[0-9a-fA-F]{40})')
CHAIN = re.compile(r'(optimistic\.etherscan\.io|etherscan\.io|bscscan\.com|polygonscan\.com|'
                   r'arbiscan\.io|ftmscan\.com|snowtrace\.io|basescan\.org)')
# Etherscan V2 takes one key for every chain, selected by chainid
CHAINID = {'etherscan.io': 1, 'bscscan.com': 56, 'polygonscan.com': 137, 'arbiscan.io': 42161,
           'ftmscan.com': 250, 'snowtrace.io': 43114, 'basescan.org': 8453,
           'optimistic.etherscan.io': 10}
IFACE = re.compile(r'\binterface\s+(\w+)\s*\{(.*?)\n\}', re.S)
IFACE_FN = re.compile(r'\bfunction\s+(\w+)\s*\(')
# how a PoC binds the victim address, in the four forms the corpus actually uses:
#   IFace v = IFace(0xADDR);                 IFace v = IFace(address(0xADDR));
#   address constant V = 0xADDR;  ... IFace(V).fn()        IFace(0xADDR).fn()
BIND_VAR = re.compile(r'\b([A-Z]\w*)\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+)*'
                      r'(\w+)\s*=\s*\1\s*\(\s*(?:address\s*\(\s*)?(0x[0-9a-fA-F]{40})')
ADDR_CONST = re.compile(r'\baddress\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+)*'
                        r'(\w+)\s*=\s*(?:address\s*\(\s*)?(0x[0-9a-fA-F]{40})')
CAST_CALL = re.compile(r'\b([A-Z]\w*)\s*\(\s*(?:address\s*\(\s*)?([0-9A-Za-z_]+)\s*\)?\s*\)?\s*\.\s*(\w+)\s*\(')
TESTFN = re.compile(r'\bfunction\s+(?:testExploit\w*|exploit\w*|testFail\w*)\s*\([^)]*\)[^{]*\{(.*)',
                    re.S | re.I)


def poc_labels(path, src):
    m = VULN_HDR.search(src)
    if not m:
        return None
    blk = src[m.start():m.start() + 400]
    a = ADDR_IN_URL.findall(blk)
    if not a:
        return None
    c = CHAIN.findall(blk)
    chain = c[0] if c else 'etherscan.io'
    victim = a[0].lower()

    # interfaces declared in this PoC, and which local name binds the victim's address
    ifaces = {n: set(IFACE_FN.findall(b)) for n, b in IFACE.findall(src)}
    consts = {name: addr.lower() for name, addr in ADDR_CONST.findall(src)}
    bound = {}                                    # local name -> (interface, address)
    for ifc, var, addr in BIND_VAR.findall(src):
        bound[var] = (ifc, addr.lower())

    body = TESTFN.search(src)
    called = set()
    if body:
        b = body.group(1)
        # (a) calls through a bound variable
        for var, (ifc, addr) in bound.items():
            if addr != victim:
                continue
            for fn in re.findall(r'\b' + re.escape(var) + r'\s*\.\s*(\w+)\s*\(', b):
                if fn in ifaces.get(ifc, ()):
                    called.add(fn)
        # (b) calls through an inline cast: IFace(0xADDR).fn() or IFace(CONST).fn()
        for ifc, target, fn in CAST_CALL.findall(b):
            t = target.lower()
            addr = t if t.startswith('0x') else consts.get(target, '')
            if addr == victim and fn in ifaces.get(ifc, ()):
                called.add(fn)
        # (c) the victim bound to a name declared as a plain address constant
        for name, addr in consts.items():
            if addr != victim:
                continue
            for ifc, fn in re.findall(r'\b([A-Z]\w*)\s*\(\s*' + re.escape(name)
                                      + r'\s*\)\s*\.\s*(\w+)\s*\(', b):
                if fn in ifaces.get(ifc, ()):
                    called.add(fn)
    return dict(poc=path, date=os.path.basename(os.path.dirname(path)),
                chain=chain, chainid=CHAINID.get(chain), victim=victim,
                entry_points=sorted(called))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='/home/user/SunWeb3Sec/DeFiHackLabs/src/test')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    dirs = [d for d in sorted(os.listdir(a.root)) if PRE2025.match(d)]
    skipped = [d for d in sorted(os.listdir(a.root))
               if re.match(r'^20(2[5-9]|[3-9]\d)-', d)]
    rows, stat = [], collections.Counter()
    for d in dirs:
        for f in sorted(os.listdir(os.path.join(a.root, d))):
            if not f.endswith('.sol'):
                continue
            p = os.path.join(a.root, d, f)
            stat['poc'] += 1
            try:
                r = poc_labels(p, open(p, encoding='utf-8', errors='replace').read())
            except Exception as e:
                stat['parse_error'] += 1
                continue
            if not r:
                stat['no_vulnerable_contract_header'] += 1
                continue
            stat['labelled'] += 1
            stat['with_entry_points'] += bool(r['entry_points'])
            rows.append(r)
    by = {}
    for r in rows:                                 # one row per (chain, victim)
        k = (r['chain'], r['victim'])
        if k in by:
            by[k]['entry_points'] = sorted(set(by[k]['entry_points']) | set(r['entry_points']))
            by[k]['pocs'].append(r['poc'])
        else:
            r = dict(r); r['pocs'] = [r.pop('poc')]
            by[k] = r
    out = sorted(by.values(), key=lambda r: (r['date'], r['victim']))
    json.dump(out, open(a.out, 'w'), indent=1)
    print('pre-2025 dirs: %d   (refused 2025+: %d)' % (len(dirs), len(skipped)))
    print(json.dumps(dict(sorted(stat.items())), indent=1))
    print('distinct victims: %d   with >=1 entry point: %d'
          % (len(out), sum(1 for r in out if r['entry_points'])))
    print('by chain:', dict(collections.Counter(r['chain'] for r in out).most_common()))
    print('wrote', a.out)


if __name__ == '__main__':
    main()
