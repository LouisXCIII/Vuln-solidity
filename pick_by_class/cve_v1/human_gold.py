"""Function-level gold from two independent human annotations, joined by address.

G20 withdrew cve_v1's function-level numbers because the gold function was scraped from
write-up prose. G22 replaced that with sec-bit's own problematic-implementation block, which
is honest but generic: it names one function per BUG TYPE, so it cannot distinguish which
function of a particular contract carries the bug, and it abstains wherever sec-bit's example
used a token-specific name.

This module adds a per-ADDRESS human label, from two sources that are neither prose nor
detector output:

  VeriSmart-benchmarks (kupl/VeriSmart-benchmarks; artifact of VeriSmart, IEEE S&P 2020 and
  SmarTest, USENIX Security 2021). labels/cve_labels.csv gives ID, LINE, VALIDITY, FUCNTION
  per CVE; metadata/cve-meta.csv gives that CVE's deployed address. The authors rejected 58
  of the 308 CVEs as not actually vulnerable (VALIDITY=X), which is human judgement
  overriding the CVE, so only VALIDITY=O rows are used - 242 of them.

  EtherTokens (BlockChainsSecurity/EtherTokens, Venustech ADLab, 2018). One markdown advisory
  per token per bug, each carrying the Etherscan address and the full quoted vulnerable
  function. Pre-LLM, human-written; these folders are the third-party advisory that a large
  batch of 2018 NVD entries points at. Vendored here as adlab_ethertokens.json.

Checked before use, in this session:
  - 25 of 25 sampled VeriSmart LINE values land on the declaration of the function the same
    row names, so LINE and FUCNTION agree with the source.
  - 177 addresses carry a label from BOTH sources; on 173 of them (0.977) VeriSmart's function
    is among the functions ADLab quotes. All 4 disagreements are contracts that carry two
    distinct bugs - one source describes the mint overflow, the other the sell overflow - plus
    one typo pair (mintlvToken / mintlvlToken). That is a two-annotator agreement check in
    which neither annotator is a detector.
  - 264 of sec-bit's 4418 addresses get a label from at least one source.

The class is NOT taken from these sources, which label a site, not a taxonomy. It comes from
the sec-bit bug type whose own problematic block names the same function, so the pairing is
"the humans say the bug is in F; sec-bit says bug type s is the one about F; so s's class
applies to F". Where no bug type of that address names F, the row abstains on class rather
than guessing. Nothing here consults a rule's predicate.

Coverage is narrow and uneven by construction - concentrated on the arithmetic families
A1/A2/A4/A5/A6/A8/A10/A12, with essentially nothing for A3, A7, A9, A11, A13-A25, B1-B7, C1 -
so it is a high-confidence subset, not a replacement for the sec-bit-derived labels.
"""

import collections
import csv
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
GOLD = os.path.join(HERE, 'human_gold')

_ADDR = re.compile(r'^0x[0-9a-f]{40}$')

# ADLab files its advisories by bug name. Both of its two types are unchecked arithmetic by
# definition, so they give a class even when no sec-bit bug type of that address names the
# function. Anything else ADLab might add later falls through to abstain.
ADLAB_CLASS = {
    'mint integer overflow': 'IntegerOU',
    'sell integer overflow': 'IntegerOU',
}


def load_verismart():
    """address -> dict(fn, line, cve)"""
    lab = {}
    with open(os.path.join(GOLD, 'verismart_labels', 'cve_labels.csv'),
              encoding='utf-8', errors='replace') as fh:
        for r in csv.DictReader(fh):
            lab[r['ID']] = r
    out = {}
    with open(os.path.join(GOLD, 'verismart_cve-meta.csv'),
              encoding='utf-8', errors='replace') as fh:
        for m in csv.DictReader(fh):
            a = (m.get('address') or '').strip().lower()
            r = lab.get(m['id'])
            if not _ADDR.match(a) or not r:
                continue
            if r['VALIDITY'] != 'O':          # the authors rejected this CVE
                continue
            fn = (r['FUCNTION'] or '').strip()
            if not fn:
                continue
            out[a] = dict(fn=fn, line=r['LINE'], cve=m['id'])
    return out


def load_adlab():
    """address -> dict(token, advisories, functions)"""
    with open(os.path.join(GOLD, 'adlab_ethertokens.json'), encoding='utf-8') as fh:
        return {k.lower(): v for k, v in json.load(fh).items()}


def gold_for(addr, slugs, secbit, verismart, adlab, declared):
    """(class, function) pairs for one address, from the human sources.

    addr      - lowercased address
    slugs     - the sec-bit bug types listed for it
    secbit    - secbit_gold.parse_issue_list() output, slug -> dict(fns=...)
    declared  - function names the contract actually declares
    Returns (pairs, notes). A function the contract does not declare is dropped: the human
    label refers to the deployed source, and a name missing from the verified bundle cannot
    be scored against a span.
    """
    pairs, notes = [], []
    cands = collections.OrderedDict()      # fn -> list of sources naming it

    v = verismart.get(addr)
    if v:
        cands.setdefault(v['fn'], []).append('verismart:%s' % v['cve'])
    a = adlab.get(addr)
    if a:
        # Only the functions ADLab's advisory type is about. A mint advisory quotes the mint
        # function; it also quotes whatever else the snippet contains, so an unfiltered read
        # would assert every function in the file.
        want = [f for f in a['functions']
                if any(k.split()[0] in f.lower() for k in a['advisories'])]
        for f in (want or []):
            cands.setdefault(f, []).append('adlab:%s' % ','.join(a['advisories']))

    for fn, srcs in cands.items():
        if fn not in declared:
            notes.append('%s named by %s but not declared in the verified source'
                         % (fn, '+'.join(srcs)))
            continue
        cls = None
        for s in slugs:
            g = secbit.get(s)
            if g and fn in (g.get('fns') or []):
                cls = s
                break
        if cls is not None:
            pairs.append((cls, fn, '+'.join(srcs), 'class from sec-bit bug type %s' % cls))
            continue
        if a:
            for t in a['advisories']:
                if t in ADLAB_CLASS:
                    pairs.append((ADLAB_CLASS[t], fn, '+'.join(srcs),
                                  'class from ADLab advisory type %r' % t))
                    break
            else:
                notes.append('%s: no sec-bit bug type of this address names it and the ADLab '
                             'advisory type is unmapped' % fn)
        else:
            notes.append('%s: no sec-bit bug type of this address names it' % fn)
    return pairs, notes
