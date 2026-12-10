"""Per-token parse of the EtherTokens (Venustech ADLab) advisories.

G32. The vendored adlab_ethertokens.json this replaces was built by walking the repo's
token directories and reading the advisory markdown found in each. That looked right and was
not: every one of the 398 advisory files in BlockChainsSecurity/EtherTokens is a SYMLINK into
one of two real files -

    GEMCHAIN/mint integer overflow.md        137109 bytes, 370 token sections
    ETHEREUMBLACK/sell integer overflow.md    31716 bytes,  39 token sections

- so reading "the advisory for token X" read the whole umbrella file and harvested every
address and every function name in it. The result carried, for all 374 addresses, three
distinct function lists and two distinct token names:

    335 ('mint','mintToken','mintTokens','mintlvlToken')          token 'ABLGenesisToken'
     31 (those four plus 'sell','sellBuyerTokens')                token 'ABLGenesisToken'
      8 ('sell','sellBuyerTokens')                                token 'CCindexToken'

It was therefore not a per-address label at all. Two consequences were recorded with it:

  * human_gold.gold_for filters that list by `advisory_first_word in fn.lower()`, a substring
    test, so for every address in the mint file both `mintToken` AND `mint` were asserted
    wherever the contract happened to declare a function called `mint`. On EristicaICO
    (0xf121ce76...) that named ERT.mint, which computes `balances[h].add(v)` and
    `totalSupply.add(v)` under SafeMath behind `icoOnly` - safe code, labelled IntegerOU, and
    counted as an anchor-recall miss no rule should ever have satisfied.

  * human_gold's own two-annotator agreement check ("on 173 of 177 addresses VeriSmart's
    function is among the functions ADLab quotes", 0.977) was vacuous: with one 4-name list
    stamped on every address it only asked whether VeriSmart had named mint/mintToken/
    mintTokens/mintlvlToken. That number is withdrawn, not repaired, and recomputed here.

Each umbrella file is one primary token (the `###` heading) followed by `### Similar
Vulnerabilit[i]es` and one `##### <TokenName>` section per further token. A section holds its
own Etherscan address and its own quoted function, which is what a per-address label needs.
"""

import os
import re

_PRIMARY = re.compile(r'^###\s+(?!Similar\s+Vulnerabili)(\S.*?)\s*$', re.M | re.I)
# The two files spell this heading differently - GEMCHAIN has "Similar Vulnerabilities",
# ETHEREUMBLACK has "Similar Vulnerabilies" (a typo in the source). Requiring the full word
# matched only the first file, so the whole sell-overflow family collapsed to its one
# primary token and 39 per-address labels were silently lost.
_SIMILAR = re.compile(r'^###\s+Similar\s+Vulnerabili', re.M | re.I)
_SECTION = re.compile(r'^#####\s+(\S.*?)\s*$', re.M)
_ADDR = re.compile(r'0x[0-9a-fA-F]{40}')
_FENCE = re.compile(r'```[a-zA-Z]*\n(.*?)```', re.S)
_FUNC = re.compile(r'function\s+(\w+)\s*\(')

# The advisory type is the file's own name, which is also the bug it is about.
ADVISORY = {'mint integer overflow', 'sell integer overflow'}


def _sections(text):
    """(token, body) for the primary token and each `##### Token` section."""
    out = []
    sim = _SIMILAR.search(text)
    head = text[:sim.start()] if sim else text
    m = _PRIMARY.search(head)
    if m:
        out.append((m.group(1), head[m.end():]))
    tail = text[sim.end():] if sim else ''
    secs = list(_SECTION.finditer(tail))
    for i, s in enumerate(secs):
        end = secs[i + 1].start() if i + 1 < len(secs) else len(tail)
        out.append((s.group(1), tail[s.end():end]))
    return out


def parse_file(path, advisory):
    """[dict(addr, token, advisory, functions)] for one umbrella advisory."""
    with open(path, encoding='utf-8', errors='replace') as fh:
        text = fh.read()
    rows = []
    for token, body in _sections(text):
        a = _ADDR.search(body)
        if not a:
            continue
        fns = []
        for blk in _FENCE.findall(body):
            for f in _FUNC.findall(blk):
                if f not in fns:
                    fns.append(f)
        rows.append(dict(addr=a.group(0).lower(), token=token.strip(),
                         advisory=advisory, functions=fns))
    return rows


def load(repo):
    """address -> dict(token, advisories, functions, fn_advisory).

    An address quoted under both advisories (a contract with the mint AND the sell overflow)
    keeps both advisory names and the union of the two quoted functions - that union is over
    sections that each name THIS address, which is what the old file got wrong.

    fn_advisory maps each quoted function to the advisory whose section quoted it. The caller
    needs that pairing to give the function a class, and reading it off the section removes
    the reason the old consumer guessed: it filtered the (file-wide) name list by
    `advisory.split()[0] in fn.lower()`, a substring test that admitted `mint` for a `mint
    integer overflow` advisory wherever the contract declared anything called mint.
    """
    out = {}
    for rel, advisory in (
            (os.path.join('GEMCHAIN', 'mint integer overflow.md'), 'mint integer overflow'),
            (os.path.join('ETHEREUMBLACK', 'sell integer overflow.md'), 'sell integer overflow')):
        p = os.path.join(repo, rel)
        if not os.path.exists(p):
            raise IOError('advisory not found: %s' % p)
        for r in parse_file(p, advisory):
            e = out.setdefault(r['addr'], dict(token=r['token'], advisories=[],
                                               functions=[], fn_advisory={}))
            if r['advisory'] not in e['advisories']:
                e['advisories'].append(r['advisory'])
            for f in r['functions']:
                if f not in e['functions']:
                    e['functions'].append(f)
                e['fn_advisory'].setdefault(f, r['advisory'])
    return out


if __name__ == '__main__':
    import argparse
    import collections
    import json
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', required=True, help='clone of BlockChainsSecurity/EtherTokens')
    ap.add_argument('--out')
    a = ap.parse_args()
    d = load(a.repo)
    print('addresses: %d' % len(d))
    print('distinct function lists: %d' % len({tuple(v['functions']) for v in d.values()}))
    print('distinct token names:    %d' % len({v['token'] for v in d.values()}))
    print('functions per address:   %s'
          % dict(sorted(collections.Counter(len(v['functions']) for v in d.values()).items())))
    print('advisories per address:  %s'
          % dict(sorted(collections.Counter(len(v['advisories']) for v in d.values()).items())))
    if a.out:
        json.dump(d, open(a.out, 'w'), indent=1, sort_keys=True)
        print('wrote %s' % a.out)
