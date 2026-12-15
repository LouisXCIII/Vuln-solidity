"""build_v2b.py - dfhl_mech_v2b: the 2016-2024 incidents dfhl_mech_v2 could not use because the PoC has no
`Vulnerable Contract :` header. The victim is INFERRED from the PoC code: among the addresses the PoC writes, on the chain it
forks (createSelectFork("bsc" | "mainnet" | ...)), the one with a Sourcify source that defines the most non-ERC20-standard
state-changing functions the PoC calls (at least one). Mechanism: the same README type + DHL_RX map as v2.
label_source = 'dfhl-readme-type', victim_source = 'poc-address-inferred' - reported apart from v2 (header victims).
Same reading rules as build.py (2016-2024 raw-line / directory filter), same use restriction (rule reach only, not models).
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build as V2

FORK = {'bsc': 56, 'mainnet': 1, 'arbitrum': 42161, 'polygon': 137, 'optimism': 10, 'avalanche': 43114, 'base': 8453,
        'fantom': 250, 'gnosis': 100, 'blast': 81457, 'mantle': 5000}
MAX_ADDR = 8
# Validated on dfhl_mech_v2 (header victims as the answer): the plain "most functions called" choice agreed 45 / 120;
# infrastructure the attacker borrows from (pairs, flash pools, routers) wins it. Rare addresses (in <= 2 of the 596
# pre-2025 PoCs) and functions outside the pair / flash-pool / router vocabulary: 61 same, 19 different, 54 none
# (precision .76); on the CL10 mechanisms 22 / 23.
MAX_FREQ = 2
INFRA = {'swap', 'skim', 'sync', 'flash', 'flashLoan', 'flashloan', 'mint', 'burn', 'multicall', 'getReserves', 'swapExactTokensForTokens',
         'swapExactTokensForTokensSupportingFeeOnTransferTokens', 'addLiquidity', 'removeLiquidity', 'swapExactETHForTokens',
         'swapExactTokensForETH', 'swapExactTokensForETHSupportingFeeOnTransferTokens', 'swapExactETHForTokensSupportingFeeOnTransferTokens'}


def addr_freq(pocs):
    import collections
    f = collections.Counter()
    for fs in pocs.values():
        for x in fs:
            t = re.sub(r'//[^\n]*', '', open(V2.DHL + 'src/test/' + x, encoding='utf-8', errors='replace').read())
            f.update(set(a.lower() for a in re.findall(r'\b0x[0-9a-fA-F]{40}\b', t)))
    return f


def main():
    titles = json.load(open(V2.OUT + 'readme_titles_pre2025.json'))
    have = {(r['date'], r['name']) for r in json.load(open(V2.OUT + 'dfhl_mech_v2.json'))}
    pocs = V2.poc_files()
    freq = addr_freq(pocs)
    rows, st = [], dict(no_poc=0, header=0, no_fork=0, no_victim=0, ok=0)
    for t in titles:
        if (t['date'], t['name']) in have:
            continue
        key = (t['date'][:6], V2.norm(t['name']))
        files = pocs.get(key) or next((v for (m, n), v in pocs.items() if m == key[0] and n and (n.startswith(key[1]) or key[1].startswith(n))), None)
        if not files:
            st['no_poc'] += 1; continue
        text = open(V2.DHL + 'src/test/' + files[0], encoding='utf-8', errors='replace').read()
        if re.search(r'Vulnerable Contract\s*:\s*https?://[a-z.]+/address/0x', text):
            st['header'] += 1; continue          # v2's own pipeline already decided on these
        m = re.search(r'createSelectFork\(\s*"([a-z]+)"', text)
        if not m or m.group(1) not in FORK:
            st['no_fork'] += 1; continue
        chain = FORK[m.group(1)]
        body = re.sub(r'//[^\n]*', '', text)                                   # addresses in comments are not used
        addrs = [a for a in dict.fromkeys(a.lower() for a in re.findall(r'\b0x[0-9a-fA-F]{40}\b', body)) if freq[a] <= MAX_FREQ][:MAX_ADDR]
        best = None
        for a in addrs:
            dst = V2.fetch(chain, a)
            if not dst:
                continue
            vf = V2.victim_functions(dst)
            called = set(re.findall(r'\.\s*([A-Za-z_]\w*)\s*(?:\{[^}]*\})?\s*\(', text))
            special = sorted(n for n in called if n in vf and n not in V2.STD and n not in INFRA)
            if special and (best is None or len(special) > len(best[2])):
                best = (a, vf, special)
        if best is None:
            st['no_victim'] += 1; continue
        a, vf, ent = best
        cls = next((c for c, rx in V2.DHL_RX if rx.search(t['type'])), 'OtherLogic')
        cls = 'UnusedReturn' if cls == 'UncheckedCall' else cls
        rows.append(dict(date=t['date'], name=t['name'], type=t['type'], cl10=cls, poc=files[0], chain=chain, victim=a,
                         entry_functions=ent, spans=[dict(path=p, span=[x, y], fn=n) for n in ent for p, x, y in vf[n]],
                         label_source='dfhl-readme-type', victim_source='poc-address-inferred',
                         labeller='DeFiHackLabs maintainers (type); map build_pick_v1.DHL_RX'))
        st['ok'] += 1
        if st['ok'] % 20 == 0:
            print(st, flush=True)
    json.dump(rows, open(V2.OUT + 'dfhl_mech_v2b.json', 'w'), indent=1)
    print('done', st, flush=True)


if __name__ == '__main__':
    main()
