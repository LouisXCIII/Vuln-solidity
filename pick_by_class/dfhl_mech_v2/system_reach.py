"""system_reach.py - G92. Reach at the level of the VICTIM SYSTEM, with a control group.

dfhl_mech_v2/v2b score an anchor on the exploited ENTRY function. For most remaining Reentrancy misses the defect lives in
another contract of the same system (the pair behind a router, the staking contract behind a factory, the receiver of a
hook). Here the unit is the system: every verified contract (Sourcify, already cached) at the rare addresses the PoC writes
(<= 2 of the 596 pre-2025 PoCs - build_v2b's validated filter). A class "reaches" an incident when a data-flow detector of
that class (acc_interproc_anchor.file_anchors) fires on a function, of any of those contracts, whose name the PoC calls or
that is state-changing and public. Control group: OtherLogic incidents (price manipulation / business logic), measured
the same way - a larger system has more anchors by chance; only the LIFT over the control means something.
"""
import collections, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity')
import build as V2
from build_v2b import FORK, MAX_FREQ, addr_freq
from acc_interproc_anchor import file_anchors, vuln_type
from label_unified_v9 import blank_comments_keep_bytes as B
CLS = {'WeakAccessMod': 'AccessControl', 'CallToUnknown': 'CallToUnknown', 'Reentrancy': 'Reentrancy', 'TransactionOrderDependence': 'TOD'}


def system_classes(poc_text, freq):
    m = re.search(r'createSelectFork\(\s*"([a-z]+)"', poc_text)
    if not m or m.group(1) not in FORK:
        return None
    body = re.sub(r'//[^\n]*', '', poc_text)
    addrs = [a for a in dict.fromkeys(x.lower() for x in re.findall(r'\b0x[0-9a-fA-F]{40}\b', body)) if freq[a] <= MAX_FREQ][:8]
    out = collections.Counter(); n_files = 0
    for a in addrs:
        dst = V2.fetch(FORK[m.group(1)], a)
        if not dst:
            continue
        for root, _d, fs in os.walk(dst):
            for f in fs:
                if not f.endswith('.sol'):
                    continue
                p = os.path.join(root, f); n_files += 1
                try:
                    anc = file_anchors(p, B(open(p, encoding='utf-8', errors='surrogateescape').read()))
                except Exception:
                    continue
                for _fl, lst in anc.items():
                    for pid, _ln in lst:
                        out[(CLS[vuln_type(pid)], pid)] += 1
    return out, n_files


def main():
    pocs = V2.poc_files(); freq = addr_freq(pocs)
    rows = json.load(open(HERE + '/dfhl_mech_v2.json')) + json.load(open(HERE + '/dfhl_mech_v2b.json'))
    res = collections.defaultdict(list)
    # G93: the 2016-2024 incidents the maintainers typed read-only reentrancy (most lack a header victim, so v2/v2b miss them)
    for t in json.load(open(HERE + '/readme_titles_pre2025.json')):
        if re.search(r'read.?only', t['type']):
            key = (t['date'][:6], V2.norm(t['name']))
            files = pocs.get(key) or next((v for (m, n), v in pocs.items() if m == key[0] and n and (n.startswith(key[1]) or key[1].startswith(n))), None)
            if files:
                r = system_classes(open(V2.DHL + 'src/test/' + files[0], encoding='utf-8', errors='replace').read(), freq)
                if r is not None:
                    res['ReadOnly'].append(r)
    for inc in rows:
        if inc['cl10'] not in ('Reentrancy', 'OtherLogic', 'AccessControl', 'CallToUnknown'):
            continue
        r = system_classes(open(V2.DHL + 'src/test/' + inc['poc'], encoding='utf-8', errors='replace').read(), freq)
        if r is None:
            continue
        res[inc['cl10']].append(r)
    json.dump({k: [[dict((('%s|%s' % kk), vv) for kk, vv in c.items()), n] for c, n in v] for k, v in res.items()},
              open('/tmp/claude-0/s/831440846204/scratchpad/io/system_reach.json', 'w'))
    pids = sorted({k for v in res.values() for c, _n in v for k in c})
    print('incidents per mechanism:', {k: len(v) for k, v in res.items()})
    for cls in ('Reentrancy', 'AccessControl', 'CallToUnknown'):
        for pid in [p for p in pids if p[0] == cls] + [(cls, '*')]:
            rate = {}
            for mech in ('Reentrancy', 'AccessControl', 'CallToUnknown', 'OtherLogic', 'ReadOnly'):
                v = res.get(mech, [])
                hit = sum(1 for c, _n in v if (c[pid] if pid[1] != '*' else any(k[0] == cls for k in c)))
                rate[mech] = (hit, len(v))
            own = rate[cls][0] / max(1, rate[cls][1]); ctl = rate['OtherLogic'][0] / max(1, rate['OtherLogic'][1])
            print('%-14s %-24s own %d/%d (%.2f)  control OtherLogic %d/%d (%.2f)  lift %.1f   read-only incidents %d/%d' % (
                cls, pid[1], rate[cls][0], rate[cls][1], own, rate['OtherLogic'][0], rate['OtherLogic'][1], ctl, own / ctl if ctl else float('inf'),
                rate['ReadOnly'][0], rate['ReadOnly'][1]))


if __name__ == '__main__':
    main()
