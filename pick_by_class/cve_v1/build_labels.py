r"""build_labels.py - a CVE-labelled signature corpus from sec-bit/awesome-buggy-erc20-tokens.

WHY (2026-12-09)
----------------
G16 put the bottleneck at training data: the signature model is fitted on **34-94 positive functions
per class** (DAppSCAN dev), which is why its fit precision is 0.64-1.00 and collapses on every gate.
dfhl_v1 added 196 exploited contracts but only 144 labelled functions and no CL10 class.

`sec-bit/awesome-buggy-erc20-tokens` is a different order of magnitude: **4 418 real mainnet token
addresses across 32 bug types**, 11 of them carrying a CVE, and - the part that matters most here -
`ERC20_token_issue_list.md` **describes each signature in prose and names the function it lives in**.
That is a signature corpus, not just a label list.

    A1  batchTransfer-overflow      CVE-2018-10299  overflow in `uint256 amount = uint256(cnt) * _value`
                                                    passing `require(_value > 0 && balances[...] >= amount)`
    A12 transferProxy-keccak256     CVE-2018-10376  keccak256/ecrecover signature check bypass
    A17 setowner-anyone             CVE-2018-10705  setOwner() callable by anyone
    C1  centralAccount-transfer-anyone CVE-2018-1000203

TWO KINDS OF ENTRY, NEVER MIXED
-------------------------------
The large categories in this dataset are **ERC20 interface non-compliance**, not vulnerabilities:
transfer-no-return (2 515), no-Approval (1 831), no-name (1 329), no-symbol (1 282), no-decimals
(1 023), approve-no-return (768), transferFrom-no-return (753). A token that omits a return value is
not exploitable; it breaks callers that check one. Mapping those to a CL10 class would be wrong, and
they dominate the row count, so a careless join would bury the real signal under 9 500 non-bugs.

`CL10` below is therefore set only where the mechanism is defensible, and `None` means **abstain**:
the row is kept, marked, and excluded from class-level training.

WHAT THIS GIVES AND WHAT IT DOES NOT
------------------------------------
Gives: thousands of address-level labels with a CVE and a named function, for the two classes whose
training sets are smallest (IntegerOU ~1 000 addresses, AccessControl ~200 against DAppSCAN's 94 and
34 functions).

Does not give: a line number, or proof that a given address's source still matches the reported bug.
The label is "this deployed token was reported to carry this bug type". Verification that the fetched
source exhibits the signature is a separate step (`verify_signature.py`), and until it runs these are
**reported**, not confirmed - weaker than dfhl_v1's on-chain exploits, stronger than an auditor's note
because the bug type is mechanical and the CVE is public.
"""
import os
import re
import csv
import json
import argparse
import collections

# bug type -> (CL10 class or None to abstain, the function the signature lives in, why)
# None = abstain: kept and marked, never used as a class label.
MAP = {
    # --- integer overflow / underflow, mechanical and exploitable
    'batchTransfer-overflow':                       ('IntegerOU', 'batchTransfer', 'cnt * _value overflows the balance check'),
    'totalsupply-overflow':                         ('IntegerOU', None, 'totalSupply overflows on mint/allocate'),
    'verify-invalid-by-overflow':                   ('IntegerOU', None, 'overflow defeats a require bound'),
    'owner-control-sell-price-for-overflow':        ('IntegerOU', None, 'sellPrice overflow shrinks the ether owed'),
    'owner-overweight-token-by-overflow':           ('IntegerOU', None, 'underflow on transfer inflates owner balance'),
    'owner-decrease-balance-by-mint-by-overflow':   ('IntegerOU', 'mintToken', 'mint overflows a target balance to a small value'),
    'excess-allocation-by-overflow':                ('IntegerOU', None, 'overflow bypasses an allocation bound'),
    'excess-mint-token-by-overflow':                ('IntegerOU', None, 'overflow bypasses the max-mint check'),
    'excess-buy-token-by-overflow':                 ('IntegerOU', None, 'overflow bypasses a supply limit'),
    'fake-burn':                                    ('IntegerOU', 'burnWithDecimals', 'power overflow burns 0 instead of the intended amount'),
    # --- missing or inverted authorisation
    'verify-reverse-in-transferFrom':               ('AccessControl', 'transferFrom', 'allowance comparison inverted'),
    'transferProxy-keccak256':                      ('AccessControl', 'transferProxy', 'keccak256/ecrecover check bypassable'),
    'approveProxy-keccak256':                       ('AccessControl', 'approveProxy', 'keccak256/ecrecover check bypassable'),
    'setowner-anyone':                              ('AccessControl', 'setOwner', 'owner setter callable by anyone'),
    'allowAnyone':                                  ('AccessControl', None, 'privileged action callable by anyone'),
    'pauseTransfer-anyone':                         ('AccessControl', None, 'pause callable by anyone'),
    'getToken-anyone':                              ('AccessControl', 'getToken', 'token issuance callable by anyone'),
    'centralAccount-transfer-anyone':               ('AccessControl', None, 'onlycentralAccount can move anyone balance'),
    # G22: removed. There is no owner-SelfDestruct section, issues.json entry or csv in
    # sec-bit, and the string 'selfdestruct' appears nowhere in that repo. The key was
    # unverified and failed silently, because the loop iterates the csv files - so it never
    # even raised bug_type_unmapped.
    'constructor-case-insensitive':                 ('AccessControl', None, 'constructor name mismatch leaves it callable'),
    'constructor-mistyping':                        ('AccessControl', None, 'ditto'),
    'constructor-naming-error':                     ('AccessControl', None, 'ditto'),
    # --- untrusted outbound call
    'custom-call-abuse':                            ('CallToUnknown', None, 'arbitrary call with caller-supplied target/data'),
    'custom-fallback-bypass-ds-auth':               ('CallToUnknown', None, 'custom fallback bypasses ds-auth'),
    # G22: NOT Reentrancy. sec-bit's problematic block contains no external call - the bug
    # is that the guard checks allowed[_from][msg.sender] and the update writes
    # allowed[_from][_to], a wrong-variable defect whose consequence is an underflow. The
    # old reason string ('check/call ordering') shows the slug name was read as the
    # checks-effects-interactions pattern. It was the only Reentrancy row in this corpus,
    # so that class was 100% mislabelled here. Abstains: CL10 has no wrong-variable class.
    'check-effect-inconsistency':                   (None, None, 'guard and update touch different allowance entries; no external call, not reentrancy'),
    # --- ERC20 interface non-compliance: NOT a vulnerability. Abstain.
    'transfer-no-return':      (None, 'transfer', 'interface non-compliance, not exploitable'),
    'approve-no-return':       (None, 'approve', 'interface non-compliance'),
    'transferFrom-no-return':  (None, 'transferFrom', 'interface non-compliance'),
    'no-Approval':             (None, None, 'missing Approval event'),
    'no-name':                 (None, None, 'missing name()'),
    'no-symbol':               (None, None, 'missing symbol()'),
    'no-decimals':             (None, None, 'missing decimals()'),
    'approve-with-balance-verify': (None, 'approve', 'non-standard but defensive, not a bug'),
}

CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}')
# G22: A19's heading in sec-bit's file is indented by one space (' ### A19. ...'), which
# '^###?' does not match. That dropped A19 from the parse and let A18's section body run
# on through A19 and A20, so allowAnyone's prose-scraped names picked up 'approve' from
# the wrong bug and its stored text was A19's. Leading whitespace is now allowed.
HEAD_RE = re.compile(r'^[ \t]*###?\s+([A-Z]\d+)\.\s+(\S+)\s*$', re.M)


def parse_issue_list(path):
    """-> {slug: {'code':..., 'cves':[...], 'text':..., 'functions':[...]}} from the prose list."""
    src = open(path, encoding='utf-8', errors='replace').read()
    heads = list(HEAD_RE.finditer(src))
    out = {}
    for i, m in enumerate(heads):
        if i + 1 < len(heads):
            stop = heads[i + 1].start()
        else:
            # G22: bound the last section at the next heading, not EOF, so C1 does not
            # absorb the trailing reference list and inherit four unrelated CVE ids.
            nxt = re.compile(r'^[ \t]*#{1,3}\s', re.M).search(src, m.end())
            stop = nxt.start() if nxt else len(src)
        body = src[m.end():stop]
        out[m.group(2)] = dict(code=m.group(1),
                               cves=sorted(set(CVE_RE.findall(body))),
                               functions=sorted({f for f in re.findall(r'`(\w+)\s*\(\s*\)`', body)}),
                               text=re.sub(r'\s+', ' ', body).strip()[:600])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', default='/home/user/sec-bit/awesome-buggy-erc20-tokens')
    ap.add_argument('--out', required=True)
    a = ap.parse_args()

    issues = parse_issue_list(os.path.join(a.repo, 'ERC20_token_issue_list.md'))
    rows, stat = [], collections.Counter()
    bytype = collections.Counter()
    for p in sorted(os.listdir(os.path.join(a.repo, 'csv'))):
        if not p.endswith('.o.csv'):
            continue
        slug = p[:-len('.o.csv')]
        if slug not in MAP:
            stat['bug_type_unmapped'] += 1
            print('  unmapped bug type, skipped: %s' % slug)
            continue
        cls, fn, why = MAP[slug]
        meta = issues.get(slug, {})
        with open(os.path.join(a.repo, 'csv', p), encoding='utf-8', errors='replace') as fh:
            for r in csv.DictReader(fh):
                addr = (r.get('addr') or '').strip().lower()
                if not re.fullmatch(r'0x[0-9a-f]{40}', addr):
                    stat['bad_addr'] += 1
                    continue
                rows.append(dict(victim=addr, chain='etherscan.io', chainid=1,
                                 bug_type=slug, code=meta.get('code'),
                                 cves=meta.get('cves') or [],
                                 cl10=cls, entry_points=[fn] if fn else
                                 (meta.get('functions') or [])[:3],
                                 why=why, name=(r.get('name') or '').strip() or None))
                bytype[slug] += 1
                stat['rows'] += 1
                stat['class_%s' % (cls or 'ABSTAIN')] += 1
    # one row per (address, bug type); an address can carry several bug types
    json.dump(rows, open(a.out, 'w'), indent=1)
    addrs = {r['victim'] for r in rows}
    vuln = {r['victim'] for r in rows if r['cl10']}
    print('\n%s' % json.dumps(dict(sorted(stat.items())), indent=1))
    print('distinct addresses            : %d' % len(addrs))
    print('distinct addresses with a CL10 class: %d' % len(vuln))
    print('bug types with a CVE          : %d of %d'
          % (sum(1 for s in bytype if (issues.get(s, {}).get('cves'))), len(bytype)))
    print('\ntop bug types kept:')
    for s, n in bytype.most_common(12):
        cls = MAP[s][0] or 'ABSTAIN'
        print('   %-42s %5d  -> %s %s' % (s, n, cls,
              ','.join(issues.get(s, {}).get('cves') or []) or ''))
    json.dump(sorted(vuln), open(a.out.replace('.json', '_vuln_addrs.json'), 'w'), indent=0)
    print('\nwrote %s and %s' % (a.out, a.out.replace('.json', '_vuln_addrs.json')))


if __name__ == '__main__':
    main()
