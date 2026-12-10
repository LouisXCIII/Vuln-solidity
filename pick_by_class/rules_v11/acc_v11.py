"""acc_v11.py - candidate AccessControl rules, derived from the DAppSCAN *dev* split only.

Protocol. The 53 DAppSCAN AccessControl positives were split by AUDIT directory with
md5('ac|'+audit) % 5 < 3 -> dev (33 positives, 23 audits), else hold (20 positives, 15 audits). Only the dev half
was read while writing these rules. The hold half, and Salzano's 86 AccessControl positives, were never inspected
and are the test set. The split is by audit, not by file, because files inside one audited DApp are near-duplicates
(HANDOFF.md section 2).

What the dev split showed first, before any rule was written: 23 of the 53 annotated functions ARE access-guarded
(an only*/auth* modifier, an inline msg.sender check, or internal/private visibility). Those are auditors' findings
about how much power the owner holds, not about a missing check - SWC-105 is used for both. A missing-access-control
rule must NOT fire there; doing so would be a false positive by its own definition. So the ceiling for this family of
rules on this labelling is 30/53 = 0.566, not 1.0, and that ceiling is a property of the labels.

These rules therefore target only the 30 genuinely unguarded positives, of which the v10 rules catch 2.
Each rule is deliberately narrow: the measured problem is precision, so recall is bought one shape at a time.
"""
import re

# --- guards -------------------------------------------------------------------------------------------------
# A modifier whose name starts with only/auth/restricted/requires, or names a role or governance check. Matched on
# the DECLARATION only (between 'function' and the opening brace), so a call to onlyOwner() inside the body of some
# other function cannot be mistaken for a guard on this one.
# (2026-12-10, G49) `auth[A-Za-z]\w*` needed two more characters, so `authorized` and `authOnly`
# matched and a BARE `auth` did not - and dapphub's ds-auth, the modifier at the centre of the ATN
# attack in G34, spells it exactly `auth`. Widening it was measured first, because is_guarded is
# shared by acc_v11.fires, acc_v12._recv_writes, _open_init, _ecrecover_zero, _spend_no_allow and
# _named_constructor: over cve_sources, cve_neg_sources, DAppSCAN, Salzano and SmartBugs-curated
# (218k functions) it changes NOT ONE cell of TP or FP for any of those rules. So the gap is real in
# the pattern and empty in these corpora; the one case found is `function init(address to) external
# auth` in the DeFiHackLabs proxy corpus (G48). A parameter happening to be named `auth` would now
# read as a guard, which is the risk this buys; it occurs nowhere in those 218k functions.
GUARD_MOD = re.compile(r'\b(only[A-Z]\w*|auth(?:[A-Za-z]\w*)?|restricted|requiresAuth|onlyRole|'
                       r'governanceOnly|isAuthorized|permissioned)\b')
# An inline check that compares the caller with stored authority, in any of the spellings seen in the corpus.
# (2026-12-10) `isOwner` used to be a bare alternative here, so `require(!isOwner[_owners[i]] && ...)`
# - a test on the ownership flag of a PARAMETER, which says nothing about who is calling - counted as
# a caller check. MultiSigTokenWallet's mistyped `function constructor` contains exactly that line and
# was read as guarded. An ownership test only guards the function when it is about the caller, so
# isOwner must now be indexed or called with msg.sender. `hasRole(` has the same shape
# (`hasRole(role, someParameter)` guards nothing either) and is left as it is for now because no case
# in any corpus here shows it; it is a candidate for the same treatment with evidence.
GUARD_INLINE = re.compile(r'(?:require|revert|if)\s*\([^;{]{0,200}?'
                          r'(?:msg\.sender\s*==|==\s*msg\.sender|hasRole\s*\(|'
                          r'isOwner\s*[\[(]\s*(?:msg\.sender|_msgSender\s*\(\s*\))|'
                          r'_checkOwner|_checkRole|'
                          r'_onlyOwner|onlyOwner\s*\(|owner\s*\(\s*\)\s*==|_msgSender\s*\(\s*\)\s*==)')
VIS_CLOSED = re.compile(r'\b(internal|private)\b')
VIS_OPEN = re.compile(r'\b(public|external)\b')


def split_decl(body):
    """-> (declaration, rest). The declaration is everything up to the first '{', i.e. signature + modifiers."""
    i = body.find('{')
    return (body, '') if i < 0 else (body[:i], body[i:])


def params_of(decl):
    """-> [(type, name)] of the declared parameters, best effort on text.

    The close paren is the one that MATCHES the opening one, not the last in the declaration.
    rfind(')') used to run past the parameter list into `returns (...)`, with two consequences:
    the last real parameter was swallowed into a group that parsed as (its type, a return name),
    so `function f(uint v, address to) returns (bool)` lost `to` entirely, and every declaration
    with a returns clause produced one junk pair. Found while writing the getToken rule, where
    `function getToken(uint256 _value) returns (bool success)` parsed as [('uint256','success')]
    and the rule could not see its only parameter. The direction of the defect is recall, not
    precision - a name that does not exist matches nothing - but it is a defect in shared code.
    """
    i = decl.find('(')
    if i < 0:
        return []
    d, j = 0, i
    while j < len(decl):
        if decl[j] == '(':
            d += 1
        elif decl[j] == ')':
            d -= 1
            if d == 0:
                break
        j += 1
    if j >= len(decl) or j <= i:
        return []
    out = []
    depth = 0
    cur = ''
    for ch in decl[i + 1:j] + ',':
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ',' and depth == 0:
            toks = cur.replace('\n', ' ').split()
            if len(toks) >= 2:
                out.append((toks[0], toks[-1]))
            cur = ''
        else:
            cur += ch
    return out


def is_guarded(body, default_public=False):
    """-> True if the function cannot be reached by an arbitrary caller, or checks who the caller is.

    default_public. Omitting the visibility keyword is a COMPILE ERROR from solc 0.5.0 on, so a
    function body that really compiled and carries no `public`/`external` must be pre-0.5 source,
    where the default visibility is public. Reading it as internal therefore mislabels 0.4-era code
    as unreachable - and the sec-bit, Salzano and SmartBugs corpora are almost entirely 0.4. It was
    measured: of the 20 transferProxy/approveProxy bodies in the CVE-listed contracts, 8 declare no
    visibility at all, and ACC_V12_ECRECOVER_ZERO abstained on every one of them for that reason.
    The flag stays False by default so the rules measured before this was found keep their behaviour
    until they are re-measured one at a time; a rule written for 0.4 code passes True.
    """
    decl, rest = split_decl(body)
    if VIS_CLOSED.search(decl):
        return True
    if not VIS_OPEN.search(decl) and not default_public:
        return True                      # default visibility in modern solc = internal
    return bool(GUARD_MOD.search(decl) or GUARD_INLINE.search(rest))


# --- rules --------------------------------------------------------------------------------------------------
TX_ORIGIN = re.compile(r'\btx\s*\.\s*origin\b')
ASM_SSTORE = re.compile(r'\bassembly\b[^{]*\{(.*?)\}', re.S)
SSTORE_CALL = re.compile(r'\bsstore\s*\(\s*([A-Za-z_]\w*)')
PAY_TO_SENDER = re.compile(r'(?:'
                           r'msg\s*\.\s*sender\s*\.\s*(?:transfer|send)\s*\(\s*([^;)]*)\)'          # native
                           r'|msg\s*\.\s*sender\s*\.\s*call\s*\{\s*value\s*:\s*([^}]*)\}'           # 0.6+ call
                           r'|\.\s*(?:safeTransfer|transfer)\s*\(\s*msg\s*\.\s*sender\s*,\s*([^;)]*)\)'  # token
                           r')')
BAL_CHECK = re.compile(r'(?:require|revert|if)\s*\([^;{]{0,250}?'
                       r'(?:\[\s*msg\s*\.\s*sender\s*\]|balanceOf\s*\(\s*msg\s*\.\s*sender\s*\))')
ADDR_PARAM_WRITE = re.compile(r'\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]\s*(?:\[[^\]]*\]\s*)*'
                              r'(?:=(?!=)|\+=|-=)')


def fires(body):
    """-> set of pattern ids that fire on this function body. Comments must already be blanked."""
    out = set()
    decl, rest = split_decl(body)
    guarded = is_guarded(body)
    pars = params_of(decl)
    pnames = {n for _t, n in pars}
    addr_pars = {n for t, n in pars if t.startswith('address')}

    # ACC_V11_TXORIGIN - tx.origin anywhere in a reachable function (SWC-115). Anchoring only: 2 of the 5 dev cases
    # are a deliberate, commented use, so this marks a region for the model and is not a verdict.
    if TX_ORIGIN.search(body) and not VIS_CLOSED.search(decl):
        out.add('ACC_V11_TXORIGIN')

    # ACC_V11_SSTORE_PARAM - assembly sstore whose SLOT comes from a parameter (SWC-124). RocketPool setUint/setInt
    # are exactly this: `function setUint(bytes32 _key, uint _value) ... { assembly { sstore(_key, _value) } }`.
    # Kept even when guarded: an arbitrary-slot write is the finding whoever may call it.
    for blk in ASM_SSTORE.findall(body):
        for slot in SSTORE_CALL.findall(blk):
            if slot in pnames:
                out.add('ACC_V11_SSTORE_PARAM')

    if not guarded:
        # ACC_V11_WITHDRAW_CALLER - unguarded public function pays the caller an amount taken from calldata, with no
        # check of that caller's own balance (SWC-105 proper). apeWithdrawSimpleToken is the dev case.
        for mt in PAY_TO_SENDER.finditer(body):
            amt = next((g for g in mt.groups() if g), '') or ''
            if any(re.search(r'\b%s\b' % re.escape(p), amt) for p in pnames) and not BAL_CHECK.search(body):
                out.add('ACC_V11_WITHDRAW_CALLER')

        # ACC_V11_ACCT_WRITE - unguarded public function writes an accounting mapping at a key that is an ADDRESS
        # PARAMETER rather than msg.sender, so a caller can credit somebody else (updateReward is the dev case).
        # Self-enrolment (`x[msg.sender] = ...`) is excluded by construction, which is the AChecker exclusion too.
        for var, key in ADDR_PARAM_WRITE.findall(body):
            if key in addr_pars:
                out.add('ACC_V11_ACCT_WRITE')
    return out


# --- privileged-operation family -----------------------------------------------------------------------------
# Measured, not assumed: on Salzano the v10 AccessControl family scores L1 0.582 on functions that ARE guarded and
# 0.355 on unguarded ones, so it is a privileged-OPERATION detector, not a missing-guard detector. On DAppSCAN it
# scores 0.087 / 0.067 - near zero on both - so what fails on modern code is the VOCABULARY of privileged
# operations, not the guard logic. These three rules carry the modern vocabulary. They fire whether or not a guard
# is present, because that is what the SWC-105 labels describe in both corpora.
OUTFLOW = re.compile(r'(?:'
                     r'\.\s*(?:transfer|safeTransfer|uniTransfer|transferFrom|safeTransferFrom|sendValue)\s*\('
                     r'|\b[A-Za-z_]\w*\s*\.\s*(?:transfer|send)\s*\(\s*(?:address\s*\(\s*this\s*\)\s*\.\s*balance|'
                     r'[A-Za-z_]\w*)\s*\)'
                     r'|\.\s*call\s*\{\s*value\s*:'
                     r'|\bselfdestruct\s*\(|\bsuicide\s*\('
                     r')')
THIS_BAL = re.compile(r'address\s*\(\s*this\s*\)\s*\.\s*balance|\bbalanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)')
# (2026-12-08) A bug of mine, found by reading 7 of this rule's false positives: OUTFLOW listed transferFrom and
# safeTransferFrom with no test of DIRECTION, but `token.transferFrom(X, address(this), amt)` moves money IN, not
# out. Three of the seven FPs read were exactly that (SmoothyMasterV1.deposit, Bollystake.distributeRewards,
# Moloch.submitProposal - a tribute paid INTO the contract). Measured in the correct unit, functions that lose
# their only anchor of the class: excluding inflows removes 143 FP functions and costs 0 TP functions.
INFLOW = re.compile(r'\.\s*(?:safeTransferFrom|transferFrom)\s*\(\s*[^,;()]{0,60}(?:\([^()]*\))?\s*,'
                    r'\s*address\s*\(\s*this\s*\)\s*,')
MINTY = re.compile(r'\b_?mint\s*\(|\b_totalSupply\s*\+=|\btotalSupply\s*\+=|\b_mint\b')
AUTH_NAME = re.compile(r'\b\w*(?:approved|whitelist|allowlist|allowed|blacklist|role|admin|owner|operator|'
                       r'validator|guardian|minter|pauser|authorized|governor|controller|manager|trusted)\w*\b', re.I)
STATE_WRITE = re.compile(r'\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:=(?!=)|\+=|-=)')
UPGRADEY = re.compile(r'\b(?:upgradeTo|_setImplementation|_authorizeUpgrade|setImplementation|'
                      r'_upgradeTo|delegatecall)\s*\(|\b_pause\s*\(|\b_unpause\s*\(')


def fires_priv(body):
    """-> privileged-operation pattern ids. Separate entry point so the two families can be measured apart."""
    out = set()
    decl, rest = split_decl(body)
    if VIS_CLOSED.search(decl) or not VIS_OPEN.search(decl):
        return out                       # only reachable functions can be a privilege the caller exercises

    # ACC_V11_PRIV_FUNDS - a reachable function moves the CONTRACT's own holdings out, or destroys the contract.
    # The dev shapes: `owner.transfer(address(this).balance)`, `recipient.transfer(amount)`,
    # `token.transfer(msg.sender, amount)`, `IERC20(x).transfer(_address, _amount)`, `token.uniTransfer(...)`.
    # Inflows are blanked first, so a `transferFrom(X, address(this), amt)` deposit cannot be read as an outflow.
    outward = INFLOW.sub(' .__inflow__( ', rest)
    if OUTFLOW.search(outward):
        # exclude the ordinary ERC-20 body, where the mover is the caller's own balance, not the contract's:
        # `balances[msg.sender] -= v` followed by a transfer is a token implementation, not a privileged withdrawal.
        own_accounting = re.search(r'\b(?:_?balances|_balanceOf)\s*\[\s*(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))\s*\]'
                                   r'\s*(?:=(?!=)|-=)', outward)
        if not own_accounting:
            out.add('ACC_V11_PRIV_FUNDS')
            if THIS_BAL.search(outward):
                out.add('ACC_V11_PRIV_SWEEP')      # the amount is the contract's whole balance

    # ACC_V11_PRIV_MINT - supply creation from a reachable function.
    if MINTY.search(rest):
        out.add('ACC_V11_PRIV_MINT')

    # ACC_V11_PRIV_AUTHW - a reachable function writes a state variable whose NAME denotes authority.
    for var in STATE_WRITE.findall(rest):
        if AUTH_NAME.fullmatch(var) or AUTH_NAME.search(var):
            out.add('ACC_V11_PRIV_AUTHW')
            break

    # ACC_V11_PRIV_UPGRADE - proxy/implementation/pause control from a reachable function.
    if UPGRADEY.search(rest):
        out.add('ACC_V11_PRIV_UPGRADE')
    return out


# --- what survived the hold splits --------------------------------------------------------------------------
# Measured on two splits that were never inspected (DAppSCAN hold, 20 positives; Salzano, 86 positives). A rule is
# kept only if it scored TPs outside the dev split, or has near-zero fpr and a lift above 50 on dev.
#   kept   ACC_V11_PRIV_FUNDS    recall dev .424 / hold .500 / salzano .349, lift 10.0 / 10.0 / 10.0
#   kept   ACC_V11_PRIV_SWEEP    recall dev .273 / hold .300 / salzano .070, lift 27.6 / 25.6 / 23.6
#   kept   ACC_V11_TXORIGIN      recall dev .152 / hold .000 / salzano .360, lift 90.0 /    - / 326.3
#   kept   ACC_V11_PRIV_UPGRADE  recall dev .000 / hold .000 / salzano .023, lift    - /    - / 109.9 (9 FP total)
#   kept   ACC_V11_SSTORE_PARAM  recall dev .061 / hold .000 / salzano .000, lift 68.7 (12 FP total) - narrow, SWC-124
#   DROPPED ACC_V11_PRIV_AUTHW    salzano 7 TP / 3887 FP, lift 0.9 - below 1, i.e. worse than chance
#   DROPPED ACC_V11_ACCT_WRITE    salzano 0 TP / 1357 FP - `X[addressParam] = ...` is ordinary Solidity
#   DROPPED ACC_V11_PRIV_MINT     1 / 1 / 0 TP against 97 / 98 / 165 FP
#   DROPPED ACC_V11_WITHDRAW_CALLER 1 / 0 / 0 TP - subsumed by PRIV_FUNDS
# (2026-12-08) ACC_V11_PRIV_UPGRADE REMOVED. Its keep above rested on Salzano alone (2 TP, 9 FP, lift 109.9
# measured standalone over cached spans). The full RULES_V11=1 runs contradict it: pooled over both benchmarks it
# is 1 TP / 104 FP (DAppSCAN 0 TP / 96 FP; Salzano 1 TP / 8 FP) -> recall 0.0072, fpr 0.0017, lift 4.2. Dropping it
# costs at most 1 case in 139 and saves 104 false anchors. See RESULTS_rules_v11_full_2026-12-08.md section 6.
KEEP = {'ACC_V11_PRIV_FUNDS', 'ACC_V11_PRIV_SWEEP', 'ACC_V11_TXORIGIN',
        'ACC_V11_SSTORE_PARAM'}


def fires_kept(body):
    """-> only the rules that survived the hold splits. This is the set to integrate."""
    return (fires(body) | fires_priv(body)) & KEEP


def anchors(body):
    """-> [(pid, rel_line)] for the KEEP rules, rel_line 0-based from the start of `body`.

    Same conditions as fires_kept, but each pid also carries the line of the construct that triggered it, which is
    what an anchor needs. Comments must already be blanked (the caller does that), so offsets and line numbers are
    those of the original source. selftest_v11.py asserts {pid for pid,_ in anchors(b)} == fires_kept(b).
    """
    kept = fires_kept(body)
    if not kept:
        return []
    decl, rest = split_decl(body)
    off = len(decl)

    def ln(pos):
        return body.count('\n', 0, pos)

    out = []
    if 'ACC_V11_TXORIGIN' in kept:
        m = TX_ORIGIN.search(body)
        out.append(('ACC_V11_TXORIGIN', ln(m.start()) if m else 0))
    if 'ACC_V11_SSTORE_PARAM' in kept:
        pnames = {n for _t, n in params_of(decl)}
        pos = 0
        for mb in ASM_SSTORE.finditer(body):
            for ms in SSTORE_CALL.finditer(mb.group(1)):
                if ms.group(1) in pnames:
                    pos = mb.start(1) + ms.start()
                    break
            if pos:
                break
        out.append(('ACC_V11_SSTORE_PARAM', ln(pos)))
    if 'ACC_V11_PRIV_FUNDS' in kept:
        m = OUTFLOW.search(rest)
        out.append(('ACC_V11_PRIV_FUNDS', ln(off + m.start()) if m else 0))
    if 'ACC_V11_PRIV_SWEEP' in kept:
        m = THIS_BAL.search(rest)
        out.append(('ACC_V11_PRIV_SWEEP', ln(off + m.start()) if m else 0))
    if 'ACC_V11_PRIV_UPGRADE' in kept:
        m = UPGRADEY.search(rest)
        out.append(('ACC_V11_PRIV_UPGRADE', ln(off + m.start()) if m else 0))
    return out
