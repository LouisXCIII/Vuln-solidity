"""alert_filter.py - second step after the static rules: keep an alert only if running the code shows the consequence it claims.

No language model takes part. `keep(alert, art, source)` returns (True / False, reason). Off by default: nothing in the repository imports it.
  AccessControl, CallToUnknown  exec_confirm.py of rules_v14_ctu_ac (PR 24), unchanged: a stranger calls, the claimed effect is looked for;
                                when it does not get there, the checks of flow_exec.py named in FLOW_AC
  Timestamp                     flow_exec.time_changes_outcome
  TOD                           flow_exec.bad_price_accepted, or copy_gets_prize for HASH_PRIZE; a role holder may trigger the trade (the loss comes from others in the same block)
Every other shape or class has no check that helped on development data and is dropped (reason 'no check').
"""
import os

import flow_exec

AC_CHECKED = {'ACC_V14_AUTH_WRITE', 'ACC_V14_SELFDESTRUCT', 'ACC_V14_BURN_OTHERS', 'ACC_V14_OPEN_MINT', 'ACC_V14_SPEND_APPROVAL', 'ACC_V14_TX_ORIGIN', 'CTU_V14_ARB_CALL',
              'CTU_V14_ARB_DELEGATECALL', 'ACC_V15_OPEN_SETTER', 'ACC_V15_LONE_SETTER', 'ACC_V15_OPEN_APPROVE', 'ACC_V15_OPEN_SEND'}
# second chance when exec_confirm does not get there (added after the first measurement)
FLOW_AC = {'ACC_V14_AUTH_WRITE': 'auth_write', 'ACC_V14_SPEND_APPROVAL': 'spend_approval', 'ACC_V15_PULL_FROM': 'spend_approval', 'ACC_V15_OPEN_SETTER': 'setter', 'ACC_V15_LONE_SETTER': 'setter',
           'ACC_V15_OPEN_APPROVE': 'approve', 'ACC_V15_OPEN_SEND': 'send', 'ACC_V16_ETH_OUT': 'eth_out', 'ACC_V15_CALLBACK_CALLER': 'callback', 'CTU_V14_ARB_CALL': 'arb_call',
           'CTU_V14_ARB_DELEGATECALL': 'arb_delegate', 'ACC_V14_OPEN_MINT': 'mint', 'ACC_V14_BURN_OTHERS': 'burn', 'ACC_V15_NFT_TAKE': 'auth_write', 'ACC_V14_TX_ORIGIN': 'relayed'}
FLOW = {'TIME_V14_RANDOM_PAYOUT': 'Timestamp', 'SWAP_ZERO': 'TOD', 'SWAP_ROLE': 'TOD', 'FEE_SWAP': 'TOD', 'LIQ_ZERO': 'TOD', 'SWAP_QUOTE': 'TOD', 'HASH_PRIZE': 'HASH_PRIZE'}
RUNS = 1600


def enabled():
    return os.environ.get('ALERT_FILTER_V1', '0') == '1'


def shape(pid):
    return next((k for k in FLOW if pid.endswith(k)), pid)


def keep(pid, function, art=None, source=None, contract=None):
    """art: flow_exec's compiled contract, with art['venues'] = flow_exec.venues(...) for TOD; source and contract: for exec_confirm (AccessControl, CallToUnknown)."""
    pid = shape(pid)
    if pid in FLOW:
        if not art: return False, 'does not compile'
        verdict, how = flow_exec.confirm(art, function, FLOW[pid], RUNS, role=FLOW[pid] == 'TOD')
        return verdict in ('SEEN', 'SEEN_ROLE'), '%s %s' % (verdict, how)
    why = 'no check'
    if pid in AC_CHECKED and source:
        import exec_confirm                                                  # needs rules_v14_ctu_ac (PR 24) on the path
        try: verdict, how = exec_confirm.run(source, pid, contract, function)
        except Exception as e: verdict, how = 'ERROR', repr(e)[:80]
        why = '%s %s' % (verdict, how)
        if verdict == 'CONFIRMED': return True, why
    if pid in FLOW_AC and art:
        verdict, how = flow_exec.confirm(art, function, FLOW_AC[pid], RUNS)
        return verdict == 'SEEN', 'second check %s %s' % (verdict, how)
    return False, why
