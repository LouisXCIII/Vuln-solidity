"""alert_filter.py - second step after the static rules: keep an alert only if running the code shows the consequence it claims.

No language model takes part. `keep(alert, art, source)` returns (True / False, reason). Off by default: nothing in the repository imports it.
  AccessControl, CallToUnknown  exec_confirm.py of rules_v14_ctu_ac (PR 24), unchanged: a stranger calls, the claimed effect is looked for
  Timestamp                     flow_exec.time_changes_outcome
  TOD                           flow_exec.bad_price_accepted, or copy_gets_prize for HASH_PRIZE; a role holder may call in SWAP_ROLE
Every other shape or class has no check that helped on development data and is dropped (reason 'no check').
"""
import os

import flow_exec

AC_CHECKED = {'ACC_V14_AUTH_WRITE', 'ACC_V14_SELFDESTRUCT', 'ACC_V14_BURN_OTHERS', 'ACC_V14_OPEN_MINT', 'ACC_V14_SPEND_APPROVAL', 'ACC_V14_TX_ORIGIN', 'CTU_V14_ARB_CALL',
              'CTU_V14_ARB_DELEGATECALL', 'ACC_V15_OPEN_SETTER', 'ACC_V15_LONE_SETTER', 'ACC_V15_OPEN_APPROVE', 'ACC_V15_OPEN_SEND'}
FLOW = {'TIME_V14_RANDOM_PAYOUT': 'Timestamp', 'SWAP_ZERO': 'TOD', 'SWAP_ROLE': 'TOD', 'FEE_SWAP': 'TOD', 'LIQ_ZERO': 'TOD', 'SWAP_QUOTE': 'TOD', 'HASH_PRIZE': 'HASH_PRIZE'}
RUNS = 800


def enabled():
    return os.environ.get('ALERT_FILTER_V1', '0') == '1'


def shape(pid):
    return next((k for k in FLOW if pid.endswith(k)), pid)


def keep(pid, function, art=None, source=None, contract=None):
    """art: flow_exec's compiled contract (Timestamp, TOD); source and contract: for exec_confirm (AccessControl, CallToUnknown)."""
    pid = shape(pid)
    if pid in AC_CHECKED:
        import exec_confirm                                                  # needs rules_v14_ctu_ac (PR 24) on the path
        verdict, how = exec_confirm.run(source, pid, contract, function)
        return verdict == 'CONFIRMED', '%s %s' % (verdict, how)
    if pid in FLOW:
        if not art: return False, 'does not compile'
        verdict, how = flow_exec.confirm(art, function, FLOW[pid], RUNS, role=pid == 'SWAP_ROLE')
        return verdict == 'SEEN' or (pid == 'SWAP_ROLE' and verdict == 'SEEN_ROLE'), '%s %s' % (verdict, how)
    return False, 'no check'
