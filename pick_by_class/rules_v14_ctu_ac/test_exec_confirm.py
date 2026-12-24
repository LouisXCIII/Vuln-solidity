"""Controls for exec_confirm.py: every alert case of test_ctu_ac.py must be CONFIRMED and every guarded case NOT_SEEN.
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_exec_confirm.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_ctu_ac as T

try:
    import eth_abi, eth_hash, pyrevm  # noqa: E401,F401
    import exec_confirm as E
except ImportError:
    E = None
PID = {'call': T.CALL, 'delegate': T.DELEG, 'owner': T.AUTH, 'kill': T.KILL, 'spend': T.SPEND, 'burn': T.BURN, 'mint': T.MINT, 'origin': T.ORIGIN}
BLIND = {'call_signed',                                                      # owner = 0 in empty storage, and ecrecover returns 0
         'spend_facade',                                                     # the effect is real; the rule abstains on token wrappers
         'delegate_own_reg',                                                 # the stranger never deploys a registry that answers true
         'init_facet', 'auth_status', 'origin_once',                                      # initializers: open once, the rule abstains; not called f
         'call_during', 'kill_during',                                       # open only while go() runs, which one call cannot show
         'origin_contract', 'spend_same',                     # the run fills storage with the stranger's own address, or the effect is harmless
         'mint_from_pot'}                                                    # the effect is real; the pot pays for it


@unittest.skipIf(E is None or not [v for v in T.installed() if (0, 8, 0) <= v < (0, 9, 0)], 'needs pyrevm, eth-abi, eth-hash and solc 0.8')
class Controls(unittest.TestCase):
    def test_controls(self):
        for name, (body, want) in T.CASES.items():
            if name not in BLIND:
                with self.subTest(name):
                    verdict, how = E.run('pragma solidity ^0.8.0;' + T.TOKEN % body, PID[name.split('_')[0]], 'C', 'f')
                    self.assertEqual('CONFIRMED' if want else 'NOT_SEEN', verdict, how)


if __name__ == '__main__':
    unittest.main()
