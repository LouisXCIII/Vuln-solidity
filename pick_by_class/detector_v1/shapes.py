"""Which rule shapes may alert in detector v1, and why every other one is silent.

Selection rule, fixed here and applied by `measure/select_shapes.py` to every shape that the filter handles, on graded alerts that the filter KEEPS
(alert_filter_v1/RESULT_v2_development.jsonl and RESULT_v2_fresh.jsonl; AI grading by Opus and Sonnet, SAFE, UNSURE and disagreement count as wrong):
  a shape alerts only if  (a) at least 98 % of those alerts are right  and  (b) their one-sided 95 % Wilson lower bound is at least 0.90.
(b) is the floor of the draft protocol (at least 25 alerts with no error, or about 1 in 50). (a) keeps out shapes that pull the pooled figure under 98 %.
UnusedReturn passed the same rule per group in a grading of its own (UR_NOTE). The numbers are development figures: the same alerts chose the shapes,
so they are too good (round 10 of the CTU / AC work: a set chosen for a perfect record then gave 96 / 100).

`group` keeps apart what louis has not decided yet, so that either answer only switches a group off or renames it:
  slippage          TOD shapes that are only TOD if slippage counts as TOD (point T1)
  low_level_call    dropped results of .call / .send: UnusedReturn today, UncheckedCall if U1 is accepted
A `transfer` that is declared without a return value never alerts (rule v13 looks for a bool), so that open card changes nothing here unless the answer is VULN.
"""

# pid: (class, group, right, wrong) - right / wrong among graded alerts that the filter keeps
ALERT = {
    'RET_V13_ERC20_BARE': ('UnusedReturn', 'erc20_return', 100, 0),
    'RET_V13_CALL_BARE': ('UnusedReturn', 'low_level_call', 21, 0),
    'RET_V13_SUCCESS_UNUSED': ('UnusedReturn', 'low_level_call', 29, 0),
    'TOD_V15_SWAP_ZERO': ('TOD', 'slippage', 173, 0),
    'TOD_V15_SWAP_ROLE': ('TOD', 'slippage', 80, 1),
    'TIME_V14_RANDOM_PAYOUT': ('Timestamp', 'random_payout', 402, 3),
    'ACC_V15_OPEN_SETTER': ('AccessControl', 'open_setter', 214, 2),
    'ACC_V15_LONE_SETTER': ('AccessControl', 'open_setter', 67, 0),
    'CTU_V14_ARB_CALL': ('CallToUnknown', 'arbitrary_call', 62, 0),
}
UR_NOTE = ('Blind grading on development contracts, PREREG_ur_floor.md: erc20_return 100 of 100, low_level_call 50 of 50 (RESULT_ur_floor_2026-12-24.jsonl). '
           'The groups were judged, not each shape. An alert that exec_check_v1 cannot decide is dropped.')

# graded alerts kept by the filter, right / wrong; the reason is the part of the rule above that fails
SILENT = {
    'RET_V13_ERC20_UNUSED': 'none came up in the blind grading, so it has no figure',
    'ACC_V14_OPEN_MINT': '46 / 1: 97.9 %, under 98 %',
    'ACC_V14_TX_ORIGIN': '74 / 3: 96.1 %, under 98 %',
    'ACC_V14_AUTH_WRITE': '51 / 2: 96.2 %, under 98 %',
    'ACC_V14_SPEND_APPROVAL': '38 / 2: 95.0 %, under 98 %',
    'ACC_V14_BURN_OTHERS': '28 / 2: 93.3 %, under 98 %',
    'ACC_V15_OPEN_SEND': '43 / 3: 93.5 %, under 98 %',
    'ACC_V15_OPEN_APPROVE': '20 / 1: 95.2 %, under 98 %',
    'TOD_V15_LIQ_ZERO': '49 / 4: 92.5 %, under 98 %',
    'TOD_V15_FEE_SWAP': '40 / 2: 95.2 %, under 98 %',
    'TOD_V15_SWAP_QUOTE': '20 / 0: too few, lower bound 0.88',
    'CTU_V14_ARB_DELEGATECALL': '19 / 0: too few, lower bound 0.88',
    'ACC_V16_ETH_OUT': '17 / 0: too few, lower bound 0.86',
    'ACC_V15_CALLBACK_CALLER': '15 / 0: too few, lower bound 0.85',
    'ACC_V15_PULL_FROM': '9 / 0: too few, lower bound 0.77',
    'TOD_V15_HASH_PRIZE': '7 / 0: too few, lower bound 0.72',
    'ACC_V14_SELFDESTRUCT': '3 / 0: too few, lower bound 0.53',
    'TOD_V15_SELLER_PRICE': 'no check; 3 of 5 right without it',
    'ACC_V15_NFT_TAKE': 'the filter keeps none of the graded ones',
    'ACC_V15_CALLBACK_START': 'no check; 19 of 39 right without it',
    'ACC_V15_OPEN_FIXED_MINT': 'no check; 0 of 3 right without it',
    'ACC_V16_*, other than ETH_OUT': 'no check',
    'rules_v14_ctu_ac/ac_v17.py': '61 of 70, failed its own 90 % line; no check',
}
SILENT_CLASSES = {
    'Reentrancy': 'rules v14: 53 of 56, limit shape 19 of 21; the check does not remove the wrong ones (133 of 138 confirmed ones right); v17 has no precision figure',
    'IntegerOU': 'rules v14: 18 of 20; confirmed by running 43 of 50',
    'DoS': 'rules v14: 29 of 34',
    'DoSGas': 'no rule with a figure, and the definition is not decided',
    'UncheckedCall': 'no rule of its own: its candidates are the low_level_call group, listed under UnusedReturn until U1 is decided',
}
