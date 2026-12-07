"""R2 proposal: one authoritative mapping to the 10 v9 classes (D246). Labeller and eval MUST both import this.
None = no class (tag / unlabelled, never a negative because of it)."""
CL10 = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
# slicer anchor_vuln_type -> class
ANCHOR = {'IntegerUO': 'IntegerOU', 'DenialOfService': 'DoS', 'Reentrancy': 'Reentrancy', 'CallToUnknown': 'CallToUnknown',
          'GasException': 'DoSGas', 'MishandledException': 'UncheckedCall', 'TransactionOrderDependence': 'TOD', 'Timestamp': 'Timestamp',
          'UnusedReturn': 'UnusedReturn', 'WeakAccessMod': 'AccessControl',
          'BadRandomness': 'Timestamp_if_time_source_else_None',   # resolve per slice: now/block.timestamp in anchor stmt -> Timestamp
          'ExternalBug': None, 'FunctionEntry': None}               # FunctionEntry: carrier row for function-level labels only
# canon ctype -> class. Currently-tag ctypes that the class semantics (BCCC folder / lab definitions) already include:
CTYPE = {c: c for c in CL10}
CTYPE.update({'TxOrigin': 'AccessControl', 'Selfdestruct': 'AccessControl', 'WrongConstructor': 'AccessControl', 'ProxyInitializer': 'AccessControl',
              'EtherLeak': 'AccessControl', 'DefaultVisibility': 'AccessControl', 'ArbitraryWrite': 'AccessControl',
              'Delegatecall': 'CallToUnknown', 'UncheckedSend': 'UncheckedCall', 'UnsafeERC20': 'UnusedReturn', 'Typecast': 'IntegerOU',
              'Randomness': None, 'Slippage': 'tod_slippage', 'ExternalBug': None})   # D266
# raw labels whose regex mapping is wrong or ambiguous (override)
RAW_OVERRIDE = {('cgt', 'Improper use of assert'): None, ('cgt', 'Improper use of require'): None, ('cgt', 'Improper use of revert'): None,
                ('huanggai', 'DosByComplexFallback'): 'DoSGas', ('huanggai_train_v1', 'DosByComplexFallback'): 'DoSGas',
                ('cgt', 'tx_result'): 'AMBIGUOUS_review', ('cgt', 'numberdependency'): 'Timestamp_weak', ('cgt', 'Blk_State_Dep'): 'Timestamp_weak'}
# contest titles (rules_v2 candidate -> class); differs from weakboost ingest on Slippage and contest UncheckedCall
CONTEST = {'DoSRevert': 'DoS', 'DoSUnboundedLoop': 'DoSGas', 'UnsafeERC20': 'UnusedReturn', 'UncheckedCall': 'UncheckedCall_if_lowlevel_else_UnusedReturn',
           'FrontRunning': 'TOD', 'MissingSlippageDeadline': 'tod_slippage',  # D266
           'IntegerOverflow': 'IntegerOU', 'UnsafeCast': 'IntegerOU',
           'BlockTimestampRandomness': 'Timestamp', 'AccessControl': 'AccessControl', 'ProxyInitializer': 'AccessControl', 'ArbitraryCall': 'CallToUnknown',
           'Reentrancy': 'Reentrancy', 'EthHandling': None, 'PrecisionLoss': None, 'DecimalsMismatch': None, 'ShareInflation': None,
           'OracleStaleness': None, 'OracleManipulation': None, 'SignatureReplay': None}
SWC = {'101': 'IntegerOU', '104': 'UncheckedCall_or_UnusedReturn(by call kind)', '105': 'AccessControl', '106': 'AccessControl', '107': 'Reentrancy',
       '112': 'CallToUnknown', '113': 'DoS', '114': 'TOD', '115': 'AccessControl', '116': 'Timestamp', '118': 'AccessControl', '120': None, '128': 'DoSGas', '126': 'DoSGas'}
BCCC_FOLDER = {'IntegerUO': 'IntegerOU', 'DenialOfService': 'DoS', 'Reentrancy': 'Reentrancy', 'CallToUnknown': 'CallToUnknown', 'GasException': 'DoSGas',
               'MishandledException': 'UncheckedCall', 'TransactionOrderDependence': 'TOD', 'Timestamp': 'Timestamp', 'UnusedReturn': 'UnusedReturn',
               'WeakAccessMod': 'AccessControl', 'ExternalBug': None, 'NonVulnerable': 'NEG_CANDIDATE_ONLY'}
SLITHER = {'reentrancy-eth': 'Reentrancy', 'reentrancy-no-eth': 'Reentrancy(low)', 'unchecked-lowlevel': 'UncheckedCall', 'unchecked-send': 'UncheckedCall',
           'unused-return': 'UnusedReturn', 'unchecked-transfer': 'UnusedReturn', 'tx-origin': 'AccessControl', 'suicidal': 'AccessControl',
           'arbitrary-send': 'AccessControl', 'controlled-delegatecall': 'AccessControl(or CallToUnknown)', 'unprotected-upgrade': 'AccessControl',
           'backdoor': 'AccessControl', 'msg-value-loop': 'DoSGas', 'delegatecall-loop': 'DoSGas', 'safe': None}
# sealed sets: eval mapping must equal train mapping
SEALED_V2 = {'WeakAccessMod': 'AccessControl', 'MishandledException': 'UncheckedCall', 'IntegerUO': 'IntegerOU', 'Reentrancy': 'Reentrancy',
             'Timestamp': 'Timestamp', 'TransactionOrderDependence': 'TOD', 'DenialOfService': 'DoS', 'BadRandomness': None}
SEALED_CONTEST_V1 = 'map v2_cand through CONTEST (not v2_labels): UncheckedCallToken and DenialOfService are merged classes there'
TIER_TO_COLUMN = {'gold': 'human(eval)', 'judge': 'human(eval)', 'auditor': 'human(eval)', 'dataset_author_manual': 'human(train only)',
                  'textbook': 'human(train only)', 'judge_qa': 'human(w0.5, train only)', 'dataset_author_rule': 'weak',
                  'clone_detector': 'weak (same origin as bccc_folder)', 'tool': 'weak', 'author_manual_audit_failed': 'weak(w0.1)',
                  'llm_extracted': 'DROP (no LLM labels)', 'injected_synthetic': 'synthetic'}
# D266 (USER): TOD primary = human-verified front-running / transaction-order findings only. Slippage (contest MissingSlippageDeadline,
# canon ctype Slippage) -> separate weak column 'tod_slippage' (low weight, eval_allowed=0). A content/function whose only TOD evidence is
# slippage is NOT a TOD positive and NOT a TOD negative. Sealed contest v1 eval: v2_cand MissingSlippageDeadline rows are not TOD positives
# (and are excluded from TOD negatives), identical to training.
WEAK_COLUMNS = {'tod_slippage': dict(weight=0.2, eval_allowed=0, sources=['contest_findings:MissingSlippageDeadline', 'canon:Slippage'])}
