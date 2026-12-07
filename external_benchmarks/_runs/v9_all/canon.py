"""D204 deterministic mapping: raw dataset label -> canonical type (ctype) -> SWC, OWASP-SC-2025, lab old-12 class, taxonomy v3 class.
Rules are ordered regexes on the lower-cased raw label (first match wins). Dataset-specific overrides first (DS_OVERRIDE).
Raw labels that are v2 candidate names (contest/FORGE/evmbench titles via rules_v2) map through V2CAND."""
import re

# ctype: (SWC, OWASP-SC-2025, old12, v3 class)   v3 None = dropped (tag only)
CT = {
    'Reentrancy':            ('SWC-107', 'SC05', 'Reentrancy', 'Reentrancy'),
    'TxOrigin':              ('SWC-115', 'SC01', 'WeakAccessMod', 'TxOriginAuth'),
    'Selfdestruct':          ('SWC-106', 'SC01', 'WeakAccessMod', 'UnprotectedSelfdestruct'),
    'Delegatecall':          ('SWC-112', 'SC01', 'CallToUnknown', 'DelegatecallArbitraryCall'),
    'CallToUnknown':         ('SWC-112', 'SC01', 'CallToUnknown', 'DelegatecallArbitraryCall'),
    'ArbitraryWrite':        ('SWC-124', 'SC01', 'WeakAccessMod', 'AccessControl'),
    'AccessControl':         ('SWC-105', 'SC01', 'WeakAccessMod', 'AccessControl'),
    'WrongConstructor':      ('SWC-118', 'SC01', 'WeakAccessMod', 'AccessControl'),
    'EtherLeak':             ('SWC-105', 'SC01', 'WeakAccessMod', 'AccessControl'),
    'DefaultVisibility':     ('SWC-100', 'SC01', 'WeakAccessMod', 'AccessControl'),
    'ProxyInitializer':      ('SWC-118', 'SC01', 'WeakAccessMod', 'AccessControl'),
    'UncheckedSend':         ('SWC-104', 'SC06', 'MishandledException', 'UncheckedCallToken'),
    'UncheckedCall':         ('SWC-104', 'SC06', 'MishandledException', 'UncheckedCallToken'),
    'UnusedReturn':          ('SWC-104', 'SC06', 'UnusedReturn', 'UncheckedCallToken'),
    'UnsafeERC20':           ('SWC-104', 'SC06', 'UnusedReturn', 'UncheckedCallToken'),
    'IntegerOU':             ('SWC-101', 'SC08', 'IntegerUO', 'IntegerOverflowCast'),
    'Typecast':              ('SWC-101', 'SC08', 'IntegerUO', 'IntegerOverflowCast'),
    'Timestamp':             ('SWC-116', 'SC03', 'Timestamp', 'BlockDataDependence'),
    'Randomness':            ('SWC-120', 'SC09', 'BadRandomness', 'BlockDataDependence'),
    'TOD':                   ('SWC-114', 'SC03', 'TransactionOrderDependence', 'FrontRunning'),
    'DoS':                   ('SWC-113', 'SC10', 'DenialOfService', 'DenialOfService'),
    'DoSGas':                ('SWC-128', 'SC10', 'GasException', 'DenialOfService'),
    'Slippage':              (None, 'SC02', 'TransactionOrderDependence', 'SlippageDeadline'),
    'Oracle':                (None, 'SC02', None, 'PriceOracle'),
    'Precision':             (None, 'SC03', None, 'PrecisionRounding'),
    'EthValue':              ('SWC-134', 'SC03', None, 'EthValueHandling'),
    'Signature':             ('SWC-117/121/122', 'SC01', None, 'SignatureReplay'),
    # dropped (kept as tags)
    'InputValidation':       ('SWC-123', 'SC04', None, None),
    'StrictBalanceEq':       ('SWC-132', 'SC10', None, None),
    'LockedEther':           (None, 'SC03', None, None),
    'Shadowing':             ('SWC-119', None, None, None),
    'UninitStorage':         ('SWC-109', None, None, None),
    'ShortAddress':          (None, None, None, None),
    'Honeypot':              (None, None, None, None),
    'CodeSmell':             (None, None, None, None),
    'ExternalBug':           (None, None, None, None),
    'BusinessLogic':         (None, 'SC03', None, None),
    'HashCollision':         ('SWC-133', None, None, None),
    'PrivateData':           ('SWC-136', None, None, None),
    'Other':                 (None, None, None, None),
    'NonVulnerable':         (None, None, None, 'NEG'),
}
V2CAND = {'Reentrancy': 'Reentrancy', 'AccessControl': 'AccessControl', 'ProxyInitializer': 'ProxyInitializer', 'ArbitraryCall': 'CallToUnknown',
          'UncheckedCall': 'UncheckedCall', 'UnsafeERC20': 'UnsafeERC20', 'IntegerOverflow': 'IntegerOU', 'UnsafeCast': 'Typecast',
          'BlockTimestampRandomness': 'Timestamp', 'FrontRunning': 'TOD', 'MissingSlippageDeadline': 'Slippage', 'OracleStaleness': 'Oracle',
          'OracleManipulation': 'Oracle', 'PrecisionLoss': 'Precision', 'DecimalsMismatch': 'Precision', 'ShareInflation': 'Precision',
          'EthHandling': 'EthValue', 'SignatureReplay': 'Signature', 'DoSUnboundedLoop': 'DoSGas', 'DoSRevert': 'DoS', 'InputValidation': 'InputValidation',
          # v2 final names (v8 fn_labels)
          'UncheckedCallToken': 'UncheckedCall', 'DenialOfService': 'DoS', 'IntegerOverflowCast': 'IntegerOU', 'BlockDataDependence': 'Timestamp',
          'PrecisionRounding': 'Precision', 'PriceOracle': 'Oracle', 'EthValueHandling': 'EthValue', 'SlippageDeadline': 'Slippage', 'none': 'Other'}
SWCMAP = {'100': 'DefaultVisibility', '101': 'IntegerOU', '102': 'CodeSmell', '103': 'CodeSmell', '104': 'UncheckedCall', '105': 'AccessControl',
          '106': 'Selfdestruct', '107': 'Reentrancy', '108': 'CodeSmell', '109': 'UninitStorage', '110': 'InputValidation', '111': 'CodeSmell',
          '112': 'Delegatecall', '113': 'DoS', '114': 'TOD', '115': 'TxOrigin', '116': 'Timestamp', '117': 'Signature', '118': 'WrongConstructor',
          '119': 'Shadowing', '120': 'Randomness', '121': 'Signature', '122': 'Signature', '123': 'InputValidation', '124': 'ArbitraryWrite',
          '125': 'CodeSmell', '126': 'DoSGas', '127': 'ArbitraryWrite', '128': 'DoSGas', '129': 'CodeSmell', '130': 'CodeSmell', '131': 'CodeSmell',
          '132': 'StrictBalanceEq', '133': 'HashCollision', '134': 'EthValue', '135': 'CodeSmell', '136': 'PrivateData'}
CWEMAP = {'CWE-841': 'Reentrancy', 'CWE-1265': 'Reentrancy', 'CWE-190': 'IntegerOU', 'CWE-191': 'IntegerOU', 'CWE-681': 'Typecast', 'CWE-197': 'Typecast',
          'CWE-862': 'AccessControl', 'CWE-863': 'AccessControl', 'CWE-284': 'AccessControl', 'CWE-285': 'AccessControl', 'CWE-269': 'AccessControl',
          'CWE-252': 'UncheckedCall', 'CWE-754': 'UncheckedCall', 'CWE-703': 'UncheckedCall', 'CWE-400': 'DoS', 'CWE-770': 'DoSGas', 'CWE-834': 'DoSGas',
          'CWE-362': 'TOD', 'CWE-330': 'Randomness', 'CWE-338': 'Randomness', 'CWE-347': 'Signature', 'CWE-294': 'Signature', 'CWE-1339': 'Precision',
          'CWE-682': 'Precision', 'CWE-20': 'InputValidation', 'CWE-1284': 'InputValidation', 'CWE-829': 'CallToUnknown'}
RULES = [
    (r'^(nonvulnerable|sach|clean|zeus_safe|\(no vulnerable line\))$', 'NonVulnerable'),
    (r'honeypot', 'Honeypot'), (r'externalbug', 'ExternalBug'), (r'non-public variables', 'CodeSmell'), (r'integer division', 'Precision'),
    (r'unexpectedrevert|unexpected revert', 'DoS'), (r'gasexception|out_of_gas|out.of.gas', 'DoSGas'), (r'high gas consumption', 'CodeSmell'), (r'block number dependency', 'Timestamp'), (r'ether strict equality', 'StrictBalanceEq'),
    (r'tx\.?_?origin|transaction state dep|tx_state_dep|txorigin|phishing-with-tx-origin|authorization-txorigin|^tx_result$', 'TxOrigin'),
    (r'suicid|selfdestruct|self-destruct|kill-anyone|call-after-destruct', 'Selfdestruct'),
    (r'delegatecall', 'Delegatecall'),
    (r'call.?to.?unknown|calltounknown|externally controlled|unsafe-low-level-call|hiding-malicious', 'CallToUnknown'),
    (r'storage overlap|arbitrary', 'ArbitraryWrite'),
    (r'(^|[^a-z])re-?entr|^re$|reentrancy', 'Reentrancy'),
    (r'wrong.?constructor|constructor name', 'WrongConstructor'),
    (r'ether_leaking|leak', 'EtherLeak'),
    (r'implicit visibility|default visib', 'DefaultVisibility'),
    (r'unchecked.?send|failed_send|unchkd_send|gasless', 'UncheckedSend'),
    (r'unused.?return|unusedreturn', 'UnusedReturn'),
    (r'unmatched erc-20|nonstandard token|incorrect.?interface|weth-permit', 'UnsafeERC20'),
    (r'unchecked|unhandled|mishandled|exception|lowlevelcall|failed call|^ux$|return value|unexpectedrevert|improper use of (assert|require|revert)', 'UncheckedCall'),
    (r'typecast|type ?cast|mismatchedtype|unmatched type|truncation|signedness', 'Typecast'),
    (r'overflow|underflow|integer|arithmetic|int_overflow', 'IntegerOU'),
    (r'random|blockhash', 'Randomness'),
    (r'timestamp|time.?manip|timedependency|block info|blk_state|numberdependency|system property|affectedbyminers|time affected|block-timestamp', 'Timestamp'),
    (r'(^|[^a-z])tod($|[^a-z])|transaction.?order|tx_order|front.?run|race|eo (on|off)chain|order dependan', 'TOD'),
    (r'gas.?limit|gasexception|out.?of.?gas|63-64|griefing|unbounded|msgvalue-loop|nest call|invariant in loop|dos-gas', 'DoSGas'),
    (r'dos|denial|complexfallback|non-existent address|unexpected revert', 'DoS'),
    (r'freezing|locked|greedy|forced|pre-sent ether|wasteful', 'LockedEther'),
    (r'strict balance', 'StrictBalanceEq'),
    (r'shadow|hidden built-in|hide state', 'Shadowing'),
    (r'uninitiali[sz]ed (storage|local|state)|uninitialised struct|other-109', 'UninitStorage'),
    (r'short.?address', 'ShortAddress'),
    (r'replay|signature|malleab|ecrecover', 'Signature'),
    (r'hash.?collision', 'HashCollision'),
    (r'precision|integer division|rounding|vault-inflation', 'Precision'),
    (r'private.?data|public data|unencrypted', 'PrivateData'),
    (r'access|weak.?modifier|weak_modifiers|unprotected|onlyowner|authoriz|permission', 'AccessControl'),
    (r'airdrop', 'BusinessLogic'),
    (r'compiler|deprecated|hard code|missing (interrupter|reminder|return)|misleading|unused statement|naming|inheritance order|assembly|too many digits|'
     r'byte\[\]|wrong operator|right-to-left|continue in|change the contract status|any type|non-public|removes dynamic|contract-size|code-size|'
     r'deploy-different|accessing-private|unsupported-opcodes|off-by-one|invariant is not', 'CodeSmell'),
]
_R = [(re.compile(p), c) for p, c in RULES]


def ctype(raw, ds=None):
    r = (raw or '').strip()
    if '|' in r and not r.startswith('SWC-'): r = r.split('|')[0]
    if r in V2CAND: return V2CAND[r]
    for part in r.split('|'):   # multi SWC (dappscan rows): first
        m = re.match(r'^(?:CWE:)?SWC-(\d+)', part)
        if m: return SWCMAP.get(m.group(1), 'Other')
        if part.startswith('CWE:') or part.startswith('CWE-'):
            return CWEMAP.get(part.replace('CWE:', ''), 'Other')
        m = re.search(r'-(1\d\d)$', part)   # cgt SBcurated 'access_control-105'
        if m and m.group(1) in SWCMAP: return SWCMAP[m.group(1)]
    if ds == 'scrubd' and r == 'RE': return 'Reentrancy'
    if ds == 'scrubd' and r == 'UX': return 'UncheckedCall'
    if ds == 'erebus': return 'TOD'
    if ds == 'mnt_messiq_D2':
        return {'BD': 'Timestamp', 'EF': 'LockedEther', 'IO': 'IntegerOU', 'RE': 'Reentrancy', 'SE': 'StrictBalanceEq', 'TO': 'TxOrigin',
                'UD': 'Delegatecall', 'UE': 'UncheckedCall', 'US': 'UncheckedSend'}.get(r, 'Other')
    if ds == 'smartbugs_curated' or ds == 'salzano2025':
        if r == 'other': return 'Other'
    l = r.lower()
    for rx, c in _R:
        if rx.search(l): return c
    return 'Other'


def v3(raw, ds=None):
    return CT[ctype(raw, ds)][3]

# D204 FINAL v3 decision (TAXONOMY_V3_PROPOSAL): candidate v3 class -> final v3 class (None = tag only, not a class)
V3_FINAL = {'Reentrancy': 'Reentrancy', 'AccessControl': 'AccessControl', 'TxOriginAuth': 'AccessControl', 'SignatureReplay': 'AccessControl',
            'UnprotectedSelfdestruct': 'UnprotectedSelfdestruct', 'DelegatecallArbitraryCall': 'DelegatecallArbitraryCall',
            'UncheckedCallToken': 'UncheckedCallToken', 'IntegerOverflowCast': 'IntegerOverflowCast', 'BlockDataDependence': 'BlockDataDependence',
            'FrontRunning': 'FrontRunning', 'DenialOfService': 'DenialOfService', 'PrecisionRounding': 'PrecisionRounding', 'PriceOracle': 'PriceOracle',
            'SlippageDeadline': 'SlippageDeadline', 'EthValueHandling': None, 'NEG': 'NEG', None: None}


def v3_final(raw, ds=None):
    return V3_FINAL.get(CT[ctype(raw, ds)][3])
