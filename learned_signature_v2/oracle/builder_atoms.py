"""The C: atoms of signature_v1/build_signature_rows_v1.py, copied unchanged, on a plain token list (baseline)."""
CALL = {'call', 'send', 'transfer', 'transferfrom', 'delegatecall', 'callcode', 'staticcall'}
WRITE = {'=', '+=', '-=', '*=', '/=', '|=', '&=', '^=', '++', '--'}


def atoms(toks):
    low = [t.lower() for t in toks]
    s = set(low)
    out = set()
    if s & CALL: out.add('C:ext_call')
    if 'delegatecall' in s or 'callcode' in s: out.add('C:delegatecall')
    if 'selfdestruct' in s or 'suicide' in s: out.add('C:selfdestruct')
    if 'value' in s and 'call' in s: out.add('C:value_call')
    if 'timestamp' in s or 'now' in s: out.add('C:timestamp')
    if 'blockhash' in s or ('block' in s and 'number' in s): out.add('C:block_entropy')
    if 'unchecked' in s: out.add('C:unchecked_block')
    if 'require' in s or 'assert' in s: out.add('C:guard_stmt')
    if 'revert' in s or 'throw' in s: out.add('C:revert_stmt')
    if 'msg' in s and 'sender' in s: out.add('C:msg_sender')
    if 'tx' in s and 'origin' in s: out.add('C:tx_origin')
    if 'balance' in s or 'balances' in s: out.add('C:balance_ref')
    if 'owner' in s or 'onlyowner' in s: out.add('C:owner_ref')
    if 'for' in s or 'while' in s: out.add('C:loop')
    if 'push' in s: out.add('C:array_push')
    if 'mapping' in s: out.add('C:mapping_decl')
    if 'payable' in s: out.add('C:payable')
    if 'modifier' in s: out.add('C:modifier_decl')
    if {'+', '-', '*'} & s: out.add('C:arith_op')
    if 'length' in s and ('for' in s or 'while' in s): out.add('C:loop_over_length')
    ci = [k for k, t in enumerate(low) if t in CALL]
    if ci:
        first_call = ci[0]
        if any(t in WRITE for t in low[first_call + 1:]): out.add('C:write_after_extcall')
        li = [k for k, t in enumerate(low) if t in ('for', 'while')]
        if li and any(c > li[0] for c in ci): out.add('C:extcall_in_loop')
        if 'require' not in low[:first_call] and 'assert' not in low[:first_call]: out.add('C:extcall_before_guard')
    return out
