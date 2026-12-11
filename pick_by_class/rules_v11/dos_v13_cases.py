import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); os.environ['RULES_DOS_V13'] = '1'
import dos_v13 as D
C = [('function f() external { require(sale.totalTokensSold == 0 && sale.token.balanceOf(address(this)) == 0, "x"); }', {'DOS_V13_STRICT_BAL_REQ'}),
     ('function f() external { require(address(this).balance == target); }', {'DOS_V13_STRICT_BAL_REQ'}),
     ('function f() external { assert(expected != this.balance); }', {'DOS_V13_STRICT_BAL_REQ'}),
     ('function f() external { if (token.balanceOf(address(this)) == 0) return; x = 1; }', {'DOS_V13_STRICT_BAL_IF'}),
     ('function f() external { require(token.balanceOf(address(this)) >= amt); }', set()),
     ('function f() external { require(token.balanceOf(msg.sender) == 0); }', set()),
     ('function f() external { uint b = address(this).balance; require(b > 0); }', set()),
     ('function f() external { require(x == 1); y = address(this).balance; }', set())]
bad = 0
for b, want in C:
    got = D.fires(b)
    if got != want: bad += 1; print('FAIL', want, got, b[:80])
print('%d/%d' % (len(C) - bad, len(C)))
