# comments are stripped from the graders' page, so the function to judge and the list of other functions go into the context line (alerts and decoys alike)
import re
def line(code):
    m=re.search(r'// the function to judge \(contract (\w+)\)\s*(?:function\s*(\w*)|(\w+))',code);o=re.search(r'// other public functions of the contract: ([^\n]*)',code)
    return 'judge the function `%s` of contract %s (shown first after the state); public functions of the contract: %s'%(m.group(2) or m.group(3) or 'fallback',m.group(1),o.group(1))
