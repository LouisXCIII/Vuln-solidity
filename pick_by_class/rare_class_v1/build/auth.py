import re
def authority(src):
    """why the contract is worth abusing: users approve it, it keeps tokens or ether of others, or it has storage behind a delegatecall"""
    s=re.sub(r'//[^\n]*|/\*[\s\S]*?\*/','',src); a=[]
    if re.search(r'[tT]ransferFrom\s*\(\s*(?:[\w.\[\]()]+\s*,\s*)?(?:msg\.sender|_msgSender\(\)|from|_from|user|sender)\s*,',s) : a.append('APPROVALS')
    if re.search(r'mapping\s*\([^;]*\)\s*(?:public|private|internal)?\s*\w*(?:balance|deposit|stake|share|credit)\w*\s*;',s,re.I): a.append('DEPOSITS')
    return a
