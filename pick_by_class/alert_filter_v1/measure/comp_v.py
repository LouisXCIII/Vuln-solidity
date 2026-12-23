import re,ur_typed as U
HAVE=U.installed(); U.installed=lambda: HAVE
def versions(s):
    fit=U.candidate_versions({'a':s})
    if not fit:
        z=[tuple(map(int,y)) for x in re.findall(r'\bpragma\s+solidity\s+([^;]+);',U.V12.strip(s)) for y in re.findall(r'(\d+)\.(\d+)\.(\d+)',x)]
        fit=[v for v in sorted(HAVE) if z and v[:2]==max(z)[:2] and v>=max(z)][-1:]
    return fit
