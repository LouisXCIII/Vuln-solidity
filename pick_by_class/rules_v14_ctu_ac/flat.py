"""flat.py (2026-12-22) - make a published source file compile alone.

Many files of smart-contract-sanctuary are several files joined together that kept their import lines, or that put a derived contract
before its base. facts.load() refuses them. `flat(source)` drops the imports and the version pragmas, keeps one copy of each contract and
puts bases first. The text of the functions is unchanged; line numbers are not. The caller picks the compiler from the original source.
Same idea as pick_by_class/rules_v14/measure/jobs.py (PR 21).
"""
import re

_MASK = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
_UNIT = re.compile(r'\b(?:abstract\s+contract|contract|interface|library)\s+([A-Za-z_$][\w$]*)\s*(?:is\s+([^{]*))?\{')
_NAME = re.compile(r'([A-Za-z_$][\w$]*)\s*(?:,|$)')


def flat(source):
    masked = _MASK.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), source)
    pragma = re.findall(r'pragma\s+(?:abicoder|experimental)\s+[^;]+;', masked)
    units, free, pos = {}, [], 0
    order = []
    while True:
        m = _UNIT.search(masked, pos)
        if not m:
            free.append((pos, len(source)))
            break
        depth, end = 1, m.end()
        while depth and end < len(masked):
            depth += (masked[end] == '{') - (masked[end] == '}')
            end += 1
        free.append((pos, m.start()))
        heritage = m.group(2) or ''
        while '(' in heritage:
            less = re.sub(r'\([^()]*\)', '', heritage)
            if less == heritage:
                break
            heritage = less
        if m.group(1) not in units:
            order.append(m.group(1))
            units[m.group(1)] = (_NAME.findall(heritage.strip()), source[m.start():end])
        pos = end
    loose = []
    for a, b in free:                                                       # structs, constants and functions outside contracts
        text, mask = source[a:b], masked[a:b]
        for m in reversed(list(re.finditer(r'\b(?:import|pragma)\b[^;]*;', mask))):
            text, mask = text[:m.start()] + text[m.end():], mask[:m.start()] + mask[m.end():]
        if mask.strip() and mask.strip() not in loose:
            loose.append(mask.strip() if '"' not in text and "'" not in text else text.strip())
    out, done = [], set()

    def put(name, above=()):
        if name in done or name not in units or name in above:
            return
        for base in units[name][0]:
            put(base, above + (name,))
        done.add(name)
        out.append(units[name][1])
    for name in order:
        put(name)
    return '\n'.join(pragma[-1:] + loose + out)
