"""ast_resolve_v10.py (RULES_V10) - name resolution for PARSE-ONLY solc ASTs.

Why: 77% of the files behind Reentrancy positives import files that are not on disk, so solc only parses them (stopAfter=parsing). Such an
AST has no referencedDeclaration, no typeDescriptions and stateVariable=False everywhere, so every AST rule that needs "which declaration
does this name mean" (state reads/writes, call targets, internal callees) silently finds nothing.

resolve(ast) annotates a DEEP COPY of a compact (nodeType) AST, in the way a name-based tool would (no type checking):
  - VariableDeclaration directly inside a ContractDefinition -> stateVariable = True;
  - Identifier -> referencedDeclaration by scope: parameters / return parameters / locals of the enclosing function or modifier, then state
    variables, functions, modifiers, events, structs/enums of the contract and its bases declared in the same file (DFS over `is` list),
    then any contract / interface / library name in the file;
  - typeDescriptions.typeString for Identifiers that resolve to a variable, built from its typeName (address, uintN, mapping(...), T[],
    contract X for user-defined names that are not structs/enums of the file);
  - FunctionCall X(arg) where X is a contract/interface name (in the file or unknown CapitalisedName) -> kind = 'typeConversion' and
    typeString 'contract X'.
Already-resolved ASTs (any Identifier with referencedDeclaration) are returned unchanged. Legacy (attributes/children) ASTs are returned
unchanged (solc 0.4.x full compiles carry references already)."""
import copy


def _walk(n, parent=None):
    if isinstance(n, dict):
        yield n, parent
        for k, v in n.items():
            if k in ('typeDescriptions', 'documentation'):
                continue
            if isinstance(v, (dict, list)):
                yield from _walk(v, n)
    elif isinstance(n, list):
        for x in n:
            yield from _walk(x, parent)


def needs_resolution(ast):
    if not isinstance(ast, dict) or 'nodeType' not in ast:
        return False
    for n, _ in _walk(ast):
        if n.get('nodeType') == 'Identifier':
            return not isinstance(n.get('referencedDeclaration'), int)
    return False


def _type_string(tn, structs, enums):
    if not isinstance(tn, dict):
        return ''
    t = tn.get('nodeType')
    if t == 'ElementaryTypeName':
        nm = tn.get('name') or ''
        nm = {'uint': 'uint256', 'int': 'int256'}.get(nm, nm)
        if nm == 'address' and tn.get('stateMutability') == 'payable':
            nm = 'address payable'
        return nm
    if t == 'UserDefinedTypeName':
        nm = (tn.get('pathNode') or {}).get('name') or tn.get('name') or ''
        nm = nm.split('.')[-1]
        if nm in structs:
            return 'struct ' + nm
        if nm in enums:
            return 'enum ' + nm
        return 'contract ' + nm
    if t == 'Mapping':
        return 'mapping(%s => %s)' % (_type_string(tn.get('keyType'), structs, enums), _type_string(tn.get('valueType'), structs, enums))
    if t == 'ArrayTypeName':
        return _type_string(tn.get('baseType'), structs, enums) + '[]'
    if t == 'FunctionTypeName':
        return 'function'
    return ''


def resolve(ast):
    """Return an annotated deep copy (or the input itself when no resolution is needed)."""
    if not needs_resolution(ast):
        return ast
    ast = copy.deepcopy(ast)
    contracts = {}
    structs, enums = set(), set()
    for n, _ in _walk(ast):
        t = n.get('nodeType')
        if t == 'ContractDefinition':
            contracts[n.get('name')] = n
        elif t == 'StructDefinition':
            structs.add(n.get('name'))
        elif t == 'EnumDefinition':
            enums.add(n.get('name'))
    members = {}
    for cname, c in contracts.items():
        m = {}
        for x in c.get('nodes') or []:
            t = x.get('nodeType')
            if t == 'VariableDeclaration':
                x['stateVariable'] = True
                x.setdefault('typeDescriptions', {})['typeString'] = _type_string(x.get('typeName'), structs, enums)
            if t in ('VariableDeclaration', 'FunctionDefinition', 'ModifierDefinition', 'EventDefinition', 'StructDefinition',
                     'EnumDefinition', 'ErrorDefinition') and x.get('name'):
                m.setdefault(x['name'], x)
        members[cname] = m

    def bases(cname, seen=None):
        seen = seen if seen is not None else []
        if cname in seen or cname not in contracts:
            return seen
        seen.append(cname)
        for b in contracts[cname].get('baseContracts') or []:
            bn = b.get('baseName') or {}
            nm = (bn.get('name') or (bn.get('pathNode') or {}).get('name') or '').split('.')[-1]
            bases(nm, seen)
        return seen

    def lookup_member(cname, name):
        for b in bases(cname):
            d = members.get(b, {}).get(name)
            if d is not None:
                return d
        return None

    def annotate_var_use(idn, d):
        idn['referencedDeclaration'] = d.get('id')
        if d.get('nodeType') == 'VariableDeclaration':
            ts = d.get('typeDescriptions', {}).get('typeString') or _type_string(d.get('typeName'), structs, enums)
            idn.setdefault('typeDescriptions', {})['typeString'] = ts
        elif d.get('nodeType') == 'ContractDefinition':
            idn.setdefault('typeDescriptions', {})['typeString'] = 'type(contract %s)' % d.get('name')

    for cname, c in contracts.items():
        for f in c.get('nodes') or []:
            if f.get('nodeType') not in ('FunctionDefinition', 'ModifierDefinition'):
                continue
            scope = {}
            for key in ('parameters', 'returnParameters'):
                for p in ((f.get(key) or {}).get('parameters') or []):
                    if p.get('name'):
                        p.setdefault('typeDescriptions', {})['typeString'] = _type_string(p.get('typeName'), structs, enums)
                        scope[p['name']] = p
            for n, _ in _walk(f.get('body')):
                if n.get('nodeType') == 'VariableDeclaration' and n.get('name'):
                    n.setdefault('typeDescriptions', {})['typeString'] = _type_string(n.get('typeName'), structs, enums)
                    scope.setdefault(n['name'], n)
            for part in (f.get('body'), f.get('modifiers')):
                for n, parent in _walk(part):
                    t = n.get('nodeType')
                    if t == 'Identifier' and not isinstance(n.get('referencedDeclaration'), int):
                        nm = n.get('name')
                        d = scope.get(nm) or lookup_member(cname, nm) or contracts.get(nm)
                        if d is not None:
                            annotate_var_use(n, d)
                    elif t == 'FunctionCall':
                        cal = n.get('expression') or {}
                        args = n.get('arguments') or []
                        if cal.get('nodeType') == 'Identifier' and len(args) == 1:
                            nm = cal.get('name') or ''
                            if (nm in contracts and contracts[nm].get('contractKind') in ('contract', 'interface')) or \
                                    (nm[:1].isupper() and nm not in structs and nm not in enums and nm not in scope
                                     and lookup_member(cname, nm) is None):
                                n['kind'] = 'typeConversion'
                                n.setdefault('typeDescriptions', {})['typeString'] = 'contract ' + nm
                    elif t == 'ModifierInvocation':
                        mn = n.get('modifierName') or {}
                        nm = (mn.get('name') or '').split('.')[-1]
                        d = lookup_member(cname, nm)
                        if d is not None:
                            mn['referencedDeclaration'] = d.get('id')
    return ast
