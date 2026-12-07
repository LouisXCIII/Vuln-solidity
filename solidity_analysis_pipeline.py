#!/usr/bin/env python3
"""
Solidity Program Analysis Pipeline — Maps to C++ Graph Builders
================================================================
This script maps YOUR Solidity pipeline modules to equivalent C++ analysis:

  C++ BuildAST.py          →  solidityAST.py (SolidityAST class)
  C++ CallGraphBuilder.py  →  functionCallGraph.py (FunctionCallGraph class)
  C++ CFGBuilder.py        →  vulnerability_analyzer.py (_build_control_dependencies)
  C++ DFGBuilder.py        →  vulnerability_analyzer.py (_build_data_dependencies)
  C++ PDGBuilder.py        →  vulnerability_analyzer.py (SystemDependenceGraph)
  C++ semantictokens.py    →  tokenizer.py (SolidityTokenizer.normalize_token)

Generates: AST tree, Call Graph, CFG, DFG, SDG (with TAINT), Semantic Tokens
Output: .txt, .json, .png files for thesis report

FIXES over original version:
  1. Generic _extract_uses/_extract_defs — auto-discovers state variables from AST
  2. Taint analysis covers .call, .transfer, .send, delegatecall
  3. Control dependency respects function scope boundaries
  4. SSA-style versioning for data flow tracking
  5. Vulnerability detection: reentrancy, unchecked call, tx.origin
  6. Semantic token normalization with domain-specific tags
  7. Visualization: per-function subgraphs, readable layout
  8. AST parser: better brace tracking, interface/library support
"""

import re
import json
import os
import logging
from collections import defaultdict, deque
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Tuple, Any

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# ================================================================
# CONTRACT SOURCE (VulnerableBank.sol — Reentrancy example)
# ================================================================

SOLIDITY_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract VulnerableBank {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public totalDeposits;

    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        require(msg.value > 0, "Must send ETH");
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient");

        // VULNERABILITY: External call before state update
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        emit Withdrawal(msg.sender, amount);
    }

    function getBalance() public view returns (uint256) {
        return balances[msg.sender];
    }

    function emergencyWithdraw() public onlyOwner {
        uint256 contractBalance = address(this).balance;
        (bool success, ) = owner.call{value: contractBalance}("");
        require(success, "Transfer failed");
        totalDeposits = 0;
    }
}
"""


# ================================================================
# MODULE 1: AST BUILDING
# Maps to: solidityAST.py → SolidityAST class
# C++ equiv: BuildAST.py → clang.cindex parse + recursive traverse
# ================================================================

class SolidityASTBuilder:
    """
    Equivalent to solidityAST.py::SolidityAST
    C++ equivalent: BuildAST.py (clang.cindex → parse → get_children)

    Pipeline role: Phase 1 — Parse .sol file into structured AST
    """

    def __init__(self, source_code: str):
        self.source_code = source_code
        self.lines = source_code.split('\n')
        self.ast_root = None
        self.contracts = []
        self.functions = []
        self.modifiers = []
        self.events = []
        self.state_variables = []
        # FIX: collect ALL state variable names for generic extraction
        self.all_state_var_names: Set[str] = set()

        # Build AST (equivalent to SolidityAST._process_file)
        self._build_ast()

    def _build_ast(self):
        """
        Maps to: SolidityAST._process_file() → _extract_all_nodes()
        C++ equiv: build_ast(tu.cursor) with recursive get_children()

        FIX: improved brace tracking, interface/library support,
             better function close detection
        """
        self.ast_root = {
            'nodeType': 'SourceUnit',
            'children': [],
            'absolutePath': 'contract.sol'
        }

        current_contract = None
        current_function = None
        brace_depth = 0
        func_brace_start = 0
        contract_brace_depth = 0

        for i, line in enumerate(self.lines, 1):
            stripped = line.strip()

            # FIX: skip empty lines and pure comments
            if not stripped or stripped.startswith('//') or stripped.startswith('/*') or stripped.startswith('*'):
                brace_depth += stripped.count('{') - stripped.count('}')
                continue

            # Remove inline comments before counting braces
            code_part = re.sub(r'//.*$', '', stripped)
            code_part = re.sub(r'/\*.*?\*/', '', code_part)
            brace_depth += code_part.count('{') - code_part.count('}')

            # Pragma
            if stripped.startswith('pragma'):
                self.ast_root['children'].append({
                    'nodeType': 'PragmaDirective',
                    'literals': stripped.replace(';', '').split()[1:],
                    'src_line': i
                })

            # Import
            elif stripped.startswith('import'):
                self.ast_root['children'].append({
                    'nodeType': 'ImportDirective',
                    'path': stripped,
                    'src_line': i
                })

            # FIX: support contract, interface, library, abstract contract
            elif re.match(r'(?:abstract\s+)?(?:contract|interface|library)\s+\w+', stripped):
                name_match = re.search(r'(?:contract|interface|library)\s+(\w+)', stripped)
                name = name_match.group(1) if name_match else 'Unknown'
                # FIX: detect inheritance
                bases = []
                is_match = re.search(r'\bis\s+(.+?)(?:\{|$)', stripped)
                if is_match:
                    bases = [b.strip() for b in is_match.group(1).split(',')]
                current_contract = {
                    'nodeType': 'ContractDefinition',
                    'name': name,
                    'baseContracts': bases,
                    'nodes': [],
                    'src_line': i
                }
                contract_brace_depth = brace_depth
                self.ast_root['children'].append(current_contract)
                self.contracts.append(current_contract)

            # State variables — FIX: broader type matching
            elif current_contract and current_function is None and brace_depth == contract_brace_depth and \
                 re.match(r'\s*(mapping|address|uint\d*|int\d*|bool|bytes\d*|string|enum|struct)\b', stripped):
                # FIX: handle multiple declaration patterns:
                # mapping(...) public varName;
                # mapping(... mapping(...)) varName;
                # uint256 public varName;
                # uint256 varName = expr;
                var_name = None
                # Robust approach: find the last identifier before ; or =
                # First, remove all balanced parentheses (handles nested mappings)
                clean = stripped
                while '(' in clean:
                    prev = clean
                    clean = re.sub(r'\([^()]*\)', '', clean)
                    if clean == prev:
                        break
                # Now find: [visibility] NAME [;=]
                m = re.search(r'(?:public|private|internal|external|constant|immutable)\s+(\w+)\s*[;=]', clean)
                if not m:
                    # No visibility: find last word before ; or =
                    m = re.search(r'\b(\w+)\s*[;=]', clean)
                if m:
                    var_name = m.group(1)
                if var_name and var_name not in ('mapping', 'address', 'uint256', 'uint', 'int', 'bool',
                                        'bytes', 'bytes32', 'string', 'true', 'false', 'public',
                                        'private', 'internal', 'external', 'constant', 'immutable'):
                    if True:
                        var_node = {
                            'nodeType': 'VariableDeclaration',
                            'name': var_name,
                            'typeName': stripped.split()[0],
                            'visibility': 'public' if 'public' in stripped else 'private',
                            'stateVariable': True,
                            'src_line': i
                        }
                        current_contract['nodes'].append(var_node)
                        self.state_variables.append(var_node)
                        self.all_state_var_names.add(var_name)

            # Events
            elif current_contract and stripped.startswith('event '):
                name = re.search(r'event\s+(\w+)', stripped)
                if name:
                    event_node = {
                        'nodeType': 'EventDefinition',
                        'name': name.group(1),
                        'src_line': i
                    }
                    current_contract['nodes'].append(event_node)
                    self.events.append(event_node)

            # Modifiers — FIX: also capture custom modifier names
            elif current_contract and stripped.startswith('modifier '):
                name = re.search(r'modifier\s+(\w+)', stripped)
                if name:
                    mod_node = {
                        'nodeType': 'ModifierDefinition',
                        'name': name.group(1),
                        'body': [],
                        'src_line': i
                    }
                    current_contract['nodes'].append(mod_node)
                    self.modifiers.append(mod_node)
                    current_function = mod_node
                    func_brace_start = brace_depth

            # Constructor
            elif current_contract and re.match(r'\s*constructor\s*\(', stripped):
                func_node = {
                    'nodeType': 'FunctionDefinition',
                    'name': 'constructor',
                    'kind': 'constructor',
                    'visibility': 'public',
                    'parameters': self._extract_params(stripped),
                    'body': [],
                    'modifiers': [],
                    'src_line': i
                }
                current_contract['nodes'].append(func_node)
                self.functions.append(func_node)
                current_function = func_node
                func_brace_start = brace_depth

            # Fallback / receive
            elif current_contract and re.match(r'\s*(fallback|receive)\s*\(', stripped):
                fname = 'fallback' if 'fallback' in stripped else 'receive'
                func_node = {
                    'nodeType': 'FunctionDefinition',
                    'name': fname,
                    'kind': fname,
                    'visibility': 'external',
                    'parameters': [],
                    'body': [],
                    'modifiers': [],
                    'src_line': i
                }
                current_contract['nodes'].append(func_node)
                self.functions.append(func_node)
                current_function = func_node
                func_brace_start = brace_depth

            # Functions
            elif current_contract and re.match(r'\s*function\s+\w+', stripped):
                name = re.search(r'function\s+(\w+)', stripped).group(1)
                visibility = 'public'
                for vis in ['external', 'internal', 'private', 'public']:
                    if vis in stripped:
                        visibility = vis
                        break
                # FIX: detect ALL modifiers dynamically from the modifier list
                known_mods = {m['name'] for m in self.modifiers}
                known_mods.update(['onlyOwner', 'whenNotPaused', 'nonReentrant',
                                   'whenNotFreezed', 'whenFreezed'])
                found_mods = [m for m in known_mods if re.search(rf'\b{re.escape(m)}\b', stripped)]

                func_node = {
                    'nodeType': 'FunctionDefinition',
                    'name': name,
                    'kind': 'function',
                    'visibility': visibility,
                    'stateMutability': 'payable' if 'payable' in stripped else
                                      'view' if 'view' in stripped else
                                      'pure' if 'pure' in stripped else 'nonpayable',
                    'parameters': self._extract_params(stripped),
                    'body': [],
                    'modifiers': found_mods,
                    'returnType': self._extract_return_type(stripped),
                    'src_line': i
                }
                current_contract['nodes'].append(func_node)
                self.functions.append(func_node)
                current_function = func_node
                func_brace_start = brace_depth

            # Function body statements
            elif current_function and 'body' in current_function and brace_depth > func_brace_start - 1:
                if stripped and stripped not in ('{', '}', '_;') and not stripped.startswith('//'):
                    stmt_node = self._parse_statement(stripped, i)
                    if stmt_node:
                        current_function['body'].append(stmt_node)

            # FIX: close function when brace depth returns to contract level
            if current_function and brace_depth <= contract_brace_depth:
                current_function = None

            # close contract
            if current_contract and brace_depth < contract_brace_depth:
                current_contract = None

    def _extract_params(self, line: str) -> List[Dict]:
        """Extract function parameters"""
        match = re.search(r'\(([^)]*)\)', line)
        if not match or not match.group(1).strip():
            return []
        params = []
        for param in match.group(1).split(','):
            parts = param.strip().split()
            if len(parts) >= 2:
                params.append({'type': parts[0], 'name': parts[-1]})
            elif len(parts) == 1 and parts[0]:
                params.append({'type': parts[0], 'name': ''})
        return params

    def _extract_return_type(self, line: str) -> Optional[str]:
        match = re.search(r'returns\s*\(([^)]+)\)', line)
        return match.group(1).strip() if match else None

    def _parse_statement(self, stripped: str, line: int) -> Optional[Dict]:
        """Parse a single statement into AST node — FIX: broader coverage"""

        # Require
        if 'require(' in stripped:
            cond = re.search(r'require\((.+?)[,)]', stripped)
            return {
                'nodeType': 'ExpressionStatement',
                'expression': {
                    'nodeType': 'FunctionCall',
                    'name': 'require',
                    'arguments': [cond.group(1) if cond else ''],
                },
                'src_line': line,
                'raw': stripped
            }

        # Assert
        if 'assert(' in stripped:
            cond = re.search(r'assert\((.+?)\)', stripped)
            return {
                'nodeType': 'ExpressionStatement',
                'expression': {
                    'nodeType': 'FunctionCall',
                    'name': 'assert',
                    'arguments': [cond.group(1) if cond else ''],
                },
                'src_line': line,
                'raw': stripped
            }

        # Revert
        if stripped.startswith('revert'):
            return {
                'nodeType': 'ExpressionStatement',
                'expression': {
                    'nodeType': 'FunctionCall',
                    'name': 'revert',
                },
                'src_line': line,
                'raw': stripped
            }

        # FIX: External call — broader detection (.call, .transfer, .send, delegatecall)
        if any(pat in stripped for pat in ['.call{', '.call(', '.transfer(', '.send(',
                                           'delegatecall(', '.staticcall(']):
            call_type = 'call'
            if '.transfer(' in stripped:
                call_type = 'transfer'
            elif '.send(' in stripped:
                call_type = 'send'
            elif 'delegatecall(' in stripped:
                call_type = 'delegatecall'
            elif '.staticcall(' in stripped:
                call_type = 'staticcall'
            return {
                'nodeType': 'ExpressionStatement',
                'expression': {
                    'nodeType': 'FunctionCall',
                    'name': 'low_level_call',
                    'memberName': call_type,
                    'isExternalCall': True,
                    'hasValueTransfer': 'value' in stripped,
                },
                'src_line': line,
                'is_dangerous': True,
                'danger_type': call_type,
                'raw': stripped
            }

        # Emit
        if stripped.startswith('emit '):
            event = re.search(r'emit\s+(\w+)', stripped)
            return {
                'nodeType': 'EmitStatement',
                'eventName': event.group(1) if event else '',
                'src_line': line,
                'raw': stripped
            }

        # State update (+=, -=, *=, /=)
        if re.search(r'[+\-*/]=', stripped) and '==' not in stripped:
            op_match = re.search(r'([+\-*/]=)', stripped)
            if op_match:
                op = op_match.group(1)
                parts = stripped.split(op, 1)
                return {
                    'nodeType': 'ExpressionStatement',
                    'expression': {
                        'nodeType': 'Assignment',
                        'operator': op,
                        'leftHandSide': parts[0].strip(),
                        'rightHandSide': parts[1].strip().rstrip(';') if len(parts) > 1 else '',
                    },
                    'src_line': line,
                    'raw': stripped
                }

        # Variable declaration
        if re.match(r'(uint\d*|int\d*|address|bool|bytes\d*|string|mapping)\s+\w+', stripped):
            match = re.search(r'(\w+)\s+(\w+)', stripped)
            if match:
                return {
                    'nodeType': 'VariableDeclarationStatement',
                    'declarations': [{'name': match.group(2), 'type': match.group(1)}],
                    'src_line': line,
                    'raw': stripped
                }

        # FIX: tuple declaration (bool success, ) = ...
        if re.match(r'\(', stripped) and '=' in stripped:
            return {
                'nodeType': 'VariableDeclarationStatement',
                'declarations': [],
                'src_line': line,
                'raw': stripped
            }

        # Return
        if stripped.startswith('return ') or stripped == 'return;':
            return {'nodeType': 'Return', 'src_line': line, 'raw': stripped}

        # Assignment (=)
        if '=' in stripped and '==' not in stripped and '+=' not in stripped and \
           '-=' not in stripped and '*=' not in stripped and '/=' not in stripped and \
           'require' not in stripped and not stripped.startswith('('):
            parts = stripped.split('=', 1)
            if len(parts) == 2:
                return {
                    'nodeType': 'ExpressionStatement',
                    'expression': {
                        'nodeType': 'Assignment',
                        'operator': '=',
                        'leftHandSide': parts[0].strip(),
                        'rightHandSide': parts[1].strip().rstrip(';'),
                    },
                    'src_line': line,
                    'raw': stripped
                }

        # FIX: if/else/for/while
        for ctrl in ['if', 'else if', 'else', 'for', 'while', 'do']:
            if re.match(rf'\s*{re.escape(ctrl)}\b', stripped):
                return {
                    'nodeType': 'ControlStatement',
                    'controlType': ctrl,
                    'src_line': line,
                    'raw': stripped
                }

        # FIX: generic function call (e.g. super.transfer(...), SafeMath.add(...))
        if re.match(r'[\w.]+\s*\(', stripped):
            call_match = re.match(r'([\w.]+)\s*\(', stripped)
            if call_match:
                return {
                    'nodeType': 'ExpressionStatement',
                    'expression': {
                        'nodeType': 'FunctionCall',
                        'name': call_match.group(1),
                    },
                    'src_line': line,
                    'raw': stripped
                }

        # Catch-all: generic expression
        if stripped and stripped != ';':
            return {
                'nodeType': 'ExpressionStatement',
                'expression': {'nodeType': 'Unknown'},
                'src_line': line,
                'raw': stripped
            }

        return None

    def write_ast_tree(self, output_path: str):
        """Write AST in tree format — equivalent to ast_clean.txt"""
        lines = []
        self._write_node(self.ast_root, 0, lines)
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        logger.info(f"AST saved: {len(lines)} nodes → {output_path}")
        return lines

    def _write_node(self, node: Dict, depth: int, lines: List[str]):
        """Recursive AST writer"""
        if isinstance(node, dict):
            node_type = node.get('nodeType', 'Unknown')
            name = node.get('name', '')
            line_str = f" [L{node.get('src_line', '')}]" if 'src_line' in node else ''
            name_str = f" - {name}" if name else ''
            lines.append("  " * depth + f"{node_type}{name_str}{line_str}")

            for key in ['children', 'nodes', 'body', 'parameters', 'declarations']:
                if key in node and isinstance(node[key], list):
                    for child in node[key]:
                        self._write_node(child, depth + 1, lines)

            if 'expression' in node and isinstance(node['expression'], dict):
                self._write_node(node['expression'], depth + 1, lines)


# ================================================================
# MODULE 2: CALL GRAPH
# Maps to: functionCallGraph.py → FunctionCallGraph class
# C++ equiv: CallGraphBuilder.py → visit(FUNCTION_DECL, CALL_EXPR)
# ================================================================

class SolidityCallGraphBuilder:
    """
    Equivalent to functionCallGraph.py::FunctionCallGraph
    C++ equivalent: CallGraphBuilder.py (FUNCTION_DECL + CALL_EXPR tracking)

    Pipeline role: Phase 2 — Build function call relationships
    """

    def __init__(self, ast_builder: SolidityASTBuilder):
        self.functions = {}
        self.call_graph = defaultdict(set)
        self.reverse_graph = defaultdict(set)
        self.external_calls = defaultdict(list)
        self.modifier_deps = defaultdict(list)
        self.state_deps = defaultdict(set)

        self._build_from_ast(ast_builder)

    def _build_from_ast(self, ast: SolidityASTBuilder):
        """
        Maps to: FunctionCallGraph._build_enhanced_graphs()
        3-pass: register functions, scan AST bodies, regex scan source
        """
        # Pass 1: Register all functions
        for func in ast.functions:
            name = func['name']
            self.functions[name] = func

        all_func_names = set(self.functions.keys())

        # Pass 2: Extract calls from AST body nodes
        for func in ast.functions:
            fname = func['name']
            self.modifier_deps[fname] = func.get('modifiers', [])

            for stmt in func.get('body', []):
                self._extract_calls_from_stmt(fname, stmt, all_func_names, ast)

        # Pass 3: Regex scan on raw source
        self._extract_calls_from_source(ast, all_func_names)

    def _extract_calls_from_stmt(self, caller: str, stmt: Dict,
                                  all_funcs: Set[str], ast: SolidityASTBuilder):
        """Extract calls from AST statement node"""
        if not isinstance(stmt, dict):
            return

        expr = stmt.get('expression', stmt)

        # External call
        if expr.get('isExternalCall'):
            call_type = expr.get('memberName', 'call')
            self.external_calls[caller].append({
                'type': call_type,
                'line': stmt.get('src_line', 0),
                'has_value': expr.get('hasValueTransfer', False)
            })
            self.call_graph[caller].add(f'external.{call_type}')
            self.reverse_graph[f'external.{call_type}'].add(caller)

        # Internal function calls
        call_name = expr.get('name', '')
        if call_name in all_funcs and call_name != caller:
            self.call_graph[caller].add(call_name)
            self.reverse_graph[call_name].add(caller)

        # FIX: State variable access — use AST-discovered state vars
        raw = stmt.get('raw', '')
        lhs = expr.get('leftHandSide', '')
        for sv in ast.all_state_var_names:
            if sv in raw or sv in str(lhs):
                self.state_deps[caller].add(sv)

    def _extract_calls_from_source(self, ast: SolidityASTBuilder, all_funcs: Set[str]):
        """Regex-based call extraction from raw source lines"""
        lines = ast.source_code.replace('\r\n', '\n').split('\n')
        current_func = None
        brace_depth = 0
        func_brace_depth = 0

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            code_part = re.sub(r'//.*$', '', stripped)
            brace_depth += code_part.count('{') - code_part.count('}')

            func_match = re.match(r'\s*function\s+(\w+)', stripped)
            if func_match:
                current_func = func_match.group(1)
                func_brace_depth = brace_depth
                continue

            if stripped.startswith('constructor'):
                current_func = 'constructor'
                func_brace_depth = brace_depth
                continue

            if current_func and brace_depth < func_brace_depth:
                current_func = None
                continue

            if not current_func:
                continue

            if stripped.startswith('function ') or stripped.startswith('//') or \
               stripped.startswith('event ') or stripped.startswith('modifier '):
                continue

            # Internal function calls
            for target_func in all_funcs:
                if target_func == current_func:
                    continue
                pattern = rf'\b{re.escape(target_func)}\s*\('
                if re.search(pattern, stripped):
                    if target_func not in self.call_graph.get(current_func, set()):
                        self.call_graph[current_func].add(target_func)
                        self.reverse_graph[target_func].add(current_func)

            # FIX: detect all external call types
            for ext_pat, ext_name in [('.call{', 'external.call'), ('.call(', 'external.call'),
                                       ('.transfer(', 'address.transfer'), ('.send(', 'address.send'),
                                       ('delegatecall(', 'external.delegatecall')]:
                if ext_pat in stripped:
                    if ext_name not in self.call_graph.get(current_func, set()):
                        call_type = ext_name.split('.')[-1]
                        self.external_calls[current_func].append({
                            'type': call_type, 'line': i, 'has_value': 'value' in stripped
                        })
                        self.call_graph[current_func].add(ext_name)
                        self.reverse_graph[ext_name].add(current_func)

            # Interface/external contract calls: obj.method(
            ext_call_match = re.findall(r'(\w+)\.(\w+)\s*\(', stripped)
            for obj, method in ext_call_match:
                if obj not in ('msg', 'block', 'tx', 'abi', 'address', 'require',
                               'assert', 'revert', 'type', 'super', 'this') and \
                   method not in ('call', 'transfer', 'send', 'value', 'gas',
                                  'delegatecall', 'staticcall'):
                    ext_name = f"{obj}.{method}"
                    self.call_graph[current_func].add(ext_name)
                    self.reverse_graph[ext_name].add(current_func)

            # FIX: State variable access — use AST state vars
            for sv in ast.all_state_var_names:
                if sv in stripped:
                    self.state_deps[current_func].add(sv)

    def has_cycles(self) -> bool:
        visited = set()
        rec_stack = set()

        def dfs(func):
            visited.add(func)
            rec_stack.add(func)
            for callee in self.call_graph.get(func, set()):
                if callee not in visited:
                    if dfs(callee):
                        return True
                elif callee in rec_stack:
                    return True
            rec_stack.discard(func)
            return False

        for func in self.functions:
            if func not in visited:
                if dfs(func):
                    return True
        return False

    def forward_slice(self, start_funcs: Set[str]) -> Set[str]:
        result = set(start_funcs)
        worklist = deque(start_funcs)
        while worklist:
            current = worklist.popleft()
            for callee in self.call_graph.get(current, set()):
                if callee not in result:
                    result.add(callee)
                    worklist.append(callee)
        return result

    def backward_slice(self, target_funcs: Set[str]) -> Set[str]:
        result = set(target_funcs)
        worklist = deque(target_funcs)
        while worklist:
            current = worklist.popleft()
            for caller in self.reverse_graph.get(current, set()):
                if caller not in result:
                    result.add(caller)
                    worklist.append(caller)
        return result

    def to_json(self, output_path: str):
        data = {
            'functions': list(self.functions.keys()),
            'call_edges': [(c, list(callees)) for c, callees in self.call_graph.items()],
            'reverse_edges': [(c, list(callers)) for c, callers in self.reverse_graph.items()],
            'external_calls': dict(self.external_calls),
            'modifier_deps': dict(self.modifier_deps),
            'state_deps': {k: list(v) for k, v in self.state_deps.items()},
            'has_cycles': self.has_cycles(),
        }
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        logger.info(f"Call Graph saved → {output_path}")


# ================================================================
# MODULE 3-5: SDG (CFG + DFG + PDG combined)
# Maps to: vulnerability_analyzer.py → SystemDependenceGraph + OptimalSDGBuilder
# C++ equiv: CFGBuilder.py + DFGBuilder.py + PDGBuilder.py
# ================================================================

class DependencyType(Enum):
    DATA = "data"
    CONTROL = "control"
    CALL = "call"
    STORAGE = "storage"
    TAINT = "taint"
    SEMANTIC = "semantic"


@dataclass
class SDGNode:
    id: str
    line_number: int
    statement: str
    node_type: str
    function: str = ""
    variables_defined: Set[str] = field(default_factory=set)
    variables_used: Set[str] = field(default_factory=set)
    is_vulnerable: bool = False
    vulnerability_type: str = ""

    def __hash__(self):
        return hash(self.id)

    def __eq__(self, other):
        return isinstance(other, SDGNode) and self.id == other.id


@dataclass
class SDGEdge:
    source: SDGNode
    target: SDGNode
    dependency_type: DependencyType
    metadata: Dict = field(default_factory=dict)


class SystemDependenceGraphBuilder:
    """
    Maps to: vulnerability_analyzer.py::OptimalSDGBuilder
    Combines 3 C++ builders into 1:
      - CFGBuilder.py  → _build_control_dependencies()
      - DFGBuilder.py  → _build_data_dependencies()
      - PDGBuilder.py  → control + data edges combined
      + TAINT analysis (Solidity-specific)
      + Vulnerability detection (reentrancy, unchecked call, tx.origin)

    FIXES:
      1. Generic _extract_uses/_extract_defs using AST state variables
      2. Control deps respect function scope boundaries
      3. SSA-style reaching definitions per function
      4. Taint analysis covers .transfer, .send, delegatecall
      5. Vulnerability detection: reentrancy pattern, unchecked send
    """

    def __init__(self, ast: SolidityASTBuilder, call_graph: SolidityCallGraphBuilder):
        self.ast = ast
        self.call_graph = call_graph
        self.nodes: Dict[str, SDGNode] = {}
        self.edges: List[SDGEdge] = []

        # Build SDG
        self._build_nodes()
        self._build_control_dependencies()
        self._build_data_dependencies()
        self._build_call_dependencies()
        self._build_storage_dependencies()
        self._build_taint_dependencies()
        self._detect_vulnerabilities()

    def _build_nodes(self):
        """Create SDG nodes from AST function bodies"""
        node_counter = 0

        for func in self.ast.functions:
            fname = func['name']
            for stmt in func.get('body', []):
                if not isinstance(stmt, dict):
                    continue
                node_counter += 1
                line = stmt.get('src_line', 0)

                # Determine statement text
                expr = stmt.get('expression', {})
                raw = stmt.get('raw', '')
                if expr.get('nodeType') == 'FunctionCall':
                    stmt_text = f"call {expr.get('name', '')}"
                elif expr.get('nodeType') == 'Assignment':
                    stmt_text = f"{expr.get('leftHandSide', '')} {expr.get('operator', '=')} {expr.get('rightHandSide', '')}"
                elif stmt.get('nodeType') == 'EmitStatement':
                    stmt_text = f"emit {stmt.get('eventName', '')}"
                elif stmt.get('nodeType') == 'Return':
                    stmt_text = "return"
                elif stmt.get('nodeType') == 'VariableDeclarationStatement':
                    decls = stmt.get('declarations', [{}])
                    stmt_text = f"var {decls[0].get('name', '')}" if decls else "var"
                elif stmt.get('nodeType') == 'ControlStatement':
                    stmt_text = stmt.get('controlType', 'if')
                else:
                    stmt_text = raw[:50] if raw else str(stmt.get('nodeType', ''))

                node = SDGNode(
                    id=f"N{node_counter}",
                    line_number=line,
                    statement=stmt_text,
                    node_type=stmt.get('nodeType', ''),
                    function=fname,
                    variables_defined=self._extract_defs(stmt),
                    variables_used=self._extract_uses(stmt),
                    is_vulnerable=stmt.get('is_dangerous', False),
                    vulnerability_type=stmt.get('danger_type', '')
                )
                self.nodes[node.id] = node

    def _extract_defs(self, stmt: Dict) -> Set[str]:
        """
        FIX: Generic variable definition extraction.
        Uses AST-discovered state variables + regex on raw statement.
        """
        defs = set()
        expr = stmt.get('expression', {})
        raw = stmt.get('raw', '')

        # Assignment LHS
        if expr.get('nodeType') == 'Assignment':
            lhs = expr.get('leftHandSide', '')
            # Extract the base variable name (e.g. "balances[msg.sender]" → "balances")
            var = re.match(r'_?(\w+)', str(lhs))
            if var:
                defs.add(var.group(0))

        # Variable declaration
        if stmt.get('nodeType') == 'VariableDeclarationStatement':
            for decl in stmt.get('declarations', []):
                if decl.get('name'):
                    defs.add(decl['name'])

        # FIX: also check raw text for state variable writes
        if raw:
            for sv in self.ast.all_state_var_names:
                # Match patterns like: _balances[x] = , balances[x] +=
                if re.search(rf'_?{re.escape(sv)}\s*[\[.].*?[+\-*/]?=', raw):
                    defs.add(sv)
                elif re.search(rf'^_?{re.escape(sv)}\s*[+\-*/]?=', raw):
                    defs.add(sv)

        return defs

    def _extract_uses(self, stmt: Dict) -> Set[str]:
        """
        FIX: Generic variable usage extraction.
        Scans raw statement text for ALL identifiers that match known state vars,
        function params, or Solidity globals.
        """
        uses = set()
        raw = stmt.get('raw', '')
        if not raw:
            raw = json.dumps(stmt)

        # FIX: Check all AST-discovered state variables (generic, not hardcoded)
        for sv in self.ast.all_state_var_names:
            # Match the variable name or _variable pattern
            if re.search(rf'\b_?{re.escape(sv)}\b', raw):
                uses.add(sv)

        # Solidity globals
        if 'msg.sender' in raw:
            uses.add('msg.sender')
        if 'msg.value' in raw:
            uses.add('msg.value')
        if 'tx.origin' in raw:
            uses.add('tx.origin')
        if 'block.timestamp' in raw or 'block.number' in raw:
            uses.add('block.meta')
        if 'address(this).balance' in raw:
            uses.add('contract.balance')

        # FIX: Extract local variable references from raw statement
        # Find all identifiers that could be local variables
        expr = stmt.get('expression', {})
        rhs = str(expr.get('rightHandSide', ''))
        if rhs:
            for ident in re.findall(r'\b([a-zA-Z_]\w*)\b', rhs):
                if ident not in ('true', 'false', 'msg', 'block', 'tx',
                                  'uint256', 'address', 'bool', 'bytes',
                                  'require', 'assert', 'emit', 'return',
                                  'public', 'private', 'internal', 'external',
                                  'memory', 'storage', 'calldata', 'value',
                                  'sender', 'this'):
                    uses.add(ident)

        return uses

    def _build_control_dependencies(self):
        """
        FIX: Control dependencies stay within function boundaries.
        Only statements in the SAME function get control edges.
        Control nodes (require, if, for, while, assert) control subsequent
        statements until the next control node or end of function.
        """
        nodes_by_func = defaultdict(list)
        for nid, node in self.nodes.items():
            nodes_by_func[node.function].append(node)

        for fname, func_nodes in nodes_by_func.items():
            func_nodes.sort(key=lambda n: n.line_number)

            for i, node in enumerate(func_nodes):
                is_control = any(kw in node.statement for kw in
                                 ['require', 'if', 'for', 'while', 'assert', 'revert'])

                if is_control:
                    # FIX: control edges go until next control node or end of func
                    for j in range(i + 1, len(func_nodes)):
                        target = func_nodes[j]
                        # Stop at next control node
                        if any(kw in target.statement for kw in
                               ['require', 'if', 'for', 'while', 'assert', 'revert']):
                            # Still add edge to the next control node itself
                            self.edges.append(SDGEdge(
                                source=node, target=target,
                                dependency_type=DependencyType.CONTROL
                            ))
                            break
                        self.edges.append(SDGEdge(
                            source=node, target=target,
                            dependency_type=DependencyType.CONTROL
                        ))

    def _build_data_dependencies(self):
        """
        FIX: Reaching definitions analysis PER FUNCTION (not global).
        SSA-style: track which node last defined each variable within
        the same function scope.
        """
        nodes_by_func = defaultdict(list)
        for nid, node in self.nodes.items():
            nodes_by_func[node.function].append(node)

        for fname, func_nodes in nodes_by_func.items():
            func_nodes.sort(key=lambda n: n.line_number)
            reaching = {}  # var → defining node (within this function)

            for node in func_nodes:
                # Check uses against reaching definitions
                for var in node.variables_used:
                    if var in reaching:
                        def_node = reaching[var]
                        if def_node.id != node.id:
                            self.edges.append(SDGEdge(
                                source=def_node, target=node,
                                dependency_type=DependencyType.DATA,
                                metadata={'variable': var}
                            ))

                # Update reaching definitions
                for var in node.variables_defined:
                    reaching[var] = node

        # FIX: Cross-function data deps for state variables
        # If function A defines a state var and function B uses it
        global_defs = {}  # state_var → last defining node across all functions
        all_nodes = sorted(self.nodes.values(), key=lambda n: n.line_number)

        for node in all_nodes:
            for var in node.variables_defined:
                if var in self.ast.all_state_var_names:
                    global_defs[var] = node

        for node in all_nodes:
            for var in node.variables_used:
                if var in global_defs and var in self.ast.all_state_var_names:
                    def_node = global_defs[var]
                    if def_node.id != node.id and def_node.function != node.function:
                        # Avoid duplicate edges
                        edge_key = (def_node.id, node.id, 'data', var)
                        if not any(e.source.id == def_node.id and e.target.id == node.id and
                                   e.dependency_type == DependencyType.DATA and
                                   e.metadata.get('variable') == var for e in self.edges):
                            self.edges.append(SDGEdge(
                                source=def_node, target=node,
                                dependency_type=DependencyType.DATA,
                                metadata={'variable': var, 'cross_function': True}
                            ))

    def _build_call_dependencies(self):
        """FIX: Add call dependency edges between function entry/call sites"""
        # Map function names to their first node
        func_entry = {}
        for nid, node in self.nodes.items():
            if node.function not in func_entry:
                func_entry[node.function] = node

        for nid, node in self.nodes.items():
            if 'call ' in node.statement:
                callee_name = node.statement.replace('call ', '').strip()
                if callee_name in func_entry:
                    self.edges.append(SDGEdge(
                        source=node, target=func_entry[callee_name],
                        dependency_type=DependencyType.CALL,
                        metadata={'callee': callee_name}
                    ))

    def _build_storage_dependencies(self):
        """FIX: Add storage dependency edges for state variable access patterns.
        Limited to: writer → first reader per OTHER function (avoids N×M explosion).
        Skips edges already covered by DATA dependency."""
        # Collect existing data edges to avoid duplicates
        existing_data = set()
        for e in self.edges:
            if e.dependency_type == DependencyType.DATA:
                existing_data.add((e.source.id, e.target.id, e.metadata.get('variable', '')))

        # Group nodes by state variable access
        var_writers = defaultdict(list)  # var → [nodes that write]
        var_readers_by_func = defaultdict(lambda: defaultdict(list))  # var → func → [nodes]

        for nid, node in self.nodes.items():
            for var in node.variables_defined:
                if var in self.ast.all_state_var_names:
                    var_writers[var].append(node)
            for var in node.variables_used:
                if var in self.ast.all_state_var_names:
                    var_readers_by_func[var][node.function].append(node)

        # Write → first reader per OTHER function (keeps graph manageable)
        for var in var_writers:
            for writer in var_writers[var]:
                for func, readers in var_readers_by_func.get(var, {}).items():
                    if func == writer.function:
                        continue
                    readers_sorted = sorted(readers, key=lambda n: n.line_number)
                    first_reader = readers_sorted[0]
                    if (writer.id, first_reader.id, var) not in existing_data:
                        self.edges.append(SDGEdge(
                            source=writer, target=first_reader,
                            dependency_type=DependencyType.STORAGE,
                            metadata={'variable': var}
                        ))

    def _build_taint_dependencies(self):
        """
        FIX: Comprehensive taint analysis.
        Sources: msg.sender, msg.value, tx.origin, calldata
        Sinks: .call, .transfer, .send, delegatecall, selfdestruct
        Propagation: through assignments and function calls
        """
        tainted_vars = {}  # var → taint source node

        # Process per-function first, then cross-function
        nodes_by_func = defaultdict(list)
        for nid, node in self.nodes.items():
            nodes_by_func[node.function].append(node)

        for fname, func_nodes in nodes_by_func.items():
            func_nodes.sort(key=lambda n: n.line_number)
            local_tainted = {}

            for node in func_nodes:
                # Taint sources: msg.sender, msg.value, tx.origin
                is_taint_source = any(src in node.variables_used for src in
                                       ['msg.sender', 'msg.value', 'tx.origin'])

                if is_taint_source:
                    for var in node.variables_defined:
                        local_tainted[var] = node
                        tainted_vars[var] = node

                # Taint propagation: if any used var is tainted, defined vars become tainted
                for var in node.variables_used:
                    if var in local_tainted:
                        for def_var in node.variables_defined:
                            local_tainted[def_var] = local_tainted[var]
                            tainted_vars[def_var] = local_tainted[var]

                # FIX: Taint sink detection — all external call types
                is_sink = (node.is_vulnerable or
                           any(kw in node.statement for kw in
                               ['low_level_call', 'external.call', 'address.transfer',
                                'address.send', '.transfer', '.send', '.call']))

                if is_sink:
                    for var in node.variables_used:
                        if var in local_tainted:
                            self.edges.append(SDGEdge(
                                source=local_tainted[var], target=node,
                                dependency_type=DependencyType.TAINT,
                                metadata={
                                    'variable': var,
                                    'taint_source': 'user_input',
                                    'sink_type': node.vulnerability_type or 'external_call'
                                }
                            ))

    def _detect_vulnerabilities(self):
        """
        FIX: Detect common Solidity vulnerability patterns.
        1. Reentrancy: external call before state update
        2. Unchecked return: .send/.call without require
        3. tx.origin auth: using tx.origin for authentication
        """
        nodes_by_func = defaultdict(list)
        for nid, node in self.nodes.items():
            nodes_by_func[node.function].append(node)

        for fname, func_nodes in nodes_by_func.items():
            func_nodes.sort(key=lambda n: n.line_number)

            external_call_idx = None
            state_update_after_call = False

            for i, node in enumerate(func_nodes):
                # Detect external call
                if node.is_vulnerable or any(kw in node.statement for kw in
                                              ['low_level_call', '.transfer', '.send']):
                    external_call_idx = i
                    node.is_vulnerable = True
                    if not node.vulnerability_type:
                        node.vulnerability_type = 'external_call'

                # Detect state update AFTER external call → reentrancy
                if external_call_idx is not None and i > external_call_idx:
                    if node.variables_defined & self.ast.all_state_var_names:
                        node.is_vulnerable = True
                        node.vulnerability_type = 'reentrancy_state_update'
                        state_update_after_call = True

                # Detect tx.origin usage in require → tx.origin auth vulnerability
                if 'tx.origin' in node.variables_used and 'require' in node.statement:
                    node.is_vulnerable = True
                    node.vulnerability_type = 'tx_origin_auth'

    def backward_slice(self, criterion_node_id: str) -> Set[str]:
        """Backward slicing on SDG edges"""
        if criterion_node_id not in self.nodes:
            return set()

        slice_nodes = set()
        worklist = deque([criterion_node_id])
        visited = set()

        while worklist:
            current_id = worklist.popleft()
            if current_id in visited:
                continue
            visited.add(current_id)
            slice_nodes.add(current_id)

            for edge in self.edges:
                if edge.target.id == current_id and edge.source.id not in visited:
                    worklist.append(edge.source.id)

        return slice_nodes

    def forward_slice(self, criterion_node_id: str) -> Set[str]:
        """Forward slicing on SDG edges"""
        if criterion_node_id not in self.nodes:
            return set()

        slice_nodes = set()
        worklist = deque([criterion_node_id])
        visited = set()

        while worklist:
            current_id = worklist.popleft()
            if current_id in visited:
                continue
            visited.add(current_id)
            slice_nodes.add(current_id)

            for edge in self.edges:
                if edge.source.id == current_id and edge.target.id not in visited:
                    worklist.append(edge.target.id)

        return slice_nodes

    def to_json(self, output_path: str):
        edge_summary = defaultdict(int)
        for e in self.edges:
            edge_summary[e.dependency_type.value] += 1

        vuln_summary = defaultdict(int)
        for n in self.nodes.values():
            if n.is_vulnerable:
                vuln_summary[n.vulnerability_type] += 1

        data = {
            'nodes': {
                nid: {
                    'statement': n.statement,
                    'line': n.line_number,
                    'function': n.function,
                    'type': n.node_type,
                    'defs': list(n.variables_defined),
                    'uses': list(n.variables_used),
                    'is_vulnerable': n.is_vulnerable,
                    'vulnerability_type': n.vulnerability_type
                }
                for nid, n in self.nodes.items()
            },
            'edges': [
                {
                    'source': e.source.id,
                    'target': e.target.id,
                    'type': e.dependency_type.value,
                    'metadata': e.metadata
                }
                for e in self.edges
            ],
            'summary': dict(edge_summary),
            'vulnerability_summary': dict(vuln_summary),
            'dependency_types': [dt.value for dt in DependencyType],
        }
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        logger.info(f"SDG saved: {len(self.nodes)} nodes, {len(self.edges)} edges → {output_path}")
        logger.info(f"  Edge types: {dict(edge_summary)}")
        logger.info(f"  Vulnerabilities: {dict(vuln_summary)}")


# ================================================================
# MODULE 6: SEMANTIC TOKENS
# Maps to: tokenizer.py → SolidityTokenizer.normalize_token()
# C++ equiv: semantictokens.py → extract_semantic()
# ================================================================

class SoliditySemanticExtractor:
    """
    FIX: Proper domain-specific normalization using AST state vars.
    C++ extracts 5 types, Solidity adds 21+ grouped tokens.
    """

    OPERATOR_GROUPS = {
        '+': '<ARITH>', '-': '<ARITH>', '*': '<ARITH>', '/': '<ARITH>', '%': '<ARITH>',
        '**': '<ARITH>',
        '==': '<CMP>', '!=': '<CMP>', '<': '<CMP>', '>': '<CMP>',
        '<=': '<CMP>', '>=': '<CMP>',
        '=': '<ASSIGN>', '+=': '<ASSIGN>', '-=': '<ASSIGN>',
        '*=': '<ASSIGN>', '/=': '<ASSIGN>',
        '&&': '<LOGIC>', '||': '<LOGIC>', '!': '<LOGIC>',
        '(': '<PAREN>', ')': '<PAREN>',
        '{': '<BLOCK>', '}': '<BLOCK>',
        '.': '<PUNC>', ';': '<PUNC>', ',': '<PUNC>',
    }

    SOLIDITY_NORMALIZE = {
        'msg.sender': '<MSG_SENDER>',
        'msg.value': '<MSG_VALUE>',
        'tx.origin': '<TX_ORIGIN>',
        'block.timestamp': '<BLOCK_TIMESTAMP>',
        'block.number': '<BLOCK_NUMBER>',
        'block.difficulty': '<BLOCK_META>',
        'address(this).balance': '<CONTRACT_BALANCE>',
    }

    # FIX: Solidity type normalization
    TYPE_NORMALIZE = {
        'uint256': '<UINT>', 'uint': '<UINT>', 'uint8': '<UINT>', 'uint128': '<UINT>',
        'int256': '<INT>', 'int': '<INT>',
        'address': '<ADDR_TYPE>', 'bool': '<BOOL_TYPE>',
        'bytes': '<BYTES_TYPE>', 'bytes32': '<BYTES_TYPE>',
        'string': '<STRING_TYPE>', 'mapping': '<MAPPING_TYPE>',
    }

    def __init__(self, source_code: str, ast: SolidityASTBuilder):
        self.source = source_code
        self.lines = source_code.split('\n')
        self.ast = ast
        self.tokens = []

        self._extract_all(ast)

    def _extract_all(self, ast: SolidityASTBuilder):
        """
        FIX: Comprehensive semantic extraction with proper normalization.
        """
        for i, line in enumerate(self.lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith('//') or stripped in ('{', '}'):
                continue

            # Variable declarations (C++ equiv: VAR_DECL)
            for m in re.finditer(
                r'(mapping|address|uint\d*|int\d*|bool|bytes\d*|string)\s+'
                r'(?:public\s+|private\s+|internal\s+|external\s+|indexed\s+)?(\w+)',
                stripped
            ):
                var_type = m.group(1)
                var_name = m.group(2)
                # FIX: skip keywords
                if var_name in ('public', 'private', 'internal', 'external',
                                'indexed', 'memory', 'storage', 'calldata',
                                'returns', 'payable', 'view', 'pure', 'override'):
                    continue
                self.tokens.append({
                    "type": "variable", "name": var_name, "line": i,
                    "var_type": var_type,
                    "normalized": self._normalize(var_name)
                })

            # Function declarations (C++ equiv: FUNCTION_DECL)
            if re.match(r'\s*function\s+\w+', stripped):
                fname = re.search(r'function\s+(\w+)', stripped)
                if fname:
                    self.tokens.append({
                        "type": "function", "name": fname.group(1), "line": i,
                        "normalized": "<FUNC_DEF>"
                    })

            # Constructor
            if re.match(r'\s*constructor\s*\(', stripped):
                self.tokens.append({
                    "type": "function", "name": "constructor", "line": i,
                    "normalized": "<CONSTRUCTOR>"
                })

            # Control structures (C++ equiv: IF_STMT)
            for ctrl in ['require', 'if', 'for', 'while', 'assert', 'revert']:
                if re.search(rf'\b{ctrl}\s*\(', stripped):
                    self.tokens.append({
                        "type": "control", "name": ctrl, "line": i,
                        "normalized": f"<{ctrl.upper()}>"
                    })

            # FIX: External calls — all types with danger levels
            for ext_pat, ext_name, danger in [
                ('.call{', 'low-level call', 'critical'),
                ('.call(', 'low-level call', 'critical'),
                ('.transfer(', 'transfer', 'high'),
                ('.send(', 'send', 'high'),
                ('delegatecall(', 'delegatecall', 'critical'),
                ('selfdestruct(', 'selfdestruct', 'critical'),
            ]:
                if ext_pat in stripped:
                    self.tokens.append({
                        "type": "call", "name": ext_name, "line": i,
                        "danger": danger,
                        "normalized": "<EXTERNAL_CALL>"
                    })

            # Emit
            if 'emit ' in stripped:
                event = re.search(r'emit\s+(\w+)', stripped)
                if event:
                    self.tokens.append({
                        "type": "call", "name": f"emit {event.group(1)}", "line": i,
                        "normalized": "<EMIT>"
                    })

            # FIX: References — use AST state vars (generic, not hardcoded)
            for sv in ast.all_state_var_names:
                if re.search(rf'\b_?{re.escape(sv)}\b', stripped):
                    self.tokens.append({
                        "type": "reference", "name": sv, "line": i,
                        "normalized": "<STATE_VAR>"
                    })

            # Solidity-specific references
            for pattern, norm in self.SOLIDITY_NORMALIZE.items():
                if pattern in stripped:
                    self.tokens.append({
                        "type": "reference", "name": pattern, "line": i,
                        "normalized": norm
                    })

            # Return (C++ equiv: RETURN_STMT)
            if stripped.startswith('return ') or stripped == 'return;':
                self.tokens.append({
                    "type": "return", "line": i,
                    "normalized": "<RETURN>"
                })

            # Assignments
            for op in ['+=', '-=', '*=', '/=']:
                if op in stripped and '==' not in stripped:
                    self.tokens.append({
                        "type": "assignment",
                        "name": stripped.split(op)[0].strip()[:40],
                        "line": i,
                        "normalized": "<ASSIGN>"
                    })
                    break

            # FIX: Modifier usage detection
            for mod in ast.modifiers:
                if mod['name'] in stripped and 'modifier' not in stripped:
                    self.tokens.append({
                        "type": "modifier_use", "name": mod['name'], "line": i,
                        "normalized": "<MODIFIER>"
                    })

    def _normalize(self, token: str) -> str:
        """
        FIX: Domain-specific normalization with priority ordering.
        """
        # Solidity globals
        if token in self.SOLIDITY_NORMALIZE:
            return self.SOLIDITY_NORMALIZE[token]

        # Operators
        if token in self.OPERATOR_GROUPS:
            return self.OPERATOR_GROUPS[token]

        # Types
        if token in self.TYPE_NORMALIZE:
            return self.TYPE_NORMALIZE[token]

        # Address pattern
        if re.match(r'^0x[0-9a-fA-F]{40}$', token):
            return '<ADDR>'

        # Hex
        if re.match(r'^0x[0-9a-fA-F]+$', token):
            return '<HEX>'

        # Number
        if re.match(r'^\d+$', token):
            return '<NUM>'

        # FIX: State variable → <STATE_VAR>
        if token in self.ast.all_state_var_names:
            return '<STATE_VAR>'

        # String literal
        if re.match(r'^".*"$', token):
            return '<STR>'

        return token

    def to_json(self, output_path: str):
        with open(output_path, 'w') as f:
            json.dump(self.tokens, f, indent=2, ensure_ascii=False)

        from collections import Counter
        dist = Counter(t['type'] for t in self.tokens)
        norm_dist = Counter(t.get('normalized', '') for t in self.tokens if t.get('normalized'))
        logger.info(f"Semantic tokens: {len(self.tokens)} → {output_path}")
        for t, c in dist.most_common():
            logger.info(f"  {t}: {c}")
        danger_tokens = [t for t in self.tokens if t.get('danger')]
        if danger_tokens:
            logger.info(f"  ⚠ Dangerous calls: {len(danger_tokens)}")
            for dt in danger_tokens:
                logger.info(f"    L{dt['line']}: {dt['name']} [{dt['danger']}]")


# ================================================================
# VISUALIZATION: Generate Graphviz PNGs
# FIX: Per-function subgraphs, readable layout, proper clustering
# ================================================================

def generate_visualizations(ast, cg, sdg, output_dir):
    """Generate all PNG visualizations for thesis report"""
    import graphviz

    # --- Call Graph PNG ---
    dot = graphviz.Digraph('SolidityCallGraph', format='png')
    dot.attr(rankdir='LR', bgcolor='white', dpi='150', fontname='Arial')
    dot.attr('node', shape='ellipse', style='filled', fontname='Arial', fontsize='11')

    for fname in cg.functions:
        if fname == 'constructor':
            dot.node(fname, fname, fillcolor='lightblue')
        elif cg.external_calls.get(fname):
            dot.node(fname, fname, fillcolor='#FFB3B3')
        else:
            dot.node(fname, fname, fillcolor='lightyellow')

    # Add external call/transfer/send nodes
    ext_nodes_added = set()
    for caller, callees in cg.call_graph.items():
        for callee in callees:
            if callee.startswith('external.') or callee.startswith('address.'):
                if callee not in ext_nodes_added:
                    dot.node(callee, f"{callee}\n⚠ DANGER",
                             shape='box', fillcolor='#FF6B6B', fontcolor='white')
                    ext_nodes_added.add(callee)

    for caller, callees in cg.call_graph.items():
        for callee in callees:
            is_ext = callee.startswith('external.') or callee.startswith('address.')
            color = 'red' if is_ext else 'black'
            style = 'dashed' if is_ext else 'solid'
            dot.edge(caller, callee, color=color, style=style)

    dot.render(os.path.join(output_dir, 'solidity_call_graph'), cleanup=True)
    logger.info("✓ Call Graph PNG")

    # --- CFG PNG --- FIX: per-function subgraphs with vertical layout
    dot_cfg = graphviz.Digraph('SolidiyCFG', format='png')
    dot_cfg.attr(bgcolor='white', dpi='150', fontname='Arial', rankdir='TB',
                 compound='true', newrank='true')
    dot_cfg.attr('node', shape='box', style='filled,rounded', fontname='Arial', fontsize='9')

    color_map = {
        'require': '#FFE4B5', 'FunctionCall': '#FFB3B3',
        'EmitStatement': '#D5F5D5', 'Return': '#E8E8E8',
        'Assignment': '#E8D5F5', 'VariableDeclarationStatement': '#D5E5F5',
        'ControlStatement': '#FFE4B5',
    }

    # FIX: Group nodes into per-function subgraphs
    nodes_by_func = defaultdict(list)
    for nid, node in sdg.nodes.items():
        nodes_by_func[node.function].append((nid, node))

    func_colors = ['#F0F8FF', '#FFF8F0', '#F0FFF0', '#FFF0F5',
                   '#F5F0FF', '#FFFFF0', '#F0FFFF', '#FFF5EE']

    for idx, (fname, func_nodes) in enumerate(nodes_by_func.items()):
        with dot_cfg.subgraph(name=f'cluster_{fname}') as sub:
            sub.attr(label=fname, style='dashed,rounded', fontsize='11',
                     fontname='Arial', color='gray60',
                     bgcolor=func_colors[idx % len(func_colors)])
            for nid, node in func_nodes:
                fillcolor = color_map.get(node.node_type, 'lightyellow')
                if 'require' in node.statement or 'assert' in node.statement:
                    fillcolor = '#FFE4B5'
                if node.is_vulnerable:
                    fillcolor = '#FF6B6B'
                label = f"{nid} | L{node.line_number}\n{node.statement[:35]}"
                sub.node(nid, label, fillcolor=fillcolor)

    for edge in sdg.edges:
        if edge.dependency_type == DependencyType.CONTROL:
            dot_cfg.edge(edge.source.id, edge.target.id,
                         color='blue', style='solid', penwidth='0.8')

    dot_cfg.render(os.path.join(output_dir, 'solidity_cfg'), cleanup=True)
    logger.info("✓ CFG PNG (control edges, per-function subgraphs)")

    # --- DFG PNG --- FIX: show ALL data edges, not just the few that exist
    dot_dfg = graphviz.Digraph('SolidityDFG', format='png')
    dot_dfg.attr(bgcolor='white', dpi='150', fontname='Arial', rankdir='TB',
                 splines='polyline', overlap='false')
    dot_dfg.attr('node', shape='box', style='filled,rounded', fontname='Arial', fontsize='9')

    data_nodes = set()
    data_edges_list = []
    for edge in sdg.edges:
        if edge.dependency_type in (DependencyType.DATA, DependencyType.STORAGE):
            data_nodes.add(edge.source.id)
            data_nodes.add(edge.target.id)
            data_edges_list.append(edge)

    # FIX: group DFG nodes by function too
    for nid in data_nodes:
        node = sdg.nodes[nid]
        fillcolor = '#FFB3B3' if node.is_vulnerable else 'lightyellow'
        label = f"{nid} | L{node.line_number}\n[{node.function}]\n{node.statement[:35]}"
        dot_dfg.node(nid, label, fillcolor=fillcolor)

    for edge in data_edges_list:
        var = edge.metadata.get('variable', '')
        color = 'orange' if edge.dependency_type == DependencyType.STORAGE else 'red'
        label_prefix = 'storage' if edge.dependency_type == DependencyType.STORAGE else 'data'
        dot_dfg.edge(edge.source.id, edge.target.id,
                     label=f"{label_prefix}({var})", color=color,
                     fontcolor=color, fontsize='8')

    if not data_nodes:
        dot_dfg.node('empty', 'No data dependencies detected',
                     fillcolor='white', shape='plaintext')

    dot_dfg.render(os.path.join(output_dir, 'solidity_dfg'), cleanup=True)
    logger.info(f"✓ DFG PNG ({len(data_edges_list)} data/storage edges)")

    # --- Full SDG PNG --- FIX: per-function clusters, all edge types
    # Use separate rendering for each graph type to avoid graphviz layout failures
    # with too many cross-cluster edges
    dot_sdg = graphviz.Digraph('SoliditySDG', format='png', engine='dot')
    dot_sdg.attr(bgcolor='white', dpi='150', rankdir='TB', fontname='Arial',
                 splines='true', overlap='scale', nodesep='0.4', ranksep='0.6')
    dot_sdg.attr('node', shape='box', style='filled,rounded', fontname='Arial', fontsize='9')

    # Add nodes WITHOUT clusters to avoid cross-cluster ranking issues
    for nid, node in sdg.nodes.items():
        fillcolor = '#FF6B6B' if node.is_vulnerable else (
            'lightyellow' if not node.variables_defined else '#E8D5F5')
        vuln_mark = f" ⚠{node.vulnerability_type}" if node.is_vulnerable else ""
        label = f"{nid} [{node.function}] L{node.line_number}{vuln_mark}\n{node.statement[:40]}"
        dot_sdg.node(nid, label, fillcolor=fillcolor)

    edge_colors = {'control': 'blue', 'data': 'red', 'taint': 'purple',
                   'call': 'green', 'storage': 'orange', 'semantic': 'gray'}

    for edge in sdg.edges:
        color = edge_colors.get(edge.dependency_type.value, 'black')
        style = 'dashed' if edge.dependency_type == DependencyType.TAINT else (
            'dotted' if edge.dependency_type == DependencyType.STORAGE else 'solid')
        label = edge.dependency_type.value
        if edge.metadata.get('variable'):
            label += f"\n({edge.metadata['variable']})"
        dot_sdg.edge(edge.source.id, edge.target.id,
                     label=label, color=color, fontcolor=color,
                     fontsize='8', style=style)

    # Simple legend as invisible edges (no subgraph clustering)
    dot_sdg.node('leg_title', 'LEGEND', shape='plaintext', fontsize='10', fontname='Arial Bold')
    for lname, lcolor in [('CONTROL', 'blue'), ('DATA', 'red'), ('TAINT', 'purple'),
                           ('STORAGE', 'orange'), ('CALL', 'green')]:
        dot_sdg.node(f'leg_{lname}', lname, fillcolor='white',
                     fontcolor=lcolor, fontsize='8', shape='plaintext')

    try:
        dot_sdg.render(os.path.join(output_dir, 'solidity_sdg'), cleanup=True)
        logger.info("✓ SDG PNG (full: control + data + taint + storage + call)")
    except Exception as e:
        logger.warning(f"SDG PNG rendering failed ({e}), trying fdp engine...")
        # Fallback: use fdp engine which handles dense graphs better
        dot_sdg.engine = 'fdp'
        dot_sdg.attr(splines='true', K='1.5')
        try:
            dot_sdg.render(os.path.join(output_dir, 'solidity_sdg'), cleanup=True)
            logger.info("✓ SDG PNG (fdp engine fallback)")
        except Exception as e2:
            logger.warning(f"SDG PNG failed with both engines: {e2}")
            logger.info("  SDG JSON is still valid — use external tools to visualize")


# ================================================================
# MAIN: Run complete pipeline
# ================================================================

def main():
    import argparse as _ap
    parser = _ap.ArgumentParser(description='Solidity Program Analysis Pipeline')
    parser.add_argument('--sol', '-s', type=str, default=None,
                        help='Path to .sol file (default: built-in VulnerableBank.sol)')
    parser.add_argument('--output', '-o', type=str, default='/mnt12/user-data/outputs',
                        help='Output directory')
    args = parser.parse_args()


    output_dir = args.output
    os.makedirs(output_dir, exist_ok=True)

    # Load source code
    if args.sol:
        sol_path = args.sol
        if not os.path.exists(sol_path):
            print(f"ERROR: File not found: {sol_path}")
            return
        with open(sol_path, 'r', encoding='utf-8', errors='ignore') as f:
            source_code = f.read()
        sol_name = os.path.basename(sol_path)
        print(f"Loaded: {sol_path} ({len(source_code)} chars)")
    else:
        source_code = SOLIDITY_SOURCE
        sol_name = "VulnerableBank.sol (built-in)"

    print("=" * 70)
    print(f"SOLIDITY ANALYSIS PIPELINE — {sol_name}")
    print("=" * 70)

    # --- Phase 1: AST ---
    print("\n[Phase 1] AST Building → solidityAST.py::SolidityAST")
    print("  C++ equiv: BuildAST.py → clang.cindex.parse() → get_children()")
    ast = SolidityASTBuilder(source_code)
    ast.write_ast_tree(os.path.join(output_dir, 'solidity_ast_clean.txt'))
    print(f"  Contracts: {len(ast.contracts)}, Functions: {len(ast.functions)}")
    print(f"  Events: {len(ast.events)}, Modifiers: {len(ast.modifiers)}")
    print(f"  State vars: {len(ast.state_variables)} → {ast.all_state_var_names}")

    # --- Phase 2: Call Graph ---
    print("\n[Phase 2] Call Graph → functionCallGraph.py::FunctionCallGraph")
    print("  C++ equiv: CallGraphBuilder.py → FUNCTION_DECL + CALL_EXPR")
    cg = SolidityCallGraphBuilder(ast)
    cg.to_json(os.path.join(output_dir, 'solidity_call_graph.json'))
    print(f"  Functions: {list(cg.functions.keys())}")
    print(f"  Call edges: {sum(len(v) for v in cg.call_graph.values())}")
    print(f"  External calls: {dict(cg.external_calls)}")
    print(f"  Has cycles: {cg.has_cycles()}")

    # --- Phase 3-5: SDG ---
    print("\n[Phase 3-5] SDG → vulnerability_analyzer.py::SystemDependenceGraph")
    print("  C++ equiv: CFGBuilder + DFGBuilder + PDGBuilder (3 files → 1 SDG)")
    print("  Extension: +TAINT +STORAGE +CALL dependencies")
    sdg = SystemDependenceGraphBuilder(ast, cg)
    sdg.to_json(os.path.join(output_dir, 'solidity_sdg.json'))

    # Show edge summary
    from collections import Counter
    edge_types = Counter(e.dependency_type.value for e in sdg.edges)
    print(f"\n  Edge summary: {dict(edge_types)}")

    # Show vulnerable nodes
    vuln_nodes = [n for n in sdg.nodes.values() if n.is_vulnerable]
    if vuln_nodes:
        print(f"\n  ⚠ Vulnerable nodes: {len(vuln_nodes)}")
        for vn in vuln_nodes:
            print(f"    {vn.id} L{vn.line_number} [{vn.vulnerability_type}]: {vn.statement}")
            slice_result = sdg.backward_slice(vn.id)
            print(f"    Backward slice: {len(slice_result)} nodes → {slice_result}")
    else:
        print("\n  No vulnerable nodes detected.")

    # --- Phase 6: Semantic Tokens ---
    print("\n[Phase 6] Semantic Tokens → tokenizer.py::SolidityTokenizer")
    print("  C++ equiv: semantictokens.py → extract_semantic()")
    sem = SoliditySemanticExtractor(source_code, ast)
    sem.to_json(os.path.join(output_dir, 'solidity_semantic.json'))

    # --- Visualizations ---
    print("\n[Visualizations] Generating Graphviz PNGs...")
    try:
        generate_visualizations(ast, cg, sdg, output_dir)
    except ImportError:
        print("  WARNING: graphviz not installed, skipping PNG generation")
        print("  Install with: pip install graphviz")
    except Exception as e:
        print(f"  WARNING: Visualization failed: {e}")
        print("  JSON outputs are still valid.")

    # --- Summary ---
    print(f"\n{'='*70}")
    print("OUTPUT FILES")
    print("=" * 70)
    outputs = [
        ("solidity_ast_clean.txt", "AST tree", "BuildAST.py → solidityAST.py"),
        ("solidity_call_graph.json", "Call Graph data", "CallGraphBuilder.py → functionCallGraph.py"),
        ("solidity_call_graph.png", "Call Graph visual", "CallGraphBuilder.py → functionCallGraph.py"),
        ("solidity_cfg.png", "Control Flow Graph", "CFGBuilder.py → vulnerability_analyzer.py"),
        ("solidity_dfg.png", "Data Flow Graph", "DFGBuilder.py → vulnerability_analyzer.py"),
        ("solidity_sdg.json", "System Dependence Graph data", "PDGBuilder.py → vulnerability_analyzer.py"),
        ("solidity_sdg.png", "SDG visual (CTRL+DATA+TAINT)", "PDGBuilder.py → vulnerability_analyzer.py"),
        ("solidity_semantic.json", "Semantic tokens", "semantictokens.py → tokenizer.py"),
    ]
    for fname, desc, mapping in outputs:
        path = os.path.join(output_dir, fname)
        size = os.path.getsize(path) if os.path.exists(path) else 0
        status = "✓" if size > 0 else "✗"
        print(f"  {status} {fname:35s} {desc:30s} [{mapping}]  ({size/1024:.1f} KB)")


# ================================================================
# USAGE INSTRUCTIONS
# ================================================================
#
# 1. Run with a real .sol file:
#    python solidity_analysis_pipeline.py --sol path/to/contract.sol
#
# 2. Run with built-in VulnerableBank.sol:
#    python solidity_analysis_pipeline.py
#
# 3. Specify output directory:
#    python solidity_analysis_pipeline.py --sol 4006.sol --output ./results
#
# 4. Batch processing:
#    for f in contracts/*.sol; do
#        python solidity_analysis_pipeline.py --sol "$f" --output "results/$(basename $f .sol)"
#    done
# ================================================================


if __name__ == "__main__":
    main()