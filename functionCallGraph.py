import logging
from collections import defaultdict, deque
from typing import Dict, List, Set, Optional, Any, Tuple
import re
from solidityAST import SolidityConfig
# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)
# Dung chung boi FunctionCallGraph._extract_all_identifiers.traverse() - xem
# giai thich fix chong-duyet-lap ngay tai noi su dung.
_EXPLICIT_KEYS = ["children", "body", "statements", "expression", "expressions",
                  "left", "right", "condition", "trueExpression", "falseExpression",
                  "initialValue", "value", "arguments", "parameters", "returnParameters",
                  "modifiers", "baseContracts", "subNodes", "eventCall"]
_GENERIC_EXCLUDE_KEYS = ["src", "id", "nodeType", "name", "type", "documentation",
                         "implemented", "isConstructor", "isDeclaredConst", "payable",
                         "scope", "stateMutability", "superFunction", "visibility"]
class FunctionCallGraph:
    def _safe_get_node_attr(self, node, *attrs, default=""):
        if not isinstance(node, dict):
            return default if not isinstance(node, str) else node
        for attr in attrs:
            if attr in node:
                return node[attr]
        return default
    def __init__(self, ast_functions: List[Dict], contract_ast: Optional[Dict] = None):
        # Handle dict input (full AST) vs list of functions
        if isinstance(ast_functions, dict):
            # Extract function nodes from full AST
            extracted_functions = []
            def extract_function_nodes(node):
                if isinstance(node, dict):
                    node_type = node.get('type', node.get('nodeType', ''))
                    if node_type == 'FunctionDefinition':
                        extracted_functions.append(node)
                    # Recursively search in all dict values
                    for value in node.values():
                        if isinstance(value, (dict, list)):
                            extract_function_nodes(value)
                elif isinstance(node, list):
                    for item in node:
                        extract_function_nodes(item)
            extract_function_nodes(ast_functions)
            ast_functions = extracted_functions
            logger.info(f"Extracted {len(extracted_functions)} function nodes from AST")
        self.ast_functions = ast_functions
        self.contract_ast = contract_ast
        self.func_name_to_node: Dict[str, Dict] = {}
        self.call_graph: Dict[str, Set[str]] = defaultdict(set)
        self.reverse_graph: Dict[str, Set[str]] = defaultdict(set)
        #  tracking
        self.modifier_dependencies: Dict[str, Set[str]] = defaultdict(set)  # function -> modifiers
        self.state_dependencies: Dict[str, Set[str]] = defaultdict(set)    # function -> state vars
        self.external_calls: Dict[str, Set[str]] = defaultdict(set)        # function -> external calls
        self.inheritance_calls: Dict[str, Set[str]] = defaultdict(set)     # function -> super calls
        self.event_emissions: Dict[str, Set[str]] = defaultdict(set)       # function -> events
        # Math operation mappings
        self.math_operations = {
            'safeSub', 'safeAdd', 'safeMul', 'safeDiv',
            'minus', 'plus', 'multiply', 'divide',
            'sub', 'add', 'mul', 'div'
        }
        self._build_enhanced_graphs()
        logger.info(f"Built enhanced call graph with {len(self.func_name_to_node)} functions")
    def _extract_func_name(self, node: Dict) -> str:
        """ function name extraction with better constructor handling."""
        # FIX: Handle non-dict nodes (sometimes node is a string)
        if not isinstance(node, dict):
            if isinstance(node, str):
                return node
            return ""
        name = None
        # Check attributes first
        if "attributes" in node:
            attrs = node["attributes"]
            name = attrs.get("name")
            # Handle constructor cases
            if not name or name == "":
                if attrs.get("isConstructor", False):
                    name = "constructor"
                elif attrs.get("kind") == "constructor":
                    name = "constructor"
        # Check direct name field
        if not name and "name" in node:
            name = node["name"]
        # Handle unnamed functions and fallback
        if not name or name == "":
            node_type = node.get("nodeType", node.get("type", ""))
            if "constructor" in node_type.lower():
                name = "constructor"
            elif node.get("attributes", {}).get("kind") == "fallback":
                name = "fallback"
            elif node.get("attributes", {}).get("kind") == "receive":
                name = "receive"
            else:
                name = f"unnamed_function_{id(node)}"
        return name
    def _safe_extract_string(self, value: Any) -> Optional[str]:
        """Safely extract string value from various AST formats."""
        if isinstance(value, str):
            return value
        elif isinstance(value, dict):
            # OLD AST FORMAT (0.4.x): Check attributes FIRST!
            # In old format, node['name'] might be the node TYPE (e.g., 'Identifier')
            # The actual value is in node['attributes']['value']
            if "attributes" in value and isinstance(value["attributes"], dict):
                attrs = value["attributes"]
                # For old format, check these keys in attributes
                for key in ["member_name", "value", "name"]:
                    if key in attrs and isinstance(attrs[key], str):
                        # Skip if it's a node type name
                        val = attrs[key]
                        if val not in ['Identifier', 'MemberAccess', 'FunctionCall']:
                            return val
            #  Try common string fields in dictionaries
            for key in ["name", "value", "memberName", "member_name"]:
                if key in value and isinstance(value[key], str):
                    val = value[key]
                    # Skip node type names
                    if val not in ['Identifier', 'MemberAccess', 'FunctionCall', 'FunctionDefinition']:
                        return val
        return None
    def _extract_modifiers(self, node: Dict) -> Set[str]:
        """Extract modifiers applied to a function with better error handling."""
        modifiers = set()
        try:
            # Check for modifiers in different AST formats
            modifier_fields = ["modifiers", "modifier"]
            for field in modifier_fields:
                if field in node:
                    mod_list = node[field]
                    if isinstance(mod_list, list):
                        for mod in mod_list:
                            mod_name = None
                            if isinstance(mod, str):
                                mod_name = mod
                            elif isinstance(mod, dict):
                                # Try multiple ways to extract the modifier name
                                mod_name = self._safe_extract_string(mod)
                                # If still no name, try nested structures
                                if not mod_name:
                                    for nested_field in ["modifierName", "expression"]:
                                        if nested_field in mod:
                                            mod_name = self._safe_extract_string(mod[nested_field])
                                            if mod_name:
                                                break
                            # Only add if we successfully extracted a string name
                            if mod_name and isinstance(mod_name, str):
                                modifiers.add(mod_name)
                            else:
                                logger.debug(f"Could not extract modifier name from: {mod}")
        except Exception as e:
            logger.warning(f"Error extracting modifiers: {e}")
        return modifiers
    def _extract_state_variables(self, node: Dict) -> Set[str]:
        """Extract state variable accesses from function body."""
        state_vars = set()
        def traverse_for_state_vars(n: Any):
            try:
                if isinstance(n, list):
                    for item in n:
                        traverse_for_state_vars(item)
                    return
                if not isinstance(n, dict):
                    return
                node_type = n.get("nodeType", n.get("name", n.get("type", "")))
                # Look for identifier access patterns that might be state variables
                if node_type == "Identifier":
                    identifier = self._safe_extract_string(n)
                    if identifier and isinstance(identifier, str):
                        # Common state variable patterns
                        if (identifier.endswith('s') or  # plurals like 'balances'
                            identifier in ['owner', 'paused', 'released', 'frozen'] or
                            identifier.startswith('_') or
                            re.match(r'^[a-z][a-zA-Z]*[A-Z]', identifier)):  # camelCase
                            state_vars.add(identifier)
                # Member access to mappings/structs
                elif node_type == "MemberAccess":
                    member = (n.get("memberName") or 
                             n.get("member_name") or
                             n.get("attributes", {}).get("member_name"))
                    if member and isinstance(member, str):
                        state_vars.add(member)
                    # Also check the base expression
                    expr = n.get("expression")
                    if expr and expr.get("nodeType") == "Identifier":
                        base_name = self._safe_extract_string(expr)
                        if base_name and isinstance(base_name, str):
                            state_vars.add(base_name)
                # Recursively traverse
                for key, value in n.items():
                    if isinstance(value, (dict, list)) and key not in ["src", "id", "documentation"]:
                        traverse_for_state_vars(value)
            except Exception as e:
                logger.debug(f"Error in state variable traversal: {e}")
        traverse_for_state_vars(node)
        return state_vars
    def _extract_external_calls(self, node: Dict) -> Set[str]:
        """Extract external contract calls."""
        external_calls = set()
        def traverse_for_external_calls(n: Any):
            try:
                if isinstance(n, list):
                    for item in n:
                        traverse_for_external_calls(item)
                    return
                if not isinstance(n, dict):
                    return
                node_type = n.get("nodeType", n.get("name", n.get("type", "")))
                if node_type == "FunctionCall":
                    expr = n.get("expression")
                    if expr:
                        expr_type = expr.get("nodeType", expr.get("name", expr.get("type", "")))
                        # Member access calls (contract.method())
                        if expr_type == "MemberAccess":
                            member = self._safe_extract_string(expr)
                            base_expr = expr.get("expression")
                            if member and base_expr:
                                base_name = self._safe_extract_string(base_expr)
                                if base_name and member:
                                    # Pattern for external calls
                                    external_call = f"{base_name}.{member}"
                                    external_calls.add(external_call)
                                    # Also add common external contract patterns
                                    if any(pattern in base_name.lower() for pattern in 
                                          ['token', 'wallet', 'multisig', 'oracle', 'strategy']):
                                        external_calls.add(external_call)
                # Continue traversing
                for key, value in n.items():
                    if isinstance(value, (dict, list)) and key not in ["src", "id", "documentation"]:
                        traverse_for_external_calls(value)
            except Exception as e:
                logger.debug(f"Error in external call traversal: {e}")
        traverse_for_external_calls(node)
        return external_calls
    def _extract_inheritance_calls(self, node: Dict) -> Set[str]:
        """Extract super/parent contract calls."""
        super_calls = set()
        def traverse_for_super_calls(n: Any):
            try:
                if isinstance(n, list):
                    for item in n:
                        traverse_for_super_calls(item)
                    return
                if not isinstance(n, dict):
                    return
                node_type = n.get("nodeType", n.get("name", n.get("type", "")))
                if node_type == "FunctionCall":
                    expr = n.get("expression")
                    if expr:
                        expr_type = expr.get("nodeType", expr.get("name", expr.get("type", "")))
                        # Direct super calls
                        if expr_type == "MemberAccess":
                            base_expr = expr.get("expression")
                            member = self._safe_extract_string(expr)
                            if (base_expr and 
                                base_expr.get("nodeType") == "Identifier" and
                                self._safe_extract_string(base_expr) == "super" and
                                member):
                                super_calls.add(f"super.{member}")
                                # Also add the method name itself for dependency tracking
                                super_calls.add(member)
                # Continue traversing
                for key, value in n.items():
                    if isinstance(value, (dict, list)) and key not in ["src", "id", "documentation"]:
                        traverse_for_super_calls(value)
            except Exception as e:
                logger.debug(f"Error in super call traversal: {e}")
        traverse_for_super_calls(node)
        return super_calls
    def _extract_events(self, node: Dict) -> Set[str]:
        """Extract event emissions."""
        events = set()
        def traverse_for_events(n: Any):
            try:
                if isinstance(n, list):
                    for item in n:
                        traverse_for_events(item)
                    return
                if not isinstance(n, dict):
                    return
                node_type = n.get("nodeType", n.get("name", n.get("type", "")))
                # Event emission statements
                if node_type in ["EmitStatement", "EventCall"]:
                    event_call = n.get("eventCall", n.get("expression"))
                    if event_call:
                        event_name = None
                        if event_call.get("nodeType") == "FunctionCall":
                            expr = event_call.get("expression")
                            if expr and expr.get("nodeType") == "Identifier":
                                event_name = self._safe_extract_string(expr)
                        if event_name and isinstance(event_name, str):
                            events.add(event_name)
                # Legacy event calls (direct function calls that look like events)
                elif node_type == "FunctionCall":
                    expr = n.get("expression")
                    if expr and expr.get("nodeType") == "Identifier":
                        name = self._safe_extract_string(expr)
                        # Event names typically start with capital letter
                        if name and isinstance(name, str) and name[0].isupper():
                            events.add(name)
                # Continue traversing
                for key, value in n.items():
                    if isinstance(value, (dict, list)) and key not in ["src", "id", "documentation"]:
                        traverse_for_events(value)
            except Exception as e:
                logger.debug(f"Error in event traversal: {e}")
        traverse_for_events(node)
        return events
    def _extract_math_operations(self, node: Dict) -> Set[str]:
        math_ops = set()
        def traverse_for_math(n: Any):
            try:
                if isinstance(n, list):
                    for item in n:
                        traverse_for_math(item)
                    return
                if not isinstance(n, dict):
                    return
                node_type = n.get("nodeType", n.get("name", n.get("type", "")))
                if node_type == "FunctionCall":
                    expr = n.get("expression")
                    if expr:
                        expr_type = expr.get("nodeType", expr.get("name", expr.get("type", "")))
                        # Direct math function calls
                        if expr_type == "Identifier":
                            name = self._safe_extract_string(expr)
                            if name and name in self.math_operations:
                                math_ops.add(name)
                        # Member access math calls (SafeMath.add, etc.)
                        elif expr_type == "MemberAccess":
                            member = self._safe_extract_string(expr)
                            if member and member in self.math_operations:
                                math_ops.add(member)
                            # Check for SafeMath library pattern
                            base_expr = expr.get("expression")
                            if base_expr and base_expr.get("nodeType") == "Identifier":
                                base_name = self._safe_extract_string(base_expr)
                                if (base_name and isinstance(base_name, str) and 
                                    "math" in base_name.lower() and member):
                                    math_ops.add(f"{base_name}.{member}")
                # Continue traversing
                for key, value in n.items():
                    if isinstance(value, (dict, list)) and key not in ["src", "id", "documentation"]:
                        traverse_for_math(value)
            except Exception as e:
                logger.debug(f"Error in math operation traversal: {e}")
        traverse_for_math(node)
        return math_ops
    def _extract_all_dependencies(self, node: Dict) -> Set[str]:
        """Extract all function dependencies including enhanced tracking."""
        dependencies = set()
        try:
            # Get basic function calls
            all_identifiers = self._extract_all_identifiers(node)
            for identifier in all_identifiers:
                if identifier in self.func_name_to_node:
                    dependencies.add(identifier)
            # Add math operations
            math_ops = self._extract_math_operations(node)
            dependencies.update(math_ops)
            # Add inheritance calls
            super_calls = self._extract_inheritance_calls(node)
            dependencies.update(super_calls)
        except Exception as e:
            logger.warning(f"Error extracting dependencies: {e}")
        return dependencies
    def _extract_all_identifiers(self, node: Dict) -> Set[str]:
        """Enhanced identifier extraction with better AST traversal."""
        identifiers = set()
        def traverse(n: Any) -> None:
            try:
                if isinstance(n, list):
                    for item in n:
                        traverse(item)
                    return
                if not isinstance(n, dict):
                    return
                node_type = n.get("nodeType", n.get("name", n.get("type", "")))
                # Extract identifier values
                if node_type == "Identifier":
                    identifier = self._safe_extract_string(n)
                    if identifier and isinstance(identifier, str):
                        identifiers.add(identifier)
                        logger.debug(f"Found Identifier: {identifier}")
                # Member access
                elif node_type == "MemberAccess":
                    member = self._safe_extract_string(n)
                    if member and isinstance(member, str):
                        identifiers.add(member)
                        logger.debug(f"Found MemberAccess: {member}")
                # Function calls - extract the called function name.
                # FIX (2026-08-14): nhanh nay TUNG tu goi traverse(expr) rieng,
                # nhung "expression" da nam trong _EXPLICIT_KEYS ben duoi nen
                # bi duyet THEM 1 lan nua qua do (chua ke lan thu 3 qua vong
                # lap generic o cuoi, vi "expression" cung khong nam trong
                # danh sach loai tru cua vong do). Bo han loi goi rieng nay -
                # viec trich identifier/MemberAccess cua node hien tai da lam
                # xong o cac nhanh if/elif ben tren, khong can tu de quy them.
                # (Xem giai thich day du ngay ben duoi _EXPLICIT_KEYS.)
                # Enhanced traversal for all possible nested structures
                for key in _EXPLICIT_KEYS:
                    if key in n:
                        traverse(n[key])
                # Traverse any other dict/list values that might contain AST
                # nodes. FIX (2026-08-14): vong lap nay KHONG loai tru cac
                # key da duyet o _EXPLICIT_KEYS phia tren, nen moi key trong
                # do (children/body/statements/expression/arguments/...) bi
                # duyet LAN THU HAI qua day -> so lan goi traverse() tang
                # theo cap so nhan voi do sau AST (kiem chung doc lap:
                # depth=12 -> ~50,3 trieu lan goi thay vi ~16.381, gap hon
                # 3000 lan - xem test_traverse_bug2.py). Day chinh la nguyen
                # nhan khien 1 so contract (dac biet solc cu, AST format cu)
                # ngop CPU nhieu phut du code khong dai. Sua: loai tru them
                # _EXPLICIT_KEYS khoi vong lap generic nay de moi key chi bi
                # duyet dung 1 lan.
                for key, value in n.items():
                    if (key not in _GENERIC_EXCLUDE_KEYS and key not in _EXPLICIT_KEYS and
                        isinstance(value, (dict, list))):
                        traverse(value)
            except Exception as e:
                logger.debug(f"Error in identifier traversal: {e}")
        traverse(node)
        return identifiers
    def _build_enhanced_graphs(self) -> None:
        """Build enhanced call graphs with additional dependency tracking."""
        try:
            # First pass: Map function names to nodes
            for fn_node in self.ast_functions:
                fname = self._extract_func_name(fn_node)
                self.func_name_to_node[fname] = fn_node
                logger.debug(f"Mapped function: {fname}")
            # Second pass: Build all relationships
            for fname, fn_node in self.func_name_to_node.items():
                try:
                    # Basic function calls
                    dependencies = self._extract_all_dependencies(fn_node)
                    for dep in dependencies:
                        if dep in self.func_name_to_node or dep in self.math_operations:
                            self.call_graph[fname].add(dep)
                            self.reverse_graph[dep].add(fname)
                    # Extract additional dependencies
                    self.modifier_dependencies[fname] = self._extract_modifiers(fn_node)
                    self.state_dependencies[fname] = self._extract_state_variables(fn_node)
                    self.external_calls[fname] = self._extract_external_calls(fn_node)
                    self.inheritance_calls[fname] = self._extract_inheritance_calls(fn_node)
                    self.event_emissions[fname] = self._extract_events(fn_node)
                    if dependencies:
                        logger.debug(f"Function {fname} dependencies: {dependencies}")
                except Exception as e:
                    logger.warning(f"Error processing function {fname}: {e}")
        except Exception as e:
            logger.error(f"Error building enhanced graphs: {e}")
            raise
    def get_enhanced_function_details(self, func_name: str) -> Optional[Dict]:
        """Get comprehensive function details including all dependency types."""
        if func_name not in self.func_name_to_node:
            return None
        return {
            "name": func_name,
            "calls": list(self.call_graph.get(func_name, set())),
            "called_by": list(self.reverse_graph.get(func_name, set())),
            "modifiers": list(self.modifier_dependencies.get(func_name, set())),
            "state_variables": list(self.state_dependencies.get(func_name, set())),
            "external_calls": list(self.external_calls.get(func_name, set())),
            "inheritance_calls": list(self.inheritance_calls.get(func_name, set())),
            "events": list(self.event_emissions.get(func_name, set())),
            "ast_node": self.func_name_to_node[func_name]
        }
    def enhanced_forward_slice(self, start_funcs: Set[str], include_modifiers: bool = True, 
                              include_external: bool = True) -> Dict[str, Set[str]]:
        """Enhanced forward slice with different dependency types."""
        visited = set()
        queue = deque(start_funcs)
        dependencies_found = {
            "functions": set(),
            "modifiers": set(),
            "external_calls": set(),
            "state_variables": set(),
            "events": set()
        }
        while queue:
            func = queue.popleft()
            if func not in visited and func in self.func_name_to_node:
                visited.add(func)
                dependencies_found["functions"].add(func)
                # Add direct function calls
                for callee in self.call_graph.get(func, []):
                    if callee not in visited:
                        queue.append(callee)
                # Add modifier dependencies if requested
                if include_modifiers:
                    dependencies_found["modifiers"].update(self.modifier_dependencies.get(func, set()))
                # Add external calls if requested
                if include_external:
                    dependencies_found["external_calls"].update(self.external_calls.get(func, set()))
                # Always add state variables and events
                dependencies_found["state_variables"].update(self.state_dependencies.get(func, set()))
                dependencies_found["events"].update(self.event_emissions.get(func, set()))
        logger.info(f"Forward slice from {start_funcs}: {dependencies_found}")
        return dependencies_found
    def enhanced_backward_slice(self, target_funcs: Set[str], include_modifiers: bool = True) -> Dict[str, Set[str]]:
        """Enhanced backward slice with comprehensive dependency tracking."""
        visited = set()
        queue = deque(target_funcs)
        dependencies_found = {
            "functions": set(),
            "callers": set(),
            "modifier_users": set(),
            "state_accessors": set()
        }
        while queue:
            func = queue.popleft()
            if func not in visited and func in self.func_name_to_node:
                visited.add(func)
                dependencies_found["functions"].add(func)
                # Add direct callers
                callers = self.reverse_graph.get(func, set())
                dependencies_found["callers"].update(callers)
                for caller in callers:
                    if caller not in visited:
                        queue.append(caller)
                # Find functions that use same modifiers
                if include_modifiers:
                    func_modifiers = self.modifier_dependencies.get(func, set())
                    for other_func, other_modifiers in self.modifier_dependencies.items():
                        if func_modifiers & other_modifiers and other_func not in visited:
                            dependencies_found["modifier_users"].add(other_func)
                # Find functions that access same state variables
                func_state_vars = self.state_dependencies.get(func, set())
                for other_func, other_state_vars in self.state_dependencies.items():
                    if func_state_vars & other_state_vars and other_func not in visited:
                        dependencies_found["state_accessors"].add(other_func)
        # logger.info(f"Backward slice to {target_funcs}: {dependencies_found}")
        return dependencies_found
    def print_enhanced_summary(self) -> None:
        """Print comprehensive function analysis."""
        print(f"\nEnhanced Function Analysis ({len(self.func_name_to_node)} functions):")
        print("=" * 80)
        for fname in sorted(self.func_name_to_node.keys()):
            details = self.get_enhanced_function_details(fname)
            print(f"\n Function: {fname}")
            print("-" * 50)
            if details["calls"]:
                print(f"   Direct Calls: {', '.join(sorted(details['calls']))}")
            if details["called_by"]:
                print(f"    Called By: {', '.join(sorted(details['called_by']))}")
            if details["modifiers"]:
                print(f"    Modifiers: {', '.join(sorted(details['modifiers']))}")
            if details["state_variables"]:
                print(f"   State Variables: {', '.join(sorted(details['state_variables']))}")
            if details["external_calls"]:
                print(f"   External Calls: {', '.join(sorted(details['external_calls']))}")
            if details["inheritance_calls"]:
                print(f"   Inheritance Calls: {', '.join(sorted(details['inheritance_calls']))}")
            if details["events"]:
                print(f"   Events: {', '.join(sorted(details['events']))}")
            if not any([details["calls"], details["called_by"], details["modifiers"], 
                       details["state_variables"], details["external_calls"], 
                       details["inheritance_calls"], details["events"]]):
                print(f"   No dependencies detected")
    def analyze_security_implications(self) -> Dict[str, List[str]]:
        """Analyze potential security implications based on call graph."""
        security_analysis = {
            "reentrancy_risks": [],
            "access_control_gaps": [],
            "state_modification_chains": [],
            "external_dependencies": []
        }
        for fname, external_calls in self.external_calls.items():
            if external_calls:
                # Functions making external calls have reentrancy risk
                security_analysis["reentrancy_risks"].append(
                    f"{fname} makes external calls: {', '.join(external_calls)}"
                )
        for fname, modifiers in self.modifier_dependencies.items():
            if not modifiers and fname in ["transfer", "withdraw", "mint", "burn"]:
                # Critical functions without access control
                security_analysis["access_control_gaps"].append(
                    f"{fname} has no access control modifiers"
                )
        # Find long state modification chains
        for fname in self.func_name_to_node.keys():
            forward_slice = self.enhanced_forward_slice({fname}, include_external=False)
            state_modifying_funcs = [f for f in forward_slice["functions"] 
                                   if self.state_dependencies.get(f, set())]
            if len(state_modifying_funcs) > 3:
                security_analysis["state_modification_chains"].append(
                    f"{fname} leads to complex state modification chain: {state_modifying_funcs}"
                )
        return security_analysis
    # Keep all original methods for backward compatibility
    def get_function_names(self) -> List[str]:
        return list(self.func_name_to_node.keys())
    def get_function_details(self, func_name: str) -> Optional[Dict]:
        return self.get_enhanced_function_details(func_name)
    def forward_slice(self, start_funcs: Set[str]) -> Set[str]:
        """Original forward slice for compatibility."""
        enhanced_result = self.enhanced_forward_slice(start_funcs)
        return enhanced_result["functions"]
    def backward_slice(self, target_funcs: Set[str]) -> Set[str]:
        """Original backward slice for compatibility."""
        enhanced_result = self.enhanced_backward_slice(target_funcs)
        return enhanced_result["functions"] | enhanced_result["callers"]
    def subgraph(self, function_names: Set[str]) -> Dict[str, Set[str]]:
        subgraph = {fn: self.call_graph[fn] & set(function_names) 
                   for fn in function_names if fn in self.call_graph}
        return subgraph
    def print_call_graph(self) -> None:
        print("Enhanced Call Graph:")
        if not any(self.call_graph.values()):
            print("  No function calls detected")
        else:
            for caller, callees in self.call_graph.items():
                if callees:
                    print(f"  {caller} calls: {', '.join(sorted(callees))}")
    def print_reverse_graph(self) -> None:
        print("Reverse Call Graph:")
        if not any(self.reverse_graph.values()):
            print("  No function calls detected")
        else:
            for callee, callers in self.reverse_graph.items():
                if callers:
                    print(f"  {callee} is called by: {', '.join(sorted(callers))}")
    def print_function_summary(self) -> None:
        """Use enhanced summary instead."""
        self.print_enhanced_summary()
    def analyze_ast_structure(self) -> None:
        """Analyze and print the structure of AST nodes for debugging."""
        print("\nDetailed AST Structure Analysis:")
        print("-" * 50)
        for i, fn_node in enumerate(self.ast_functions[:2]):
            fname = self._extract_func_name(fn_node)
            print(f"Function {i+1}: {fname}")
            print("Raw AST keys:", list(fn_node.keys()))
            self._print_ast_structure(fn_node, depth=0, max_depth=5)
            print("-" * 30)
def _print_ast_structure(self, node: Any, depth: int = 0, max_depth: int = 5) -> None:
        """Helper function to print AST structure for debugging."""
        if depth > max_depth:
            return
        if isinstance(node, list):
            print("  " * depth + f"[List with {len(node)} items]")
            for i, item in enumerate(node[:3]):
                print("  " * depth + f"  Item {i}:")
                self._print_ast_structure(item, depth + 1, max_depth)
            return
        if not isinstance(node, dict):
            print("  " * depth + f"Value: {str(node)[:100]}")
            return
        indent = "  " * depth
        node_type = node.get("nodeType", node.get("name", node.get("type", "Unknown")))
        attrs = []
        for attr_key in ["name", "value", "memberName", "member_name", "operator", "kind"]:
            if attr_key in node and isinstance(node[attr_key], str):
                attrs.append(f"{attr_key}='{node[attr_key]}'")
        if "attributes" in node and isinstance(node["attributes"], dict):
            for key, value in node["attributes"].items():
                if isinstance(value, str) and len(value) < 50:
                    attrs.append(f"{key}='{value}'")
                elif isinstance(value, (int, bool)):
                    attrs.append(f"{key}={value}")
        attr_str = f" ({', '.join(attrs)})" if attrs else ""
        print(f"{indent}{node_type}{attr_str}")
        if depth < 2:
            keys = [k for k in node.keys() if k not in ["src", "id", "nodeType", "attributes"]]
            if keys:
                print(f"{indent}  Keys: {keys}")
        important_keys = ["children", "body", "statements", "expression", "expressions", 
                         "left", "right", "arguments", "parameters", "condition",
                         "trueExpression", "falseExpression", "initialValue"]
        for key in important_keys:
            if key in node:
                value = node[key]
                if isinstance(value, list) and value:
                    print(f"{indent}  {key}: [List with {len(value)} items]")
                    for i, child in enumerate(value[:2]):
                        self._print_ast_structure(child, depth + 2, max_depth)
                elif isinstance(value, dict):
                    print(f"{indent}  {key}:")
                    self._print_ast_structure(value, depth + 2, max_depth)
def main():
    from solidityAST import SolidityAST
    """Enhanced main function with comprehensive analysis."""
    try:
        from solidityAST import SolidityAST, SolidityConfig
        # Load the Solidity file and generate AST
        solidity_file = "/home/deployer/Desktop/projectAI/buildVocab/copy/CallToUnknown - Copy/f7d64987d5f470972c6b1d5a1bf877fca023e11eca8149cc813e5728e4d822b9.sol"
        config = SolidityConfig(solidity_file=solidity_file)
        ast = SolidityAST(config)
        function_nodes = ast.get_functions()
        contract_ast = ast.ast_data
        call_graph = FunctionCallGraph(function_nodes, contract_ast)
        function_names = call_graph.get_function_names()
        print("Available functions:", function_names)
        # Get full contract AST for additional context
        contract_ast = getattr(ast, 'ast', None)
        # Build the enhanced call graph
        call_graph = FunctionCallGraph(function_nodes, contract_ast)
        # Print all available functions
        function_names = call_graph.get_function_names()
        print(" Available functions:", function_names)
        print(f" Total functions found: {len(function_names)}")
        # Enhanced function analysis
        print("\n" + "="*80)
        print(" ENHANCED FUNCTION ANALYSIS")
        print("="*80)
        call_graph.print_enhanced_summary()
        # Security analysis
        print("\n" + "="*80)
        print(" SECURITY ANALYSIS")
        print("="*80)
        security_analysis = call_graph.analyze_security_implications()
        for category, issues in security_analysis.items():
            if issues:
                print(f"\n {category.replace('_', ' ').title()}:")
                for issue in issues:
                    print(f"   • {issue}")
        if not any(security_analysis.values()):
            print(" No obvious security issues detected in call graph analysis")
        # Enhanced slicing examples
        print("\n" + "="*80)
        print(" ENHANCED DEPENDENCY ANALYSIS")
        print("="*80)
        # Test with critical functions
        critical_functions = {"transfer", "buy", "invest", "mint", "withdraw"}
        existing_critical = set(function_names) & critical_functions
        if existing_critical:
            print(f"\n Analyzing critical functions: {existing_critical}")
            # Enhanced forward slice
            forward_deps = call_graph.enhanced_forward_slice(existing_critical)
            print(f"\n   Forward Dependencies from {existing_critical}:")
            for dep_type, deps in forward_deps.items():
                if deps:
                    print(f"   {dep_type.replace('_', ' ').title()}: {sorted(deps)}")
            # Backward slice
            backward_deps = call_graph.enhanced_backward_slice(existing_critical)
            print(f"\n   Backward Dependencies to {existing_critical}:")
            for dep_type, deps in backward_deps.items():
                if deps:
                    print(f"   {dep_type.replace('_', ' ').title()}: {sorted(deps)}")
        # Test specific function analysis
        test_functions = ["transfer", "buyTokens", "invest", "investInternal"]
        for test_func in test_functions:
            if test_func in function_names:
                print(f"\n Detailed Analysis of '{test_func}':")
                details = call_graph.get_enhanced_function_details(test_func)
                print(f"   Direct calls: {details['calls']}")
                print(f"   Called by: {details['called_by']}")
                print(f"   Modifiers: {details['modifiers']}")
                print(f"   State variables: {details['state_variables']}")
                print(f"   External calls: {details['external_calls']}")
                print(f"   Inheritance calls: {details['inheritance_calls']}")
                print(f"   Events emitted: {details['events']}")
                break
        # Compatibility with original methods
        print("\n" + "="*80)
        print(" ORIGINAL COMPATIBILITY ANALYSIS")
        print("="*80)
        if existing_critical:
            print(f"\nOriginal forward slice from {existing_critical}:")
            original_forward = call_graph.forward_slice(existing_critical)
            print(f"   Functions: {sorted(original_forward)}")
            print(f"\nOriginal backward slice to {existing_critical}:")
            original_backward = call_graph.backward_slice(existing_critical)
            print(f"   Functions: {sorted(original_backward)}")
            print(f"\nSubgraph for {existing_critical}:")
            subgraph = call_graph.subgraph(existing_critical)
            for func, calls in subgraph.items():
                if calls:
                    print(f"   {func} -> {sorted(calls)}")
        # Print traditional call graphs
        print("\n" + "="*80)
        print("TRADITIONAL CALL GRAPHS")
        print("="*80)
        call_graph.print_call_graph()
        print()
        call_graph.print_reverse_graph()
        # Debug analysis if no calls detected
        if not any(call_graph.call_graph.values()):
            print("\n" + "="*60)
            print(" DEBUGGING - NO CALLS DETECTED")
            print("="*60)
            # Analyze first few functions in detail
            for i, test_func in enumerate(function_names[:3]):
                print(f"\n Debug Analysis #{i+1}: {test_func}")
                print("-" * 40)
                fn_node = call_graph.func_name_to_node[test_func]
                # Show basic node structure
                print(f"Node keys: {list(fn_node.keys())}")
                # Check for body and statements
                if "body" in fn_node:
                    body = fn_node["body"]
                    print(f"Body type: {type(body)}")
                    if isinstance(body, dict):
                        print(f"Body keys: {list(body.keys())}")
                        if "statements" in body:
                            statements = body["statements"]
                            print(f"Statements: {len(statements) if isinstance(statements, list) else 'Not a list'}")
                # Show extracted dependencies
                all_ids = call_graph._extract_all_identifiers(fn_node)
                print(f"All identifiers: {sorted(all_ids)}")
                math_ops = call_graph._extract_math_operations(fn_node)
                if math_ops:
                    print(f"Math operations: {sorted(math_ops)}")
                modifiers = call_graph._extract_modifiers(fn_node)
                if modifiers:
                    print(f"Modifiers: {sorted(modifiers)}")
                external_calls = call_graph._extract_external_calls(fn_node)
                if external_calls:
                    print(f"External calls: {sorted(external_calls)}")
                super_calls = call_graph._extract_inheritance_calls(fn_node)
                if super_calls:
                    print(f"Super calls: {sorted(super_calls)}")
                events = call_graph._extract_events(fn_node)
                if events:
                    print(f"Events: {sorted(events)}")
                print()
        # Show improvement summary
        print("\n" + "="*80)
        print(" ENHANCEMENT SUMMARY")
        print("="*80)
        total_basic_calls = sum(len(calls) for calls in call_graph.call_graph.values())
        total_modifiers = sum(len(mods) for mods in call_graph.modifier_dependencies.values())
        total_state_vars = sum(len(vars) for vars in call_graph.state_dependencies.values())
        total_external = sum(len(ext) for ext in call_graph.external_calls.values())
        total_events = sum(len(events) for events in call_graph.event_emissions.values())
        print(f" Analysis Results:")
        print(f"    Functions analyzed: {len(function_names)}")
        print(f"    Direct function calls: {total_basic_calls}")
        print(f"    Modifier dependencies: {total_modifiers}")
        print(f"    State variable accesses: {total_state_vars}")
        print(f"    External calls: {total_external}")
        print(f"    Event emissions: {total_events}")
        print(f"    Total dependencies tracked: {total_basic_calls + total_modifiers + total_state_vars + total_external + total_events}")
        print(f"\n Key Improvements:")
        print(f"    Enhanced AST parsing for inheritance (super calls)")
        print(f"    Modifier dependency tracking")
        print(f"    State variable access detection")
        print(f"    External contract call identification")
        print(f"    Mathematical operation recognition")
        print(f"    Event emission tracking")
        print(f"    Security implication analysis")
        print(f"    Comprehensive forward/backward slicing")
    except ImportError:
        print(" Error: soAST module not found. Please ensure SolidityAST is available.")
        print("Creating example with mock data...")
        # Create example with mock data
        mock_functions = [
            {
                "nodeType": "FunctionDefinition",
                "name": "transfer",
                "body": {
                    "statements": [
                        {"nodeType": "FunctionCall", "expression": {"nodeType": "Identifier", "name": "safeSub"}},
                        {"nodeType": "FunctionCall", "expression": {"nodeType": "Identifier", "name": "safeAdd"}}
                    ]
                },
                "modifiers": [{"name": "canTransfer"}]
            },
            {
                "nodeType": "FunctionDefinition", 
                "name": "buy",
                "body": {
                    "statements": [
                        {"nodeType": "FunctionCall", "expression": {"nodeType": "Identifier", "name": "invest"}}
                    ]
                }
            }
        ]
        call_graph = FunctionCallGraph(mock_functions)
        call_graph.print_enhanced_summary()
    except Exception as e:
        logger.error(f"Error in enhanced analysis: {e}")
        import traceback
        traceback.print_exc()
        raise
# Run the enhanced example
if __name__ == "__main__":
    main()