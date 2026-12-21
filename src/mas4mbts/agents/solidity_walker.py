"""Symbolic walk of Solidity entry points over the solc AST.

Internal calls and modifiers are inlined with virtual dispatch. A small taint
domain tracks values that come from ``msg.sender`` or from call arguments, and
constant zero addresses / booleans are propagated to prune dead branches.

The walk is otherwise path-insensitive: it is a heuristic that produces
evidence for review, not a proof.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Iterator

PROJECT_ROOT = Path(__file__).resolve().parents[3]
COMPILE_SCRIPT = PROJECT_ROOT / "tools" / "solc_compile.js"

MAX_DEPTH = 16
MAX_EVENTS = 20000

Tags = frozenset
Env = dict
EMPTY: Tags = frozenset()
SENDER: Tags = frozenset({"S", "M"})  # S: derived from msg.sender, M: is msg.sender itself
USER: Tags = frozenset({"U"})  # supplied by the caller
ZERO: Tags = frozenset({"Z"})  # is address(0)
TRUE: Tags = frozenset({"T"})
FALSE: Tags = frozenset({"F"})
EXACT = {"M", "Z", "T", "F"}
BLOCKS = {"Block", "UncheckedBlock"}


class SolidityCompilationError(RuntimeError):
    """Raised when solc rejects the contract."""


def compile_solidity(path: Path, soljson: Path | None = None, solc_version: str | None = None) -> dict[str, Any]:
    """Compile with, in order of preference: the given soljson, the given solc version, the
    bundled compiler, and finally the newest 0.8.x release that the pragmas of the file accept."""
    from src.mas4mbts.agents import solc_versions

    if soljson is None and os.environ.get("MAS4MBTS_SOLJSON"):
        soljson = Path(os.environ["MAS4MBTS_SOLJSON"])
    if soljson is None and solc_version:
        soljson = solc_versions.soljson_path(solc_version)
    try:
        return _compile(path, soljson)
    except SolidityCompilationError as error:
        if soljson is not None or "requires different compiler version" not in str(error):
            raise
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix == ".json":
            text = "\n".join(source["content"] for source in json.loads(text)["sources"].values())
        version = solc_versions.resolve_version(text)
        if version is None:
            raise SolidityCompilationError(f"No solc 0.8.x release satisfies the pragmas of {path.name}.") from error
        return _compile(path, solc_versions.soljson_path(version))


def _compile(path: Path, soljson: Path | None) -> dict[str, Any]:
    command = ["node", str(COMPILE_SCRIPT), str(path)]
    if soljson:
        command.append(str(soljson))
    try:
        process = subprocess.run(command, capture_output=True, timeout=180)
    except FileNotFoundError as exc:
        raise SolidityCompilationError("Node.js is required for AST analysis.") from exc
    if process.returncode != 0:
        raise SolidityCompilationError(process.stderr.decode("utf-8", "replace")[-2000:])
    output = json.loads(process.stdout.decode("utf-8"))
    if output["errors"]:
        raise SolidityCompilationError("\n".join(output["errors"]))
    return output


def flatten_sources(output: dict[str, Any]) -> str:
    """Every source file reached by the compilation, imports before importers, as one text.

    Each file is preceded by ``// File: <path>``. Only repeated license and pragma
    lines are dropped, so that the text of each file is otherwise unchanged.
    """
    order: list[str] = []
    seen: set[str] = set()

    def visit(name: str) -> None:
        if name in seen or name not in output["sources"]:
            return
        seen.add(name)
        for node in output["sources"][name]["ast"].get("nodes", []):
            if node["nodeType"] == "ImportDirective":
                visit(node["absolutePath"])
        order.append(name)

    visit(output["entry"])
    order += sorted(set(output["sources"]) - seen)
    headers: set[str] = set()
    parts = []
    for name in order:
        lines = []
        for line in output["contents"].get(name, "").splitlines():
            stripped = line.strip()
            if stripped.startswith(("// SPDX-License-Identifier", "pragma ")):
                if stripped in headers:
                    continue
                headers.add(stripped)
            lines.append(line)
        parts.append(f"// File: {name}\n" + "\n".join(lines).strip("\n"))
    return "\n\n".join(parts) + "\n"


def iter_nodes(node: Any) -> Iterator[dict[str, Any]]:
    if isinstance(node, dict):
        if "nodeType" in node:
            yield node
        for value in node.values():
            yield from iter_nodes(value)
    elif isinstance(node, list):
        for value in node:
            yield from iter_nodes(value)


def iter_direct(node: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for value in node.values():
        if isinstance(value, dict) and "nodeType" in value:
            yield value
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and "nodeType" in item:
                    yield item


def derive(*values: Tags) -> Tags:
    """Taint of a value computed from others; exact-identity tags are lost."""
    merged: set[str] = set()
    for value in values:
        merged |= value
    return frozenset(merged - EXACT)


def join(left: Tags, right: Tags) -> Tags:
    return left if left == right else derive(left, right)


def type_string(node: dict[str, Any] | None) -> str:
    return ((node or {}).get("typeDescriptions") or {}).get("typeString") or ""


def type_identifier(node: dict[str, Any] | None) -> str:
    return ((node or {}).get("typeDescriptions") or {}).get("typeIdentifier") or ""


def clean_type(text: str) -> str:
    return re.sub(r"\s(memory|calldata|storage)( pointer| ref)?", "", text)


def declaration_key(node: dict[str, Any]) -> tuple[str, ...]:
    if node["nodeType"] != "FunctionDefinition":
        return (node["name"],)
    return (node["name"], *(clean_type(type_string(p)) for p in node["parameters"]["parameters"]))


def unwrap(node: dict[str, Any]) -> dict[str, Any]:
    while node["nodeType"] == "TupleExpression" and len(node.get("components", [])) == 1:
        node = node["components"][0]
    return node


def call_expression(node: dict[str, Any]) -> dict[str, Any]:
    expression = node["expression"]
    while expression["nodeType"] == "FunctionCallOptions":
        expression = expression["expression"]
    return expression


EXTERNAL_PREFIXES = (
    ("t_function_baredelegatecall", "delegatecall"),
    ("t_function_barecallcode", "delegatecall"),
    ("t_function_delegatecall", "library"),
    ("t_function_barestaticcall", "low_level"),
    ("t_function_barecall", "low_level"),
    ("t_function_transfer", "ether"),
    ("t_function_send", "ether"),
    ("t_function_creation", "creation"),
    ("t_function_external", "high_level"),
)


def external_kind(node: dict[str, Any]) -> str | None:
    """Kind of external call made by a FunctionCall node, or None."""
    if node["nodeType"] != "FunctionCall" or node.get("kind") != "functionCall":
        return None
    identifier = type_identifier(call_expression(node))
    for prefix, kind in EXTERNAL_PREFIXES:
        if identifier.startswith(prefix):
            return kind
    return None


def returns_success_flag(node: dict[str, Any]) -> bool:
    if node["nodeType"] != "FunctionCall":
        return False
    return type_identifier(call_expression(node)).startswith(("t_function_bare", "t_function_send"))


def is_view_call(identifier: str) -> bool:
    return "_view$" in identifier or "_pure$" in identifier or "staticcall" in identifier


def terminates(node: dict[str, Any] | None) -> bool:
    """True when the statement always reverts (or returns the literal false)."""
    if not node:
        return False
    kind = node["nodeType"]
    if kind in BLOCKS:
        return any(terminates(s) for s in node.get("statements") or [])
    if kind == "IfStatement":
        return terminates(node["trueBody"]) and terminates(node.get("falseBody"))
    if kind in {"RevertStatement", "Throw"}:
        return True
    if kind == "ExpressionStatement":
        expression = node["expression"]
        return expression["nodeType"] == "FunctionCall" and expression["expression"].get("name") == "revert"
    if kind == "Return":
        value = node.get("expression") or {}
        return value.get("nodeType") == "Literal" and value.get("value") == "false"
    return False


def contains_placeholder(node: dict[str, Any] | None) -> bool:
    return any(child["nodeType"] == "PlaceholderStatement" for child in iter_nodes(node or {}))


def arithmetic_direction(node: dict[str, Any]) -> str | None:
    node = unwrap(node)
    if node["nodeType"] == "BinaryOperation":
        return {"-": "dec", "+": "inc"}.get(node["operator"])
    if node["nodeType"] == "FunctionCall":
        expression = call_expression(node)
        name = expression.get("memberName") or expression.get("name") or ""
        return {"sub": "dec", "add": "inc"}.get(name)
    return None


class Project:
    """Indexed view of a solc output."""

    def __init__(self, output: dict[str, Any]) -> None:
        self.output = output
        self.nodes: dict[int, dict[str, Any]] = {}
        self.file_of: dict[int, str] = {}
        self.owner: dict[int, dict[str, Any]] = {}
        self.file_by_index: dict[int, str] = {}
        for name, source in output["sources"].items():
            self.file_by_index[source["id"]] = name
            for node in iter_nodes(source["ast"]):
                if "id" in node:
                    self.nodes[node["id"]] = node
                    self.file_of[node["id"]] = name
                if node["nodeType"] == "ContractDefinition":
                    for child in node["nodes"]:
                        self.owner[child["id"]] = node
        self.bytes = {name: text.encode("utf-8") for name, text in output["contents"].items()}

    @property
    def entry_ast(self) -> dict[str, Any]:
        return self.output["sources"][self.output["entry"]]["ast"]

    def _span(self, node: dict[str, Any]) -> tuple[int, int, str]:
        offset, length, index = (int(part) for part in node.get("src", "0:0:-1").split(":"))
        return offset, length, self.file_by_index.get(index, "")

    def location(self, node: dict[str, Any]) -> dict[str, Any]:
        offset, _, name = self._span(node)
        return {"file": name, "line": self.bytes.get(name, b"")[:offset].count(b"\n") + 1}

    def source_of(self, node: dict[str, Any] | None) -> str:
        if not node:
            return ""
        offset, length, name = self._span(node)
        return self.bytes.get(name, b"")[offset : offset + length].decode("utf-8", "replace")

    def declaration(self, node: dict[str, Any]) -> dict[str, Any]:
        reference = node.get("referencedDeclaration")
        return self.nodes.get(reference, {}) if reference is not None else {}

    def select_contract(self, contract_name: str | None) -> dict[str, Any]:
        candidates = [n for n in self.entry_ast["nodes"] if n["nodeType"] == "ContractDefinition"]
        if contract_name:
            for node in candidates:
                if node["name"] == contract_name:
                    return node
            raise ValueError(f"Contract {contract_name!r} not found in {self.output['entry']}.")
        pool = [n for n in candidates if n["contractKind"] == "contract" and not n.get("abstract")] or candidates
        if not pool:
            raise ValueError("No contract definition found.")
        # The most derived contract is the target; ties go to the last one declared.
        return max(reversed(pool), key=lambda n: len(n["linearizedBaseContracts"]))


class Walker:
    """Walk one entry point in the context of a target contract."""

    def __init__(self, project: Project, linearized: list[int]) -> None:
        self.project = project
        self.linearized = linearized
        self.events: list[dict[str, Any]] = []
        self.guards: list[str] = []
        self.stack: list[int] = []
        self.returns: list[list[list[Tags]]] = []
        self.placeholders: list[Any] = []
        self.unchecked = 0
        self.truncated = False

    def emit(self, kind: str, node: dict[str, Any], **data: Any) -> None:
        if len(self.events) >= MAX_EVENTS:
            self.truncated = True
            return
        self.events.append({"kind": kind, "guards": tuple(self.guards), "where": self.project.location(node), **data})

    # -- calls ----------------------------------------------------------
    def resolve_virtual(self, node: dict[str, Any]) -> dict[str, Any]:
        owner = self.project.owner.get(node["id"])
        if not owner or owner["id"] not in self.linearized:
            return node  # library or free function
        key = declaration_key(node)
        for contract_id in self.linearized:
            for child in self.project.nodes[contract_id]["nodes"]:
                if (
                    child["nodeType"] == node["nodeType"]
                    and child.get("name") == node["name"]
                    and child.get("body")
                    and declaration_key(child) == key
                ):
                    return child
        return node

    def run(self, node: dict[str, Any], arguments: list[Tags]) -> list[Tags]:
        outputs = node["returnParameters"]["parameters"]
        if not node.get("body"):
            return [derive(*arguments)] * max(len(outputs), 1)
        if node["id"] in self.stack or len(self.stack) >= MAX_DEPTH:
            self.truncated = self.truncated or len(self.stack) >= MAX_DEPTH
            return [derive(*arguments)] * max(len(outputs), 1)
        self.stack.append(node["id"])
        env: Env = {}
        for index, parameter in enumerate(node["parameters"]["parameters"]):
            env[parameter["id"]] = arguments[index] if index < len(arguments) else EMPTY
        for parameter in outputs:
            env[parameter["id"]] = EMPTY
        self.returns.append([])
        self.run_modifiers(list(node.get("modifiers") or []), env, lambda: self.exec(node["body"], env))
        collected = self.returns.pop()
        self.stack.pop()
        named = [env.get(p["id"], EMPTY) for p in outputs] or [EMPTY]
        if not collected:
            return named
        result = collected[0]
        for other in collected[1:]:
            result = [join(a, b) for a, b in zip(result, other)]
        return result

    def run_modifiers(self, modifiers: list[dict[str, Any]], env: Env, body: Any) -> None:
        if not modifiers:
            body()
            return
        invocation, rest = modifiers[0], modifiers[1:]
        definition = self.project.declaration(invocation["modifierName"])
        if definition.get("nodeType") != "ModifierDefinition":
            self.run_modifiers(rest, env, body)
            return
        definition = self.resolve_virtual(definition)
        arguments = [self.eval(a, env) for a in invocation.get("arguments") or []]
        self.emit("modifier", invocation, name=definition["name"])
        if not definition.get("body"):
            self.run_modifiers(rest, env, body)
            return
        local: Env = {}
        for index, parameter in enumerate(definition["parameters"]["parameters"]):
            local[parameter["id"]] = arguments[index] if index < len(arguments) else EMPTY
        self.placeholders.append(lambda: self.run_modifiers(rest, env, body))
        self.exec(definition["body"], local)
        self.placeholders.pop()

    # -- statements -----------------------------------------------------
    def exec(self, node: dict[str, Any] | None, env: Env) -> None:
        if not node:
            return
        handler = getattr(self, f"exec_{node['nodeType']}", None)
        if handler:
            handler(node, env)
            return
        for child in iter_direct(node):
            if child["nodeType"].endswith("Statement") or child["nodeType"] in BLOCKS:
                self.exec(child, env)
            else:
                self.eval(child, env)

    def exec_Block(self, node: dict[str, Any], env: Env) -> None:
        for statement in node.get("statements") or []:
            self.exec(statement, env)

    def exec_UncheckedBlock(self, node: dict[str, Any], env: Env) -> None:
        self.unchecked += 1
        self.exec_Block(node, env)
        self.unchecked -= 1

    def exec_PlaceholderStatement(self, node: dict[str, Any], env: Env) -> None:
        if self.placeholders:
            current = self.placeholders.pop()
            current()
            self.placeholders.append(current)

    def exec_VariableDeclarationStatement(self, node: dict[str, Any], env: Env) -> None:
        initial = node.get("initialValue")
        values = self.eval_multi(initial, env) if initial else []
        for index, declaration in enumerate(node["declarations"]):
            if declaration:
                fallback = values[0] if len(values) == 1 else EMPTY
                env[declaration["id"]] = values[index] if index < len(values) else fallback

    def exec_ExpressionStatement(self, node: dict[str, Any], env: Env) -> None:
        expression = node["expression"]
        self.eval(expression, env)
        if returns_success_flag(expression):
            self.emit("unchecked_return", node, text=self.project.source_of(expression)[:100])
        elif external_kind(expression) == "high_level" and type_string(expression) == "bool":
            self.emit("unchecked_return", node, text=self.project.source_of(expression)[:100])

    def exec_Return(self, node: dict[str, Any], env: Env) -> None:
        if node.get("expression"):
            values = self.eval_multi(node["expression"], env)
            if self.returns:
                self.returns[-1].append(values)

    def exec_EmitStatement(self, node: dict[str, Any], env: Env) -> None:
        call = node["eventCall"]
        for argument in call.get("arguments", []):
            self.eval(argument, env)
        expression = call["expression"]
        self.emit("event", node, name=expression.get("name") or expression.get("memberName", ""))

    def exec_RevertStatement(self, node: dict[str, Any], env: Env) -> None:
        return

    def exec_InlineAssembly(self, node: dict[str, Any], env: Env) -> None:
        for child in iter_nodes(node.get("AST") or {}):
            if child["nodeType"] != "YulFunctionCall":
                continue
            name = child["functionName"]["name"]
            if name in {"call", "callcode", "delegatecall"}:
                kind = "low_level" if name == "call" else "delegatecall"
                self.emit("extcall", node, call=kind, name=name, target=EMPTY, view=False, value=False, assembly=True)
            elif name in {"sstore", "selfdestruct"}:
                self.emit("assembly_write" if name == "sstore" else "selfdestruct", node)

    def exec_IfStatement(self, node: dict[str, Any], env: Env) -> None:
        condition, true_body, false_body = node["condition"], node["trueBody"], node.get("falseBody")
        verdict = self.truth(condition, env)
        reads = self.eval_condition(condition, env)
        if verdict is not None:
            self.exec(true_body if verdict else false_body, env)
            return
        if terminates(true_body):
            self.emit_checks(condition, env, False, reads, node)
            self.exec(false_body, env)
            return
        if contains_placeholder(true_body) or (false_body and terminates(false_body)):
            self.emit_checks(condition, env, True, reads, node)
            self.exec(true_body, env)
            return
        left, right = dict(env), dict(env)
        for branch, local, positive in ((true_body, left, True), (false_body, right, False)):
            if not branch:
                continue
            guarded = any(kind == "identity" for kind, _ in self.classify(condition, local, positive))
            self.guards.append("identity" if guarded else "branch")
            self.exec(branch, local)
            self.guards.pop()
        for key in set(left) | set(right):
            env[key] = join(left.get(key, EMPTY), right.get(key, EMPTY))

    def loop(self, node: dict[str, Any], env: Env) -> None:
        if node.get("initializationExpression"):
            self.exec(node["initializationExpression"], env)
        condition = node.get("condition")
        if condition:
            self.eval(condition, env)
            bound = self.loop_bound(condition, env)
            if bound:
                self.emit("loop", node, text=f"bounded by {bound}")
        local = dict(env)
        self.exec(node.get("body"), local)
        if node.get("loopExpression"):
            self.exec(node["loopExpression"], local)
        for key, value in local.items():
            env[key] = join(env.get(key, value), value)

    exec_ForStatement = exec_WhileStatement = exec_DoWhileStatement = loop

    def loop_bound(self, condition: dict[str, Any], env: Env) -> str | None:
        for child in iter_nodes(condition):
            if child["nodeType"] == "MemberAccess" and child["memberName"] == "length":
                if "U" in self.eval_silent(child["expression"], env):
                    return "caller-supplied array"
                if "storage" in type_string(child["expression"]):
                    return "storage array"
            if child["nodeType"] == "Identifier" and "U" in env.get(child.get("referencedDeclaration"), EMPTY):
                return "caller-supplied value"
        return None

    def exec_TryStatement(self, node: dict[str, Any], env: Env) -> None:
        self.eval(node["externalCall"], env)
        for clause in node["clauses"]:
            self.guards.append("branch")
            self.exec(clause["block"], dict(env))
            self.guards.pop()

    # -- expressions ----------------------------------------------------
    def eval_silent(self, node: dict[str, Any], env: Env) -> Tags:
        saved, self.events, truncated = self.events, [], self.truncated
        try:
            return self.eval(node, env)
        finally:
            self.events, self.truncated = saved, truncated

    def eval_condition(self, node: dict[str, Any], env: Env) -> list[str]:
        start = len(self.events)
        self.eval(node, env)
        return sorted({e["var"] for e in self.events[start:] if e["kind"] == "read"})

    def eval(self, node: dict[str, Any] | None, env: Env) -> Tags:
        values = self.eval_multi(node, env)
        return values[0] if len(values) == 1 else derive(*values)

    def eval_multi(self, node: dict[str, Any] | None, env: Env) -> list[Tags]:
        if not node:
            return [EMPTY]
        kind = node["nodeType"]
        if kind == "TupleExpression":
            components = node.get("components", [])
            if len(components) == 1:
                return self.eval_multi(components[0], env)
            return [self.eval(c, env) for c in components] or [EMPTY]
        if kind == "FunctionCall":
            return self.call(node, env)
        if kind == "Literal":
            return [(TRUE if node["value"] == "true" else FALSE) if node.get("kind") == "bool" else EMPTY]
        if kind == "Identifier":
            if node.get("referencedDeclaration") in env:
                return [env[node["referencedDeclaration"]]]
            self.emit_read(node)
            return [EMPTY]
        if kind == "MemberAccess":
            return [self.member(node, env)]
        if kind == "IndexAccess":
            return [derive(self.eval(node["baseExpression"], env), self.eval(node.get("indexExpression"), env))]
        if kind == "Assignment":
            return [self.assign(node, env)]
        if kind == "UnaryOperation":
            value = self.eval(node["subExpression"], env)
            operation = {"++": "inc", "--": "dec", "delete": "delete"}.get(node["operator"])
            if operation:
                self.write(node["subExpression"], env, operation, EMPTY, node)
            if node["operator"] == "!" and value in (TRUE, FALSE):
                return [FALSE if value == TRUE else TRUE]
            return [derive(value)]
        if kind == "Conditional":
            verdict = self.truth(node["condition"], env)
            self.eval(node["condition"], env)
            if verdict is not None:
                return [self.eval(node["trueExpression" if verdict else "falseExpression"], env)]
            return [join(self.eval(node["trueExpression"], env), self.eval(node["falseExpression"], env))]
        return [derive(*[self.eval(child, env) for child in iter_direct(node)])]

    def emit_read(self, node: dict[str, Any]) -> None:
        declaration = self.project.declaration(node)
        if declaration.get("nodeType") == "VariableDeclaration" and declaration.get("stateVariable") and not declaration.get("constant"):
            self.emit("read", node, var=declaration["name"])

    def member(self, node: dict[str, Any], env: Env) -> Tags:
        base, name = node["expression"], node["memberName"]
        root = base.get("name") if base["nodeType"] == "Identifier" else None
        if root == "msg":
            return SENDER if name == "sender" else USER
        if root == "tx" and name == "origin":
            self.emit("tx_origin", node)
            return frozenset({"O"})
        if root == "block":
            if name == "timestamp":
                return frozenset({"B"})
            if name in {"prevrandao", "difficulty", "coinbase"}:
                self.emit("block_value", node, text=f"block.{name}")
            return EMPTY
        value = derive(self.eval(base, env))
        declaration = self.project.declaration(node)
        if declaration.get("nodeType") == "VariableDeclaration" and not declaration.get("stateVariable") and "storage" in type_string(base):
            self.emit("read", node, var=declaration["name"])
        else:
            self.emit_read(node)
        return value

    def assign(self, node: dict[str, Any], env: Env) -> Tags:
        left, right, operator = node["leftHandSide"], node["rightHandSide"], node["operator"]
        values = self.eval_multi(right, env)
        left = unwrap(left)
        targets = left["components"] if left["nodeType"] == "TupleExpression" else [left]
        for index, target in enumerate(targets):
            if not target:
                continue
            value = values[index] if index < len(values) else derive(*values)
            if operator == "=":
                operation = arithmetic_direction(right) or "set"
            else:
                value = derive(value, self.eval(target, env))
                operation = {"+=": "inc", "-=": "dec"}.get(operator, "set")
            self.write(target, env, operation, value, node)
        return values[0] if len(values) == 1 else derive(*values)

    def write(self, target: dict[str, Any], env: Env, operation: str, value: Tags, node: dict[str, Any]) -> None:
        keys: list[Tags] = []
        path: list[str] = []
        member_type = ""
        current = unwrap(target)
        while current["nodeType"] in {"IndexAccess", "MemberAccess"}:
            if current["nodeType"] == "IndexAccess":
                keys.insert(0, self.eval(current.get("indexExpression"), env))
                current = unwrap(current["baseExpression"])
            else:
                path.insert(0, current["memberName"])
                member_type = type_string(current)
                current = unwrap(current["expression"])
        declaration = self.project.declaration(current) if current["nodeType"] == "Identifier" else {}
        data = {"op": operation, "keys": keys, "value": value, "unchecked": self.unchecked > 0}
        if declaration.get("stateVariable"):
            self.emit("write", node, var=declaration["name"], type=type_string(declaration), **data)
        elif current["nodeType"] == "Identifier" and not path and not keys:
            env[current.get("referencedDeclaration")] = value
        elif "storage" in type_string(current) or current["nodeType"] == "FunctionCall":
            # struct reached through a storage pointer (e.g. ERC-7201 namespaced storage)
            name = path[0] if path else current.get("name", "storage")
            self.emit("write", node, var=name, type=member_type or type_string(current), **data)

    def call(self, node: dict[str, Any], env: Env) -> list[Tags]:
        arguments, expression = node.get("arguments", []), node["expression"]
        if node.get("kind") == "typeConversion":
            argument = unwrap(arguments[0])
            if type_string(node).startswith("address") and argument["nodeType"] == "Literal" and argument.get("value") in {"0", "0x0"}:
                return [ZERO]
            return [self.eval(argument, env)]
        if node.get("kind") == "structConstructorCall":
            return [derive(*[self.eval(a, env) for a in arguments])]
        options: list[str] = []
        while expression["nodeType"] == "FunctionCallOptions":
            options.extend(expression.get("names", []))
            for option in expression["options"]:
                self.eval(option, env)
            expression = expression["expression"]
        name = expression.get("name") or expression.get("memberName") or ""

        if expression["nodeType"] == "Identifier" and name in {"require", "assert"} and arguments:
            verdict = self.truth(arguments[0], env)
            reads = self.eval_condition(arguments[0], env)
            if verdict is None:
                self.emit_checks(arguments[0], env, True, reads, node)
            return [EMPTY]
        if expression["nodeType"] == "Identifier" and name in {"selfdestruct", "suicide"}:
            self.emit("selfdestruct", node)

        values = [self.eval(a, env) for a in arguments]
        if name == "ecrecover":
            self.emit("ecrecover", node)
            return [derive(*values, frozenset({"R"}))]
        if name in {"push", "pop"} and expression["nodeType"] == "MemberAccess" and "storage" in type_string(expression["expression"]):
            self.write(expression["expression"], env, "set", derive(*values), node)
            return [EMPTY]

        kind = external_kind(node)
        if kind:
            target = self.eval(expression["expression"], env) if expression["nodeType"] == "MemberAccess" else EMPTY
            self.emit(
                "extcall", node, call=kind, name=name, target=target, view=is_view_call(type_identifier(expression)),
                value="value" in options or kind == "ether", assembly=False,
                text=self.project.source_of(node)[:100],
            )
            return [derive(target, *values)]

        declaration = self.project.declaration(expression)
        if declaration.get("nodeType") == "FunctionDefinition":
            is_super = expression["nodeType"] == "MemberAccess" and expression["expression"].get("name") == "super"
            static = is_super or declaration["visibility"] == "private"
            target_node = declaration if static else self.resolve_virtual(declaration)
            parameters = [p["name"] for p in declaration["parameters"]["parameters"]]
            if node.get("names"):
                by_name = dict(zip(node["names"], values))
                values = [by_name.get(p, EMPTY) for p in parameters if p in by_name]
            if expression["nodeType"] == "MemberAccess" and len(parameters) == len(values) + 1:
                values = [self.eval(expression["expression"], env), *values]  # attached library function
            owner = self.project.owner.get(target_node["id"], {})
            self.emit("call", node, name=name, owner=owner.get("name", ""))
            return self.run(target_node, values) or [EMPTY]
        base = self.eval(expression["expression"], env) if expression["nodeType"] == "MemberAccess" else EMPTY
        return [derive(base, *values)]

    # -- conditions -----------------------------------------------------
    def truth(self, node: dict[str, Any], env: Env) -> bool | None:
        """Three-valued evaluation of a condition from constant tags."""
        node = unwrap(node)
        kind = node["nodeType"]
        if kind == "UnaryOperation" and node["operator"] == "!":
            value = self.truth(node["subExpression"], env)
            return None if value is None else not value
        if kind == "BinaryOperation" and node["operator"] in {"&&", "||"}:
            pair = (self.truth(node["leftExpression"], env), self.truth(node["rightExpression"], env))
            if node["operator"] == "&&":
                return False if False in pair else True if pair == (True, True) else None
            return True if True in pair else False if pair == (False, False) else None
        if kind == "BinaryOperation" and node["operator"] in {"==", "!="}:
            left = self.eval_silent(node["leftExpression"], env)
            right = self.eval_silent(node["rightExpression"], env)
            if left == ZERO and right == ZERO:
                equal = True
            elif (left == ZERO and "M" in right) or (right == ZERO and "M" in left):
                equal = False
            else:
                return None
            return equal if node["operator"] == "==" else not equal
        if kind in {"Identifier", "Literal"}:
            value = self.eval_silent(node, env)
            return True if value == TRUE else False if value == FALSE else None
        return None

    def classify(self, node: dict[str, Any], env: Env, positive: bool) -> list[tuple[str, str]]:
        """Security meaning of a condition that must be ``positive`` to proceed."""
        node = unwrap(node)
        kind = node["nodeType"]
        if kind == "UnaryOperation" and node["operator"] == "!":
            return self.classify(node["subExpression"], env, not positive)
        text = " ".join(self.project.source_of(node).split())[:120]
        if kind == "BinaryOperation" and node["operator"] in {"&&", "||"}:
            return self.classify(node["leftExpression"], env, positive) + self.classify(node["rightExpression"], env, positive)
        if kind == "BinaryOperation" and node["operator"] in {"==", "!="}:
            return self.classify_equality(node, env, (node["operator"] == "==") == positive, text)
        if kind == "BinaryOperation" and node["operator"] in {"<", ">", "<=", ">="}:
            tags = self.eval_silent(node["leftExpression"], env) | self.eval_silent(node["rightExpression"], env)
            found = [("quantity", text)]
            if "S" in tags:
                found.append(("quantity_sender", text))
            if "B" in tags:
                found.append(("deadline", text))
            return found
        tags = self.eval_silent(node, env)
        if "S" in tags and positive and not self.mutating_call(node):
            return [("identity", text)]
        if "R" in tags and positive:
            return [("signature", text)]
        return [("boolean", text)]

    def classify_equality(self, node: dict[str, Any], env: Env, equal: bool, text: str) -> list[tuple[str, str]]:
        left_node, right_node = unwrap(node["leftExpression"]), unwrap(node["rightExpression"])
        for literal, other in ((left_node, right_node), (right_node, left_node)):
            if literal["nodeType"] == "Literal" and literal.get("kind") == "bool":
                return self.classify(other, env, equal == (literal["value"] == "true"))
        left, right = self.eval_silent(left_node, env), self.eval_silent(right_node, env)
        tags = left | right
        if ZERO in (left, right):
            other = right if left == ZERO else left
            if equal:
                return [("absence", text)]
            return [("zero_address", text)] if "U" in other else []
        if not equal:
            return []
        if text.count(".length") >= 2:
            return [("length", text)]
        is_address = type_string(left_node).startswith(("address", "contract"))
        if "O" in tags:
            return [] if "S" in tags else [("tx_origin_auth", text)]
        if is_address and "R" in tags:
            return [("signature", text)]
        if is_address and "S" in tags:
            return [("identity", text)]
        return []

    def mutating_call(self, node: dict[str, Any]) -> bool:
        if node["nodeType"] != "FunctionCall":
            return False
        expression = call_expression(node)
        if external_kind(node):
            return not is_view_call(type_identifier(expression))
        declaration = self.project.declaration(expression)
        return bool(declaration) and declaration.get("stateMutability") not in {"view", "pure"}

    def emit_checks(self, condition: dict[str, Any], env: Env, positive: bool, reads: list[str], node: dict[str, Any]) -> None:
        for kind, text in self.classify(condition, env, positive):
            self.emit("check", node, check=kind, text=text, reads=reads)
