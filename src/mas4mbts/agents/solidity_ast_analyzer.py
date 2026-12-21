"""Security-relevant contract context extracted from the solc AST.

Every ABI entry point (inherited ones included) is walked symbolically. The
observed events are summarized as boolean *signals*, the vocabulary used by the
knowledge base threat patterns. State variables are bound to security roles
through the standard getters, independently of their names.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.mas4mbts.agents.solidity_walker import (
    EMPTY,
    USER,
    ZERO,
    Project,
    Walker,
    clean_type,
    compile_solidity,
    flatten_sources,
    type_string,
)

RECEIVER_HOOKS = {
    "onERC721Received",
    "onERC1155Received",
    "onERC1155BatchReceived",
    "onTransferReceived",
    "tokensReceived",
    "tokensToSend",
}
GUARD_MODIFIERS = {"nonreentrant", "noreentrancy", "noreentrant", "lock"}
INITIALIZER_MODIFIERS = {"initializer", "reinitializer", "onlyinitializing"}

# Security roles of state variables, identified by the getters that expose them.
STATE_ROLE_GETTERS = (
    ("ownership", ("ownerOf(uint256)",)),
    ("balances", ("balanceOf(address)", "balanceOf(address,uint256)")),
    ("allowances", ("allowance(address,address)",)),
    ("supply", ("totalSupply()", "totalSupply(uint256)")),
    ("token_approvals", ("getApproved(uint256)",)),
    ("operator_approvals", ("isApprovedForAll(address,address)", "isOperatorFor(address,address)")),
    ("metadata", ("tokenURI(uint256)", "uri(uint256)", "name()", "symbol()", "contractURI()")),
)

# Closed vocabulary: patterns may only refer to these signals.
ENTRY_SIGNALS = {
    "absence_check", "clears_token_approval", "address_parameter", "adjusts_allowance", "analysis_truncated", "array_parameter", "assembly_storage_write",
    "burns_token", "call_to_caller_supplied_target", "caller_authorized", "caller_authorized_in_branch",
    "consumes_allowance", "consumes_nonce", "creates_tokens", "credits_account", "deadline_check",
    "debits_arbitrary_account", "debits_caller", "delegatecall", "delegatecall_caller_target", "destroys_tokens",
    "emits_approval_event", "emits_event", "emits_transfer_event", "external_call", "external_token_transfer",
    "external_view_call", "increases_supply", "initializer", "inherited_from_library", "length_check",
    "low_level_call", "modifies_token_state", "moves_tokens", "multiple_array_parameters",
    "no_caller_authorization", "overwrites_allowance", "overwrites_balance", "pausable", "payable",
    "receiver_hook_call", "recovers_signature", "reentrancy_guard", "selfdestruct", "sender_quantity_check",
    "sends_ether", "signature_check", "state_changing", "state_write_after_external_call", "supply_bound_check",
    "tx_origin_auth", "unbounded_loop", "unchecked_arithmetic_write", "unchecked_call_return",
    "unguarded_access_control_write", "unguarded_configuration_write", "unguarded_credit", "unguarded_debit",
    "unguarded_ether_transfer", "unguarded_ownership_write", "unguarded_selfdestruct",
    "unguarded_token_approval", "uses_block_value", "uses_safe_token_library", "uses_tx_origin",
    "virtual_share_offset", "writes_access_control", "writes_allowance", "writes_configuration",
    "writes_foreign_allowance", "writes_foreign_operator_approval", "writes_operator_approval",
    "writes_supply", "writes_token_approval", "writes_token_ownership", "zero_address_check",
}
CONTRACT_SIGNALS = {
    "accepts_ether", "assets_from_token_balance", "can_send_ether", "has_privileged_functions",
    "initializers_disabled", "pausable_contract", "relative_allowance_functions", "transferable_privilege",
    "two_step_ownership", "upgradeable", "virtual_shares",
}


def abi_types(node: dict[str, Any]) -> list[str]:
    types = []
    for parameter in node["parameters"]["parameters"]:
        text = clean_type(type_string(parameter)).replace(" payable", "")
        types.append("address" if text.startswith("contract ") else text)
    return types


def entry_functions(project: Project, contract: dict[str, Any]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    """(signature, ABI entry, implementing AST node) for every ABI function."""
    abi = project.output["contracts"][project.file_of[contract["id"]]][contract["name"]]["abi"]
    functions: dict[tuple[str, int], list[dict[str, Any]]] = {}
    getters: dict[str, dict[str, Any]] = {}
    for contract_id in contract["linearizedBaseContracts"]:
        for child in project.nodes[contract_id]["nodes"]:
            if child["nodeType"] == "FunctionDefinition" and child["kind"] == "function":
                if child["visibility"] in {"public", "external"} and child.get("body"):
                    functions.setdefault((child["name"], len(child["parameters"]["parameters"])), []).append(child)
            elif child["nodeType"] == "VariableDeclaration" and child.get("visibility") == "public":
                getters.setdefault(child["name"], child)
    result = []
    for entry in abi:
        if entry["type"] != "function":
            continue
        types = [item["type"] for item in entry["inputs"]]
        candidates = functions.get((entry["name"], len(types)), [])
        node = next((c for c in candidates if abi_types(c) == types), None)
        node = node or (candidates[0] if candidates else getters.get(entry["name"]))
        if node is not None:
            result.append((f"{entry['name']}({','.join(types)})", entry, node))
    return result


def walk_entry(project: Project, contract: dict[str, Any], node: dict[str, Any]) -> Walker:
    walker = Walker(project, contract["linearizedBaseContracts"])
    if node["nodeType"] == "VariableDeclaration":
        walker.emit("read", node, var=node["name"])
    else:
        walker.run(node, [USER] * len(node["parameters"]["parameters"]))
    return walker


def bind_state_roles(walks: dict[str, Walker]) -> dict[str, str]:
    roles: dict[str, str] = {}
    for role, signatures in STATE_ROLE_GETTERS:
        for signature in signatures:
            if signature in walks:
                for event in walks[signature].events:
                    if event["kind"] == "read":
                        roles.setdefault(event["var"], role)
    for walker in walks.values():
        for event in walker.events:
            if event["kind"] == "check" and event["check"] in {"identity", "tx_origin_auth"}:
                for variable in event["reads"]:
                    roles.setdefault(variable, "access_control")
            elif event["kind"] == "write":
                if "nonce" in event["var"].lower():
                    roles.setdefault(event["var"], "nonces")
                elif re.search(r"owner|admin|minter|role|operator|authori[sz]ed", event["var"], re.I):
                    if re.match(r"address|mapping\(address => bool|mapping\(bytes32 => struct AccessControl", event["type"]):
                        roles.setdefault(event["var"], "access_control")
    return roles


class SignalCollector:
    """Summarize the events of one entry point as signals with code evidence."""

    def __init__(self, walker: Walker, entry: dict[str, Any], node: dict[str, Any], roles: dict[str, str], library: bool) -> None:
        self.walker = walker
        self.roles = roles
        self.signals: set[str] = set()
        self.evidence: dict[str, list[dict[str, Any]]] = {}
        self.identity = False
        self.call_seen = False
        inputs = [item["type"] for item in entry["inputs"]]
        arrays = sum(t.endswith("]") for t in inputs)
        for condition, signal in (
            (entry["stateMutability"] in {"nonpayable", "payable"}, "state_changing"),
            (entry["stateMutability"] == "payable", "payable"),
            (arrays >= 1, "array_parameter"),
            (arrays >= 2, "multiple_array_parameters"),
            ("address" in inputs, "address_parameter"),
            (library, "inherited_from_library"),
            (walker.truncated, "analysis_truncated"),
        ):
            if condition:
                self.signals.add(signal)
        for event in walker.events:
            handler = getattr(self, f"on_{event['kind']}", None)
            if handler:
                handler(event)
        self.finish()

    def add(self, signal: str, event: dict[str, Any] | None = None) -> None:
        self.signals.add(signal)
        if event:
            record = dict(event["where"])
            detail = event.get("text") or event.get("var") or event.get("name")
            if detail:
                record["detail"] = detail
            bucket = self.evidence.setdefault(signal, [])
            if record not in bucket and len(bucket) < 3:
                bucket.append(record)

    def authorized(self, event: dict[str, Any]) -> bool:
        return self.identity or "identity" in event["guards"]

    def on_modifier(self, event: dict[str, Any]) -> None:
        name = event["name"].lower()
        if name in GUARD_MODIFIERS:
            self.add("reentrancy_guard", event)
        elif name == "whennotpaused":
            self.add("pausable", event)
        elif name in INITIALIZER_MODIFIERS:
            self.add("initializer", event)

    def on_check(self, event: dict[str, Any]) -> None:
        check = event["check"]
        if check == "identity":
            # A check inside an undecided branch does not protect the whole function.
            if event["guards"]:
                self.add("caller_authorized_in_branch", event)
            else:
                self.identity = True
                self.add("caller_authorized", event)
        elif check == "quantity":
            read_roles = {self.roles.get(v) for v in event["reads"]}
            if "supply" in read_roles and "balances" not in read_roles:
                self.add("supply_bound_check", event)
        else:
            signal = {
                "zero_address": "zero_address_check",
                "absence": "absence_check",
                "length": "length_check",
                "signature": "signature_check",
                "deadline": "deadline_check",
                "tx_origin_auth": "tx_origin_auth",
                "quantity_sender": "sender_quantity_check",
            }.get(check)
            if signal:
                self.add(signal, event)

    def on_write(self, event: dict[str, Any]) -> None:
        if event["unchecked"] and not event["where"]["file"].startswith("@"):
            # Unchecked blocks of audited dependencies are not attributed to the contract.
            self.add("unchecked_arithmetic_write", event)
        if self.call_seen:
            self.add("state_write_after_external_call", event)
        role = self.roles.get(event["var"])
        if role is None and event["type"].startswith("mapping(address => mapping(address => uint"):
            role = "allowances"
        handler = getattr(self, f"write_{role}", self.write_configuration)
        handler(event)

    def write_balances(self, event: dict[str, Any]) -> None:
        self.add("modifies_token_state", event)
        keys = event["keys"]
        holder_first = event["type"].startswith("mapping(address => mapping(uint")
        holder = (keys[0] if holder_first else keys[-1]) if keys else EMPTY
        if event["op"] == "dec":
            if "S" in holder and "U" not in holder:
                self.add("debits_caller", event)
            else:
                self.add("debits_arbitrary_account", event)
                if not self.authorized(event):
                    self.add("unguarded_debit", event)
        elif event["op"] == "inc":
            self.add("credits_account", event)
            if not self.authorized(event):
                self.add("unguarded_credit", event)
        else:
            self.add("overwrites_balance", event)

    def write_ownership(self, event: dict[str, Any]) -> None:
        self.add("modifies_token_state", event)
        self.add("writes_token_ownership", event)
        if event["value"] == ZERO or event["op"] == "delete":
            self.add("burns_token", event)
        if not self.authorized(event):
            self.add("unguarded_ownership_write", event)

    def write_allowances(self, event: dict[str, Any]) -> None:
        self.add("writes_allowance", event)
        keys = event["keys"]
        if len(keys) < 2:
            return
        owner, spender = keys[0], keys[1]
        if "S" in spender and "S" not in owner:
            self.add("consumes_allowance", event)
        elif "S" in owner:
            self.add("overwrites_allowance" if event["op"] == "set" else "adjusts_allowance", event)
        elif not self.authorized(event) and "signature_check" not in self.signals:
            self.add("writes_foreign_allowance", event)

    def write_operator_approvals(self, event: dict[str, Any]) -> None:
        self.add("writes_operator_approval", event)
        if event["keys"] and "S" not in event["keys"][0] and not self.authorized(event):
            self.add("writes_foreign_operator_approval", event)

    def write_token_approvals(self, event: dict[str, Any]) -> None:
        if event["value"] == ZERO or event["op"] == "delete":
            self.add("clears_token_approval", event)
            return
        self.add("writes_token_approval", event)
        if not self.authorized(event):
            self.add("unguarded_token_approval", event)

    def write_supply(self, event: dict[str, Any]) -> None:
        self.add("writes_supply", event)
        if event["op"] == "inc":
            self.add("increases_supply", event)

    def write_access_control(self, event: dict[str, Any]) -> None:
        self.add("writes_access_control", event)
        own_entry = any("S" in key for key in event["keys"])
        if not self.authorized(event) and not own_entry:
            self.add("unguarded_access_control_write", event)

    def write_nonces(self, event: dict[str, Any]) -> None:
        self.add("consumes_nonce", event)

    def write_configuration(self, event: dict[str, Any]) -> None:
        self.add("writes_configuration", event)
        own_entry = any("S" in key for key in event["keys"])
        if not self.authorized(event) and not own_entry:
            self.add("unguarded_configuration_write", event)

    def on_extcall(self, event: dict[str, Any]) -> None:
        if event["call"] == "delegatecall":
            self.add("delegatecall", event)
            if "U" in event["target"]:
                self.add("delegatecall_caller_target", event)
            return
        if event["call"] in {"creation", "library"}:
            return
        if event["view"]:
            self.add("external_view_call", event)
            return
        self.call_seen = True
        self.add("external_call", event)
        if event["name"] in RECEIVER_HOOKS:
            self.add("receiver_hook_call", event)
        if event["target"] & {"U", "S"}:
            self.add("call_to_caller_supplied_target", event)
        if event["call"] == "low_level":
            self.add("low_level_call", event)
        if event["value"]:
            self.add("sends_ether", event)
            if not self.authorized(event):
                self.add("unguarded_ether_transfer", event)
        if event["call"] == "high_level" and event["name"] in {"transfer", "transferFrom", "safeTransfer", "safeTransferFrom"}:
            self.add("external_token_transfer", event)

    def on_call(self, event: dict[str, Any]) -> None:
        if event["owner"].startswith("SafeERC20"):
            self.add("uses_safe_token_library", event)
            self.add("external_token_transfer", event)
        if event["name"] == "_decimalsOffset":
            self.add("virtual_share_offset", event)

    def on_unchecked_return(self, event: dict[str, Any]) -> None:
        self.add("unchecked_call_return", event)

    def on_tx_origin(self, event: dict[str, Any]) -> None:
        self.add("uses_tx_origin", event)

    def on_ecrecover(self, event: dict[str, Any]) -> None:
        self.add("recovers_signature", event)

    def on_loop(self, event: dict[str, Any]) -> None:
        self.add("unbounded_loop", event)

    def on_block_value(self, event: dict[str, Any]) -> None:
        self.add("uses_block_value", event)

    def on_assembly_write(self, event: dict[str, Any]) -> None:
        self.add("assembly_storage_write", event)

    def on_selfdestruct(self, event: dict[str, Any]) -> None:
        self.add("selfdestruct", event)
        if not self.authorized(event):
            self.add("unguarded_selfdestruct", event)

    def on_event(self, event: dict[str, Any]) -> None:
        self.add("emits_event")
        if event["name"] in {"Transfer", "TransferSingle", "TransferBatch"}:
            self.add("emits_transfer_event")
        if event["name"] in {"Approval", "ApprovalForAll"}:
            self.add("emits_approval_event")

    def finish(self) -> None:
        signals = self.signals
        if "initializer" in signals:
            signals -= {"unguarded_configuration_write", "unguarded_access_control_write"}
        debit = bool(signals & {"debits_caller", "debits_arbitrary_account"})
        credit = "credits_account" in signals
        if credit and not debit:
            signals.add("creates_tokens")
        elif debit and not credit:
            signals.add("destroys_tokens")
        elif debit and credit:
            signals.add("moves_tokens")
        if "writes_token_ownership" in signals and "burns_token" not in signals and not debit and not credit:
            signals.add("moves_tokens")
        if "state_changing" in signals and "caller_authorized" not in signals:
            signals.add("no_caller_authorization")
        unknown = signals - ENTRY_SIGNALS
        if unknown:
            raise AssertionError(f"Signals missing from ENTRY_SIGNALS: {sorted(unknown)}")


def contract_signals(project: Project, contract: dict[str, Any], entries: dict[str, set[str]], walks: dict[str, Walker]) -> set[str]:
    observed: set[str] = set().union(*entries.values()) if entries else set()
    names = {signature.split("(")[0] for signature in entries}
    bases = [project.nodes[i] for i in contract["linearizedBaseContracts"]]
    base_names = {node["name"] for node in bases}
    members = [child for base in bases for child in base["nodes"] if child["nodeType"] == "FunctionDefinition"]
    constructors = [project.source_of(m) for m in members if m["kind"] == "constructor"]
    payable_fallback = any(m["kind"] in {"receive", "fallback"} and m["stateMutability"] == "payable" for m in members)
    asset_walk = walks.get("totalAssets()")
    result = {
        "relative_allowance_functions": {"increaseAllowance", "decreaseAllowance"} <= names,
        "two_step_ownership": "acceptOwnership" in names,
        "transferable_privilege": bool({"transferOwnership", "setOwner", "changeOwner"} & names),
        "pausable_contract": "pausable" in observed,
        "upgradeable": "Initializable" in base_names or any(n.endswith("Upgradeable") for n in base_names),
        "initializers_disabled": any(re.search(r"_disableInitializers\(\)|\binitializer\b", text) for text in constructors),
        "accepts_ether": payable_fallback or "payable" in observed,
        "can_send_ether": "sends_ether" in observed,
        "virtual_shares": "virtual_share_offset" in observed,
        "has_privileged_functions": "caller_authorized" in observed,
        "assets_from_token_balance": bool(
            asset_walk and any(e["kind"] == "extcall" and e["name"] == "balanceOf" for e in asset_walk.events)
        ),
    }
    return {signal for signal, present in result.items() if present}


def analyze_contract(
    path: Path, contract_name: str | None = None, soljson: Path | None = None, solc_version: str | None = None
) -> dict[str, Any]:
    """Compile and analyze a contract. Raises SolidityCompilationError."""
    project = Project(compile_solidity(path, soljson, solc_version))
    contract = project.select_contract(contract_name)
    entries = entry_functions(project, contract)
    walks = {signature: walk_entry(project, contract, node) for signature, _, node in entries}
    roles = bind_state_roles(walks)

    functions: list[dict[str, Any]] = []
    signal_map: dict[str, set[str]] = {}
    for signature, entry, node in entries:
        walker = walks[signature]
        location = project.location(node)
        library = location["file"].startswith("@")
        collector = SignalCollector(walker, entry, node, roles, library)
        signal_map[signature] = collector.signals
        owner = project.owner[node["id"]]
        events = walker.events
        functions.append(
            {
                "name": entry["name"],
                "signature": signature,
                "visibility": node.get("visibility", "public"),
                "stateMutability": entry["stateMutability"],
                "modifiers": sorted({e["name"] for e in events if e["kind"] == "modifier"}),
                "definedIn": owner["name"],
                "inherited": owner["id"] != contract["id"],
                "location": location,
                "reads": sorted({e["var"] for e in events if e["kind"] == "read"}),
                "writes": sorted({e["var"] for e in events if e["kind"] == "write"}),
                "emits": sorted({e["name"] for e in events if e["kind"] == "event"}),
                "signals": sorted(collector.signals),
                "evidence": collector.evidence,
            }
        )
    pragma = next((n for n in project.entry_ast["nodes"] if n["nodeType"] == "PragmaDirective" and n["literals"][0] == "solidity"), None)
    state_variables = [
        {
            "name": child["name"],
            "type": type_string(child),
            "role": roles.get(child["name"], "configuration"),
            "definedIn": project.nodes[contract_id]["name"],
        }
        for contract_id in contract["linearizedBaseContracts"]
        for child in project.nodes[contract_id]["nodes"]
        if child["nodeType"] == "VariableDeclaration" and child.get("stateVariable") and not child.get("constant")
    ]
    return {
        "analysisMethod": "solc-ast",
        "solcVersion": project.output["solcVersion"],
        "contractName": contract["name"],
        "compilerVersion": "".join(pragma["literals"][1:]) if pragma else "N/A",
        "inheritance": [project.nodes[i]["name"] for i in contract["linearizedBaseContracts"][1:]],
        "imports": sorted(n["file"] for n in project.entry_ast["nodes"] if n["nodeType"] == "ImportDirective"),
        "functions": functions,
        "stateVariables": state_variables,
        "stateRoles": dict(sorted(roles.items())),
        "contractSignals": sorted(contract_signals(project, contract, signal_map, walks)),
        "flattenedSource": flatten_sources(project.output),
    }
