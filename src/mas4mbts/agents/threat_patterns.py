"""Selection and assessment of knowledge base threat patterns.

This module holds no security knowledge: patterns, assets and actors all come
from ``knowledge_base/processed`` and ``knowledge_base/seeds/etm``.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from src.mas4mbts.agents.solidity_ast_analyzer import CONTRACT_SIGNALS, ENTRY_SIGNALS
from src.mas4mbts.knowledge.paths import ERC_PROCESSED_DIR, ETM_SEEDS_DIR, THREAT_PATTERN_PROCESSED_DIR
from src.mas4mbts.utils.json_io import read_json

EXPOSED, UNDETERMINED, MITIGATED = "exposed", "undetermined", "mitigated"
STATUS_ORDER = {EXPOSED: 0, UNDETERMINED: 1, MITIGATED: 2}


def load_patterns(directory: Path | None = None) -> list[dict[str, Any]]:
    paths = sorted((directory or THREAT_PATTERN_PROCESSED_DIR).glob("*.json"))
    return [read_json(path) for path in paths]


@lru_cache(maxsize=None)
def load_vocabulary() -> dict[str, Any]:
    return read_json(ETM_SEEDS_DIR / "etm_vocabulary.json")


def load_standard(erc: str) -> dict[str, Any] | None:
    path = ERC_PROCESSED_DIR / erc.replace("-", "") / "metadata.json"
    return read_json(path) if path.exists() else None


def standard_closure(standards: list[str]) -> list[str]:
    """Declared standards followed by the ones they require (e.g. ERC-4626 requires ERC-20)."""
    closure: list[str] = []
    pending = list(standards)
    while pending:
        erc = pending.pop(0)
        if erc in closure:
            continue
        record = load_standard(erc)
        if record is None and erc not in standards:
            continue
        closure.append(erc)
        pending.extend((record or {}).get("requires", []))
    return closure


def check_pattern_vocabulary(pattern: dict[str, Any]) -> list[str]:
    """Signals used by a pattern that the analyzer never produces."""
    literals = [*pattern["trigger"]["signals_any"], *pattern["trigger"]["signals_all"]]
    for alternative in [*pattern["exposed_if"], *pattern["mitigated_if"]]:
        literals.extend(alternative)
    unknown = []
    for literal in literals:
        name = literal.lstrip("!")
        known = name[9:] in CONTRACT_SIGNALS if name.startswith("contract:") else name in ENTRY_SIGNALS
        if not known:
            unknown.append(literal)
    return unknown


def holds(literal: str, entry: set[str], contract: set[str]) -> bool:
    negated = literal.startswith("!")
    name = literal.lstrip("!")
    present = name[9:] in contract if name.startswith("contract:") else name in entry
    return present != negated


def matching_alternative(alternatives: list[list[str]], entry: set[str], contract: set[str]) -> list[str] | None:
    for alternative in alternatives:
        if all(holds(literal, entry, contract) for literal in alternative):
            return alternative
    return None


def is_triggered(pattern: dict[str, Any], function: dict[str, Any], contract: set[str], has_signals: bool) -> bool:
    trigger = pattern["trigger"]
    name_match = bool(trigger["names"]) and re.search(trigger["names"], function["name"], re.IGNORECASE) is not None
    if not has_signals:
        # Without code signals only explicit entry point names are conclusive.
        return name_match and function["stateMutability"] not in {"view", "pure"}
    signals = set(function["signals"])
    if not all(holds(literal, signals, contract) for literal in trigger["signals_all"]):
        return False
    any_match = any(holds(literal, signals, contract) for literal in trigger["signals_any"])
    if not trigger["names"] and not trigger["signals_any"]:
        return bool(trigger["signals_all"])
    return name_match or any_match


def assess(pattern: dict[str, Any], function: dict[str, Any], contract: set[str], has_signals: bool) -> dict[str, Any]:
    status, rationale = UNDETERMINED, []
    if has_signals:
        signals = set(function["signals"])
        exposed = matching_alternative(pattern["exposed_if"], signals, contract)
        mitigated = matching_alternative(pattern["mitigated_if"], signals, contract)
        if exposed:
            status, rationale = EXPOSED, exposed
        elif mitigated:
            status, rationale = MITIGATED, mitigated
    evidence: list[dict[str, Any]] = []
    for literal in rationale:
        for record in function.get("evidence", {}).get(literal, []):
            if record not in evidence:
                evidence.append(record)
    if status != UNDETERMINED and not evidence and function.get("location"):
        evidence.append({**function["location"], "detail": function["signature"]})
    return {
        "entryPoint": function["signature"],
        "status": status,
        "rationale": rationale,
        "codeEvidence": evidence[:5],
    }


def select_threats(context: dict[str, Any], patterns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Patterns applicable to the contract, with one assessment per entry point."""
    standards = set(standard_closure(context.get("ercStandards") or [context.get("ercStandard", "UNKNOWN")]))
    has_signals = context.get("analysisMethod") == "solc-ast"
    contract = set(context.get("contractSignals", []))
    selected = []
    for pattern in patterns:
        applicable = set(pattern["applicable_to"])
        if "*" not in applicable and not applicable & standards:
            continue
        assessments = [
            assess(pattern, function, contract, has_signals)
            for function in context["functions"]
            if is_triggered(pattern, function, contract, has_signals)
        ]
        if not assessments:
            continue
        # One exposed entry point is enough; a threat is mitigated only if all are.
        status = min((a["status"] for a in assessments), key=STATUS_ORDER.__getitem__)
        selected.append({"pattern": pattern, "status": status, "assessments": assessments})
    severity = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    selected.sort(
        key=lambda s: (STATUS_ORDER[s["status"]], severity[s["pattern"]["vulnerability"]["severity"]], s["pattern"]["id"])
    )
    return selected
