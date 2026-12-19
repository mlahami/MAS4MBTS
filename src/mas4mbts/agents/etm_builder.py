"""Build ETM instances from the contract context and the knowledge base."""

from __future__ import annotations

import re
from typing import Any

from src.mas4mbts.agents.threat_patterns import (
    load_patterns,
    load_standard,
    load_vocabulary,
    select_threats,
    standard_closure,
)
from src.mas4mbts.knowledge.hybrid_retriever import load_documents, retrieve


class Relations:
    """Ordered set of typed relations."""

    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []
        self.seen: set[tuple[str, str, str]] = set()

    def add(self, relation_type: str, source: str, target: str) -> None:
        key = (relation_type, source, target)
        if key not in self.seen:
            self.seen.add(key)
            self.items.append({"type": relation_type, "from": source, "to": target})


def collect_assets(context: dict[str, Any], standards: list[str], target_roles: set[str]) -> list[dict[str, Any]]:
    """Assets of the standards, completed with the common ones present in the contract."""
    assets: dict[str, dict[str, Any]] = {}
    for erc in standards:
        for asset in (load_standard(erc) or {}).get("assets", []):
            assets.setdefault(asset.get("role", asset["name"]), {**asset, "role": asset.get("role", asset["name"])})
    roles = set(context.get("stateRoles", {}).values())
    roles |= {v["role"] for v in context.get("stateVariables", []) if isinstance(v, dict)}
    signals = set(context.get("contractSignals", []))
    if signals & {"accepts_ether", "can_send_ether"}:
        roles.add("ether")
    unknown_state = context.get("analysisMethod") != "solc-ast"
    for asset in load_vocabulary()["common_assets"]:
        if asset["role"] in target_roles and (unknown_state or asset["role"] in roles):
            assets.setdefault(asset["role"], asset)
    return list(assets.values())


def asset_usage(function: dict[str, Any], asset: dict[str, Any], state_roles: dict[str, str]) -> str | None:
    """Relation between an entry point and an asset, derived from the code."""
    role = asset["role"]
    signals = set(function.get("signals", []))
    if any(state_roles.get(v) == role for v in function.get("writes", [])) or signals & set(asset.get("modified_by", [])):
        return "modifies"
    if any(state_roles.get(v) == role for v in function.get("reads", [])):
        return "accesses"
    if asset.get("accessors") and re.search(asset["accessors"], function["name"]):
        return "accesses"
    return None


def source_note(document_id: str, documents: dict[str, dict[str, Any]], origin: str, quote: str = "") -> dict[str, str]:
    document = documents.get(document_id, {})
    note = {
        "documentId": document_id,
        "title": document.get("title", ""),
        "sourcePath": document.get("metadata", {}).get("path", ""),
        "origin": origin,
    }
    if quote:
        note["quote"] = quote
    return note


def retrieved_support(pattern: dict[str, Any], cited: set[str], standards: list[str], k: int = 8) -> list[dict[str, Any]]:
    """Retrieved vulnerability records that share a precise weakness identifier with the pattern."""
    query = f"{pattern['name']} {pattern['description']} {pattern['vulnerability']['name']}"
    support = []
    for hit in retrieve(query, k=k, erc=standards, kind="vulnerability"):
        metadata = hit["metadata"]
        same_swc = pattern["swc"] != "N/A" and metadata.get("swc") == pattern["swc"]
        same_owasp = metadata.get("owasp") == pattern["owasp"]
        same_cwe = metadata.get("cwe") == pattern["cwe"]
        if hit["document_id"] not in cited and (same_swc or same_owasp or same_cwe):
            support.append(hit)
            cited.add(hit["document_id"])
    return support


def build_threat_model(context: dict[str, Any], patterns: list[dict[str, Any]] | None = None, use_retrieval: bool = True) -> dict[str, Any]:
    """Instantiate the ETM for one contract. Without patterns no threat is produced."""
    patterns = load_patterns() if patterns is None else patterns
    vocabulary = load_vocabulary()
    documents = load_documents()
    selected = select_threats(context, patterns)
    # Detected standards are those the contract implements: they are declared in the model.
    # Considered standards add the ones their specifications require: they only select patterns.
    detected = context.get("ercStandards") or [context.get("ercStandard", "UNKNOWN")]
    standards = standard_closure(detected)
    relations = Relations()
    erc_standards = []
    for name in detected:
        record = load_standard(name) or {}
        identifier = name.replace("-", "")
        erc_standards.append(
            {
                "id": identifier,
                "name": name,
                "version": record.get("eip", "N/A"),
                "description": record.get("summary") or f"{name} is not described in the knowledge base.",
            }
        )
        relations.add("defines", identifier, "SC1")

    target_roles = {role for item in selected for role in item["pattern"]["assets"]}
    asset_records = collect_assets(context, standards, target_roles)
    assets, asset_by_role = [], {}
    for index, asset in enumerate(asset_records, start=1):
        identifier = f"A{index}"
        asset_by_role[asset["role"]] = identifier
        assets.append({"id": identifier, "assetName": asset["name"], "assetType": asset["type"], "criticality": asset["criticality"].capitalize()})
        relations.add("protects", "SC1", identifier)

    entry_points, entry_by_signature = [], {}
    state_roles = context.get("stateRoles", {})
    for index, function in enumerate(context["functions"], start=1):
        identifier = f"EP{index}"
        entry_by_signature[function["signature"]] = identifier
        entry_points.append(
            {
                "id": identifier,
                "functionName": function["signature"],
                "visibility": function["visibility"],
                "operationType": function.get("operationType", "Contract interaction"),
                "stateMutability": function["stateMutability"],
                "definedIn": function.get("definedIn", context["contractName"]),
            }
        )
        relations.add("exposes", "SC1", identifier)
        for asset in asset_records:
            usage = asset_usage(function, asset, state_roles)
            if usage:
                relations.add(usage, identifier, asset_by_role[asset["role"]])

    privileged = any("caller_authorized" in f.get("signals", []) for f in context["functions"])
    actor_keys = {"asset_holder", "external_attacker"} | {item["pattern"]["actor"] for item in selected}
    if privileged and "access_control" in asset_by_role:
        actor_keys.add("administrator")
    actors, actor_by_key, trust_levels, trust_by_key = [], {}, [], {}
    for actor in vocabulary["actors"]:
        if actor["key"] not in actor_keys:
            continue
        identifier = f"ACT{len(actors) + 1}"
        actor_by_key[actor["key"]] = identifier
        actors.append({"id": identifier, "actorName": actor["actorName"], "actorType": actor["actorType"]})
        if actor["trust"] not in trust_by_key:
            level = next(level for level in vocabulary["trust_levels"] if level["key"] == actor["trust"])
            trust_by_key[actor["trust"]] = f"TL{len(trust_levels) + 1}"
            trust_levels.append({"id": trust_by_key[actor["trust"]], "levelName": level["levelName"], "permissions": level["permissions"]})
        relations.add("interactsWith", "SC1", identifier)
        relations.add("has", identifier, trust_by_key[actor["trust"]])

    threats, vulnerabilities, countermeasures, properties, objectives = [], [], [], [], []
    for index, item in enumerate(selected, start=1):
        pattern = item["pattern"]
        pattern_note = source_note(f"threat_pattern:{pattern['id']}", documents, "pattern")
        notes = [source_note(e["document"], documents, "curated", e.get("quote", "")) for e in pattern["evidence"]]
        applicable = [n for n in notes if not n["documentId"].startswith("erc:") or f"ERC-{n['documentId'][7:]}" in standards]
        weakness = [n for n in applicable if n["documentId"].startswith("vulnerability:")]
        normative = [n for n in applicable if n["documentId"].startswith("erc:")]
        if use_retrieval:
            cited = {n["documentId"] for n in notes}
            for hit in retrieved_support(pattern, cited, standards):
                weakness.append(source_note(hit["document_id"], documents, "retrieved"))
        threat, vulnerability, countermeasure = f"T{index}", f"V{index}", f"CM{index}"
        security_property, objective = f"SP{index}", f"TO{index}"
        threats.append(
            {
                "id": threat,
                "threatName": pattern["name"],
                "description": pattern["description"],
                "STRIDECategory": pattern["stride"],
                "status": item["status"],
                "patternId": pattern["id"],
                "assessments": item["assessments"],
                "knowledgeSources": [pattern_note, *normative, *weakness],
            }
        )
        vulnerabilities.append(
            {
                "id": vulnerability,
                "vulnerabilityName": pattern["vulnerability"]["name"],
                "category": pattern["vulnerability"]["category"],
                "severity": pattern["vulnerability"]["severity"],
                "CWE": pattern["cwe"],
                "SWC": pattern["swc"],
                "OWASP": pattern["owasp"],
                "knowledgeSources": weakness or [pattern_note],
            }
        )
        countermeasures.append(
            {
                "id": countermeasure,
                "countermeasureName": pattern["countermeasure"]["name"],
                "description": pattern["countermeasure"]["description"],
                "knowledgeSources": [pattern_note, *[n for n in weakness if n["origin"] == "curated"]],
            }
        )
        properties.append(
            {
                "id": security_property,
                "propertyName": pattern["security_property"]["name"],
                "description": pattern["security_property"]["description"],
                "knowledgeSources": normative or [pattern_note],
            }
        )
        objectives.append(
            {
                "id": objective,
                "objectiveName": pattern["test_objective"]["name"],
                "expectedBehavior": pattern["test_objective"]["expected"],
                "knowledgeSources": [pattern_note],
            }
        )
        for assessment in item["assessments"]:
            relations.add("mayTrigger", entry_by_signature[assessment["entryPoint"]], threat)
        relations.add("performedBy", threat, actor_by_key[pattern["actor"]])
        for role in pattern["assets"]:
            if role in asset_by_role:
                relations.add("targets", threat, asset_by_role[role])
                relations.add("protects", security_property, asset_by_role[role])
        relations.add("exploits", threat, vulnerability)
        relations.add("mitigatedBy", threat, countermeasure)
        relations.add("violates", threat, security_property)
        relations.add("validatedBy", threat, objective)
        relations.add("verifies", objective, security_property)

    return {
        "ercStandards": erc_standards,
        "smartContract": {
            "id": "SC1",
            "contractName": context["contractName"],
            "address": context.get("address", "N/A"),
            "compilerVersion": context.get("compilerVersion", "N/A"),
        },
        "actors": actors,
        "trustLevels": trust_levels,
        "assets": assets,
        "entryPoints": entry_points,
        "vulnerabilities": vulnerabilities,
        "threats": threats,
        "countermeasures": countermeasures,
        "securityProperties": properties,
        "testObjectives": objectives,
        "relations": relations.items,
        "generation": {
            "mode": "knowledge",
            "analysisMethod": context.get("analysisMethod", "unknown"),
            "consideredStandards": standards,
            "warnings": context.get("analysisWarnings", []),
        },
    }
