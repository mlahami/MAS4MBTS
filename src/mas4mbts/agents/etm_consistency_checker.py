"""Schema and well-formedness checks for ETM instances.

Constraint identifiers match ``schemas/etm_constraints.ocl``.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

from src.mas4mbts.knowledge.hybrid_retriever import load_documents
from src.mas4mbts.knowledge.paths import PROJECT_ROOT
from src.mas4mbts.utils.json_io import read_json, write_json

SCHEMA_PATH = PROJECT_ROOT / "src" / "mas4mbts" / "schemas" / "etm_schema.json"

SECTIONS = {
    "actors": "Actor",
    "trustLevels": "TrustLevel",
    "assets": "Asset",
    "entryPoints": "EntryPoint",
    "vulnerabilities": "Vulnerability",
    "threats": "Threat",
    "countermeasures": "Countermeasure",
    "securityProperties": "SecurityProperty",
    "testObjectives": "TestObjective",
}

# The associations of the metamodel: type -> admissible (source class, target class).
RELATION_TYPES: dict[str, set[tuple[str, str]]] = {
    "defines": {("ERCStandard", "SmartContract")},
    "exposes": {("SmartContract", "EntryPoint")},
    "interactsWith": {("SmartContract", "Actor")},
    "protects": {("SmartContract", "Asset"), ("SecurityProperty", "Asset")},
    "mayTrigger": {("EntryPoint", "Threat")},
    "performedBy": {("Threat", "Actor")},
    "has": {("Actor", "TrustLevel")},
    "accesses": {("EntryPoint", "Asset")},
    "modifies": {("EntryPoint", "Asset")},
    "targets": {("Threat", "Asset")},
    "exploits": {("Threat", "Vulnerability")},
    "mitigatedBy": {("Threat", "Countermeasure")},
    "violates": {("Threat", "SecurityProperty")},
    "validatedBy": {("Threat", "TestObjective")},
    "verifies": {("TestObjective", "SecurityProperty")},
}


def normalize_model(model: Any) -> Any:
    """Accept models of the former format, which declared a single ``ercStandard`` object."""
    if isinstance(model, dict) and "ercStandard" in model and "ercStandards" not in model:
        model = {("ercStandards" if key == "ercStandard" else key): ([value] if key == "ercStandard" else value) for key, value in model.items()}
    return model


@lru_cache(maxsize=1)
def schema_validator() -> Any:
    from jsonschema import Draft202012Validator

    return Draft202012Validator(read_json(SCHEMA_PATH))


def schema_errors(model: Any) -> list[str]:
    errors = sorted(schema_validator().iter_errors(model), key=lambda e: list(map(str, e.absolute_path)))
    return [f"/{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}" for e in errors]


def canonical(text: str) -> str:
    """Whitespace and comment markers are not significant in quotes."""
    text = re.sub(r"///|@dev|@notice", " ", text)
    return " ".join(text.split()).lower()


@lru_cache(maxsize=None)
def document_text(document_id: str) -> str:
    """Text a quote may come from: the document itself and the normative text of an ERC."""
    documents = load_documents()
    parts = [document_id, f"{document_id}:specification", f"{document_id}:security_considerations"]
    return canonical(" ".join(documents[part]["text"] for part in parts if part in documents))


def quote_is_verbatim(document_id: str, quote: str) -> bool:
    return canonical(quote) in document_text(document_id)


@lru_cache(maxsize=1)
def known_identifiers() -> dict[str, set[str]]:
    known: dict[str, set[str]] = {"CWE": set(), "SWC": set(), "OWASP": set()}
    for document in load_documents().values():
        if document["kind"] == "vulnerability":
            for field in known:
                known[field].add(document["metadata"].get(field.lower(), ""))
    return known


class Graph:
    """Relations of a model indexed by type."""

    def __init__(self, model: dict[str, Any]) -> None:
        self.classes: dict[str, str] = {}
        self.duplicates: list[str] = []
        for section, class_name in SECTIONS.items():
            for item in model[section]:
                self.register(item["id"], class_name)
        self.register(model["smartContract"]["id"], "SmartContract")
        for standard in model["ercStandards"]:
            self.register(standard["id"], "ERCStandard")
        self.forward: dict[tuple[str, str], set[str]] = {}
        self.backward: dict[tuple[str, str], list[str]] = {}
        for relation in model["relations"]:
            self.forward.setdefault((relation["type"], relation["from"]), set()).add(relation["to"])
            self.backward.setdefault((relation["type"], relation["to"]), []).append(relation["from"])

    def register(self, identifier: str, class_name: str) -> None:
        if identifier in self.classes:
            self.duplicates.append(identifier)
        self.classes[identifier] = class_name

    def targets(self, relation_type: str, source: str, class_name: str) -> set[str]:
        return {t for t in self.forward.get((relation_type, source), set()) if self.classes.get(t) == class_name}

    def sources(self, relation_type: str, target: str, class_name: str) -> list[str]:
        return [s for s in self.backward.get((relation_type, target), []) if self.classes.get(s) == class_name]


def structural_violations(model: dict[str, Any]) -> list[tuple[str, str]]:
    graph = Graph(model)
    found: list[tuple[str, str]] = []

    def require(condition: Any, constraint: str, message: str) -> None:
        if not condition:
            found.append((constraint, message))

    contract = model["smartContract"]["id"]
    require(graph.targets("exposes", contract, "EntryPoint"), "C01", "The contract exposes no entry point.")
    for entry in model["entryPoints"]:
        require(len(graph.sources("exposes", entry["id"], "SmartContract")) == 1, "C02", f"{entry['id']} must be exposed exactly once.")
    for threat in model["threats"]:
        identifier = threat["id"]
        targets = graph.targets("targets", identifier, "Asset")
        violated = graph.targets("violates", identifier, "SecurityProperty")
        objectives = graph.targets("validatedBy", identifier, "TestObjective")
        require(graph.sources("mayTrigger", identifier, "EntryPoint"), "C03", f"{identifier} is triggered by no entry point.")
        require(graph.targets("performedBy", identifier, "Actor"), "C04", f"{identifier} has no actor.")
        require(targets, "C05", f"{identifier} targets no asset.")
        require(len(graph.targets("exploits", identifier, "Vulnerability")) == 1, "C06", f"{identifier} must exploit exactly one vulnerability.")
        require(graph.targets("mitigatedBy", identifier, "Countermeasure"), "C07", f"{identifier} has no countermeasure.")
        require(violated, "C08", f"{identifier} violates no security property.")
        require(objectives, "C09", f"{identifier} has no test objective.")
        for objective in sorted(objectives):
            verified = graph.targets("verifies", objective, "SecurityProperty")
            require(verified & violated, "C12", f"{objective} verifies no property violated by {identifier}.")
        protected = set().union(*(graph.targets("protects", p, "Asset") for p in violated)) if violated else set()
        require(not violated or not targets or protected & targets, "C14", f"No property violated by {identifier} protects its targets.")
    for actor in model["actors"]:
        require(len(graph.targets("has", actor["id"], "TrustLevel")) == 1, "C10", f"{actor['id']} must have exactly one trust level.")
    for objective in model["testObjectives"]:
        require(graph.targets("verifies", objective["id"], "SecurityProperty"), "C11", f"{objective['id']} verifies no property.")
    for prop in model["securityProperties"]:
        require(graph.targets("protects", prop["id"], "Asset"), "C13", f"{prop['id']} protects no asset.")
    for relation in model["relations"]:
        ends = (graph.classes.get(relation["from"], "unknown"), graph.classes.get(relation["to"], "unknown"))
        require(
            ends in RELATION_TYPES.get(relation["type"], set()),
            "C15", f"{relation['type']}({relation['from']}, {relation['to']}) connects {ends[0]} to {ends[1]}.",
        )
    for identifier in graph.duplicates:
        found.append(("C16", f"Identifier {identifier} is used more than once."))
    return found


def unknown_function_message(name: str, signatures: set[str], field: str = "functionName") -> str:
    """A cited function that the contract lacks, with the signatures it probably means."""
    same_name = sorted(s for s in signatures if s.split("(")[0] == name.split("(")[0])
    hint = f" {field} must be the exact signature: {', '.join(same_name)}." if same_name else ""
    return f"{name} is not a function of the contract.{hint}"


def grounding_violations(model: dict[str, Any], context: dict[str, Any] | None, require_sources: bool) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    extra: set[str] = set()  # declared standards that the contract does not implement
    if context:
        actual = {function["signature"] for function in context["functions"]}
        declared = {entry["functionName"] for entry in model["entryPoints"]}
        found += [("C17", unknown_function_message(name, actual)) for name in sorted(declared - actual)]
        found += [
            ("C18", f"Function {name} is missing from the entry points: add one whose functionName is exactly {name}.")
            for name in sorted(actual - declared)
        ]
        expected = set(context.get("ercStandards") or [context.get("ercStandard", "UNKNOWN")])
        declared = {standard["name"] for standard in model["ercStandards"]}
        detected = ", ".join(sorted(expected))
        extra = declared - expected
        found += [
            ("C19", f"Standard {name} detected in the contract is missing from the model: add it to ercStandards, "
                    f"with a defines relation to the contract.")
            for name in sorted(expected - declared)
        ]
        found += [
            ("C19", f"Standard {name} is not implemented by the contract: remove it from ercStandards "
                    f"(detected standards: {detected}).")
            for name in sorted(extra)
        ]
    contract = model["smartContract"]["id"]
    for standard in model["ercStandards"]:
        # A standard to remove gets no advice to link it: the two messages would contradict each other.
        if standard["name"] not in extra and not any(r["type"] == "defines" and r["from"] == standard["id"] and r["to"] == contract for r in model["relations"]):
            relation = json.dumps({"type": "defines", "from": standard["id"], "to": contract})
            found.append(("C19", f"Standard {standard['name']} does not define the contract: add the relation {relation}."))
    documents = load_documents()
    for section in SECTIONS:
        for item in model[section]:
            sources = item.get("knowledgeSources", [])
            for source in sources:
                if source["documentId"] not in documents:
                    found.append(("C20", f"{item['id']} cites unknown document {source['documentId']}."))
                elif source.get("quote") and not quote_is_verbatim(source["documentId"], source["quote"]):
                    found.append(("C21", f"{item['id']} quotes text absent from {source['documentId']}."))
            if require_sources and section in {"threats", "vulnerabilities"} and not sources:
                found.append(("C23", f"{item['id']} cites no source."))
    known = known_identifiers()
    for vulnerability in model["vulnerabilities"]:
        for field in ("CWE", "SWC", "OWASP"):
            value = vulnerability.get(field, "N/A")
            if value != "N/A" and value not in known[field]:
                found.append(("C22", f"{vulnerability['id']} uses unknown identifier {value}."))
    return found


def entry_point_coverage(model: dict[str, Any]) -> dict[str, Any]:
    state_changing = {e["id"]: e["functionName"] for e in model["entryPoints"] if e.get("stateMutability") not in {"view", "pure"}}
    covered = {r["from"] for r in model["relations"] if r["type"] == "mayTrigger"}
    return {
        "stateChanging": len(state_changing),
        "covered": len(set(state_changing) & covered),
        "uncovered": sorted(name for key, name in state_changing.items() if key not in covered),
    }


def build_report(model: dict[str, Any], context: dict[str, Any] | None = None, require_sources: bool = True) -> dict[str, Any]:
    model = normalize_model(model)
    errors = schema_errors(model)
    violations: list[tuple[str, str]] = []
    if not errors:
        violations = structural_violations(model) + grounding_violations(model, context, require_sources)
    report: dict[str, Any] = {
        "schemaValid": not errors,
        "consistent": not errors and not violations,
        "schemaErrors": errors,
        "violations": [{"constraint": c, "message": m} for c, m in violations],
        "violationsByConstraint": dict(sorted(Counter(c for c, _ in violations).items())),
    }
    if not errors:
        report["counts"] = {section: len(model[section]) for section in [*SECTIONS, "relations"]}
        report["relationTypes"] = dict(sorted(Counter(r["type"] for r in model["relations"]).items()))
        report["threatStatus"] = dict(sorted(Counter(t["status"] for t in model["threats"]).items()))
        report["entryPointCoverage"] = entry_point_coverage(model)
        report["sourceOrigins"] = dict(
            sorted(Counter(s.get("origin", "unknown") for t in model["threats"] for s in t.get("knowledgeSources", [])).items())
        )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate the schema and constraints of an ETM instance.")
    parser.add_argument("--model", required=True, type=Path, help="ETM instance (JSON).")
    parser.add_argument("--context", type=Path, help="Contract context used to check grounding.")
    parser.add_argument("--output", type=Path, help="Where to write the report.")
    parser.add_argument("--no-sources", action="store_true", help="Do not require knowledge sources (models without KB).")
    args = parser.parse_args()
    report = build_report(read_json(args.model), read_json(args.context) if args.context else None, not args.no_sources)
    if args.output:
        write_json(args.output, report)
    print(f"consistent={report['consistent']} violations={report['violationsByConstraint']} schemaErrors={len(report['schemaErrors'])}")
    if not report["consistent"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
