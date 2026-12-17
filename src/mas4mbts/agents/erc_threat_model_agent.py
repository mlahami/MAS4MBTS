"""ERC threat model agent: contract analysis, generation, validation, export.

Two independent modes are available:

- ``knowledge``: knowledge base patterns are instantiated on the code signals;
- ``llm``: an LLM generates the model, with or without the ETM and the RAG.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from src.mas4mbts.agents.contract_analyzer import analyze_abi_file, analyze_contract_file
from src.mas4mbts.agents.etm_builder import build_threat_model
from src.mas4mbts.agents.etm_consistency_checker import build_report
from src.mas4mbts.agents.llm_threat_model_generator import VARIANTS, generate_llm_threat_model
from src.mas4mbts.utils.json_io import read_json, write_json


def run_agent(
    context: dict[str, Any],
    mode: str = "knowledge",
    variant: str = "llm+etm+rag",
    patterns: list[dict[str, Any]] | None = None,
    client: Any = None,
) -> dict[str, Any]:
    """Run the pipeline and return the complete agent state."""
    state: dict[str, Any] = {"mode": mode, "context": context, "llm": None, "report": None}
    if mode == "knowledge":
        state["model"] = build_threat_model(context, patterns=patterns)
        state["report"] = build_report(state["model"], context)
    elif mode == "llm":
        configuration = VARIANTS[variant]
        state["model"], state["llm"] = generate_llm_threat_model(context, configuration, client=client)
        if configuration.use_etm and state["model"] is not None:
            state["report"] = build_report(state["model"], context, require_sources=configuration.use_kb)
    else:
        raise ValueError(f"Unsupported mode: {mode}")
    return state


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the ETM threat model of an ERC smart contract.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--solidity", type=Path, help="Solidity source file.")
    source.add_argument("--abi", type=Path, help="ABI JSON file (no code signals).")
    source.add_argument("--input", type=Path, help="Contract context produced by the contract analyzer.")
    parser.add_argument("--contract", help="Contract name when the file contains several.")
    parser.add_argument("--soljson", type=Path, help="soljson compiler for contracts requiring another solc version.")
    parser.add_argument("--mode", choices=["knowledge", "llm"], default="knowledge")
    parser.add_argument("--variant", choices=sorted(VARIANTS), default="llm+etm+rag", help="Ablation variant of the llm mode.")
    parser.add_argument("--output", required=True, type=Path, help="Where to write the threat model.")
    parser.add_argument("--context-output", type=Path, help="Where to write the contract context.")
    parser.add_argument("--report-output", type=Path, help="Where to write the validation report.")
    parser.add_argument("--state-output", type=Path, help="Where to write the complete agent state.")
    args = parser.parse_args()

    if args.solidity:
        context = analyze_contract_file(args.solidity, contract_name=args.contract, soljson=args.soljson)
    elif args.abi:
        context = analyze_abi_file(args.abi, contract_name=args.contract or "UnknownContract")
    else:
        context = read_json(args.input)
    for warning in context.get("analysisWarnings", []):
        print(f"Warning: {warning}")

    state = run_agent(context, mode=args.mode, variant=args.variant)
    write_json(args.output, state["model"])
    for path, data in ((args.context_output, context), (args.report_output, state["report"]), (args.state_output, state)):
        if path:
            write_json(path, data)
    report = state["report"]
    print(f"Threat model written: {args.output}")
    if report:
        print(f"consistent={report['consistent']} status={report.get('threatStatus')} violations={report['violationsByConstraint']}")


if __name__ == "__main__":
    main()
