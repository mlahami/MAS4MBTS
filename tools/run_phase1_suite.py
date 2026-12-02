"""Regenerate the Phase 1 example artifacts in the knowledge mode.

Usage: python -m tools.run_phase1_suite
"""

from __future__ import annotations

import re
from pathlib import Path

from src.mas4mbts.agents.contract_analyzer import analyze_contract_file
from src.mas4mbts.agents.erc_threat_model_agent import run_agent
from src.mas4mbts.knowledge.paths import PROJECT_ROOT
from src.mas4mbts.utils.json_io import write_json

SUITE = PROJECT_ROOT / "examples" / "phase1_test_suite"


def snake_case(name: str) -> str:
    """CollectibleNFT -> collectible_nft, GameItems1155 -> game_items_1155."""
    return re.sub(r"(?<=[a-z])(?=[A-Z0-9])|(?<=[0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).lower()


def main() -> None:
    for contract in sorted((SUITE / "contracts").glob("*.sol")):
        stem = snake_case(contract.stem)
        context = analyze_contract_file(contract)
        state = run_agent(context)
        outputs = {
            SUITE / "contexts" / f"{stem}.context.json": context,
            SUITE / "threat_models" / f"{stem}.threat_model.json": state["model"],
            SUITE / "validation_reports" / f"{stem}.validation_report.json": state["report"],
        }
        for path, data in outputs.items():
            write_json(path, data)
        report = state["report"]
        print(f"{contract.name}: consistent={report['consistent']} threats={report['threatStatus']} coverage={report['entryPointCoverage']['covered']}/{report['entryPointCoverage']['stateChanging']}")


if __name__ == "__main__":
    main()
