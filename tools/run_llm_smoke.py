"""Smoke run of the four LLM variants on the example suite (tooling check, not an evaluation).

Usage:
  python -m tools.run_llm_smoke --dry-run        # prompt sizes only, no API call
  python -m tools.run_llm_smoke                   # one run per contract and variant

Outputs go to outputs/llm_smoke_v2/ (ignored by git): one state per run and report.md.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from src.mas4mbts.agents.contract_analyzer import analyze_contract_file
from src.mas4mbts.agents.erc_threat_model_agent import run_agent
from src.mas4mbts.agents.llm_threat_model_generator import (
    LARGE_PROMPT_TOKENS,
    VARIANTS,
    LLMConfigurationError,
    build_messages,
    estimate_prompt_tokens,
    read_prices,
    retrieve_passages,
)
from src.mas4mbts.knowledge.paths import PROJECT_ROOT
from src.mas4mbts.utils.json_io import write_json

SUITE = PROJECT_ROOT / "examples" / "phase1_test_suite" / "contracts"
OUTPUT = PROJECT_ROOT / "outputs" / "llm_smoke_v2"


def prompt_sizes(contexts: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for contract, context in contexts.items():
        for name, variant in VARIANTS.items():
            passages = retrieve_passages(context, variant) if variant.use_kb else []
            tokens = estimate_prompt_tokens(build_messages(context, passages, variant))
            rows.append({"contract": contract, "variant": name, "tokens": tokens, "large": tokens > LARGE_PROMPT_TOKENS})
    return rows


def size_table(rows: list[dict[str, Any]]) -> str:
    variants = list(VARIANTS)
    lines = ["| Contract | " + " | ".join(variants) + " |", "|---|" + "---:|" * len(variants)]
    for contract in dict.fromkeys(r["contract"] for r in rows):
        cells = []
        for variant in variants:
            row = next(r for r in rows if r["contract"] == contract and r["variant"] == variant)
            cells.append(f"{row['tokens']:,}" + (" (over 100k)" if row["large"] else ""))
        lines.append(f"| {contract} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def number(value: Any) -> str:
    return "n/a" if value is None else f"{value:,}"


def run_row(contract: str, variant: str, state: dict[str, Any]) -> dict[str, Any]:
    llm = state["llm"]
    model = state["model"] if isinstance(state["model"], dict) else {}
    threats = model.get("threats")
    report = state["report"]
    return {
        "contract": contract,
        "variant": variant,
        "validFirst": llm["validAtFirstAttempt"],
        "validFinal": llm["valid"],
        "repairs": llm["repairs"],
        "threats": len(threats) if isinstance(threats, list) else None,
        "prompt": llm["totals"]["promptTokens"],
        "completion": llm["totals"]["completionTokens"],
        "reasoning": llm["totals"]["reasoningTokens"],
        "duration": llm["totals"]["durationSeconds"],
        "cost": llm["totals"]["estimatedCostUSD"],
        "violations": (report or {}).get("violationsByConstraint") if VARIANTS[variant].use_etm else None,
        "schemaErrors": len((report or {}).get("schemaErrors", [])) if VARIANTS[variant].use_etm else None,
        "rateLimitWaits": sum(len(a["rateLimitWaits"]) for a in llm["attempts"]),
    }


def run_table(rows: list[dict[str, Any]]) -> str:
    lines = [
        "| Contract | Variant | Valid 1st | Valid final | Repairs | Threats | Prompt tok. | Output tok. | Reasoning tok. | Duration (s) | Cost (USD) | Remaining violations |",
        "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for r in rows:
        if "error" in r:
            lines.append(f"| {r['contract']} | {r['variant']} | error: {r['error']} |" + " |" * 10)
            continue
        if r["violations"] is None:
            remaining = "n/a (flat list)"
        elif r["schemaErrors"]:
            remaining = f"{r['schemaErrors']} schema errors"
        else:
            remaining = ", ".join(f"{c} x{n}" for c, n in r["violations"].items()) or "none"
        cost = "n/a" if r["cost"] is None else f"{r['cost']:.4f}"
        lines.append(
            f"| {r['contract']} | {r['variant']} | {'yes' if r['validFirst'] else 'no'} | {'yes' if r['validFinal'] else 'no'} | "
            f"{r['repairs']} | {number(r['threats'])} | {number(r['prompt'])} | {number(r['completion'])} | "
            f"{number(r['reasoning'])} | {r['duration']:.1f} | {cost} | {remaining} |"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="Only estimate prompt sizes; no API call.")
    parser.add_argument("--variants", nargs="*", default=list(VARIANTS), choices=list(VARIANTS))
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()

    contexts = {path.stem: analyze_contract_file(path) for path in sorted(SUITE.glob("*.sol"))}
    sizes = prompt_sizes(contexts)
    sections = ["## Estimated prompt sizes (tokens, characters / 4)", "", size_table(sizes)]
    print("\n".join(sections))
    if args.dry_run:
        return

    prices = read_prices()
    if None in (prices["inputPerMillion"], prices["outputPerMillion"]):
        raise SystemExit("Set GROQ_PRICE_INPUT_PER_M and GROQ_PRICE_OUTPUT_PER_M in .env before a paid run.")
    args.output.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for contract, context in contexts.items():
        write_json(args.output / f"{contract}.context.json", context)
        for variant in args.variants:
            try:
                state = run_agent(context, mode="llm", variant=variant)
            except LLMConfigurationError:
                raise
            except Exception as error:  # keep going: one failed run must not hide the others
                rows.append({"contract": contract, "variant": variant, "error": f"{type(error).__name__}: {str(error)[:120]}"})
                print(f"{contract} {variant}: {rows[-1]['error']}")
                continue
            write_json(args.output / f"{contract}.{variant}.state.json", state)
            rows.append(run_row(contract, variant, state))
            print(f"{contract} {variant}: valid={rows[-1]['validFinal']} repairs={rows[-1]['repairs']} cost={rows[-1]['cost']}")

    done = [r for r in rows if "error" not in r]
    total_cost = sum(r["cost"] or 0 for r in done)
    sections += [
        "",
        "## Runs",
        "",
        run_table(rows),
        "",
        f"Prices: input {prices['inputPerMillion']} USD/M tokens, output {prices['outputPerMillion']} USD/M tokens.",
        f"Total estimated cost of {len(done)} runs: {total_cost:.4f} USD.",
    ]
    (args.output / "report.md").write_text("\n".join(sections) + "\n", encoding="utf-8")
    write_json(args.output / "runs.json", {"prices": prices, "rows": rows, "promptSizes": sizes})
    print(f"Report written: {args.output / 'report.md'}")


if __name__ == "__main__":
    main()
