"""Seeded, stratified selection of the evaluation contracts (milestone B).

ERC-20, ERC-721 and ERC-1155 contracts come from SC-Bench (original, non-injected files
of the error-injection set); ERC-4626 vaults come from the Sourcify pool built by
tools/dataset/sourcify_erc4626_pool.py. In each stratum, candidates are shuffled with a
fixed seed and examined in that order; the first QUOTA eligible ones are kept. Every
examined candidate is logged with the reason of its rejection, so the selection can be
audited and reproduced.

Usage:
  python -m tools.dataset.select_contracts --scbench <checkout of SC-Bench at the pinned commit>

Writes evaluation/dataset/selection.json (versioned) and the contract files under
evaluation/contracts/ (ignored by git; tools/dataset/fetch_contracts.py recreates them).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import subprocess
from pathlib import Path
from typing import Any

from src.mas4mbts.agents.contract_analyzer import analyze_contract_file
from src.mas4mbts.agents.llm_threat_model_generator import VARIANTS, build_messages, estimate_prompt_tokens
from src.mas4mbts.knowledge.paths import PROJECT_ROOT
from tools.dataset.sourcify import bundle_digest, bundle_of, fetch_contract, write_bundle

SEED = 20261220
QUOTA = 10
SCBENCH_URL = "https://github.com/charlesxsh/scbench"
SCBENCH_COMMIT = "16bc954d553ea576fb456af143ad7960e145a522"
# Room is left for the retrieved passages of the +rag variants.
MAX_PROMPT_TOKENS = 90_000
CLONE_SIMILARITY = 0.9
DATASET_DIR = PROJECT_ROOT / "evaluation" / "dataset"
CONTRACTS_DIR = PROJECT_ROOT / "evaluation" / "contracts"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def code_lines(text: str) -> frozenset[str]:
    """Normalized code lines: comments, literals and layout are not significant for clone detection."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"\b\d[\d_]*(?:e\d+)?\b", "0", text)
    return frozenset(" ".join(line.split()) for line in text.splitlines() if line.strip())


def similarity(a: frozenset[str], b: frozenset[str]) -> float:
    return len(a & b) / len(a | b) if a | b else 1.0


def assess(context: dict[str, Any], standard: str, kept: list[dict[str, Any]]) -> tuple[str | None, dict[str, Any]]:
    """Rejection reason (None if eligible) and the facts recorded for the candidate."""
    facts = {
        "analysisMethod": context["analysisMethod"],
        "solcVersion": context.get("solcVersion", "N/A"),
        "contractName": context["contractName"],
        "detectedStandards": context.get("ercStandards", []),
        "functions": len(context["functions"]),
    }
    if context["analysisMethod"] != "solc-ast":
        return "does not compile with a solc 0.8.x release", facts
    if standard not in facts["detectedStandards"]:
        return f"{standard} not detected by the analyzer", facts
    facts["promptTokens"] = estimate_prompt_tokens(build_messages(context, [], VARIANTS["llm+etm"]))
    if facts["promptTokens"] > MAX_PROMPT_TOKENS:
        return f"prompt too large ({facts['promptTokens']} > {MAX_PROMPT_TOKENS} tokens)", facts
    lines = code_lines(context["flattenedSource"])
    for other in kept:
        score = similarity(lines, other["_lines"])
        if score >= CLONE_SIMILARITY:
            return f"clone of {other['id']} (similarity {score:.2f})", facts
    facts["_lines"] = lines
    return None, facts


def check_scbench(checkout: Path) -> None:
    head = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != SCBENCH_COMMIT:
        raise SystemExit(f"SC-Bench checkout is at {head or 'unknown'}, expected {SCBENCH_COMMIT}.")


def scbench_pool(checkout: Path) -> dict[str, dict[str, str]]:
    """Original files of the error-injection set, per standard (from the SC-Bench metadata), with
    the name of the deployed contract. SC-Bench names each file <deployed contract>-<address prefix>.sol;
    its "contract" field is the ERC contract of the file, which may be a base of the deployed one or unrelated."""
    pool: dict[str, dict[str, str]] = {}
    for meta in sorted((checkout / "dataset" / "err-inj" / "injected").glob("*.json")):
        if meta.name.endswith("-res.json"):
            continue
        info = json.loads(meta.read_text(encoding="utf-8", errors="replace"))
        deployed = Path(info["orig_file"]).stem.rsplit("-0x", 1)[0]
        pool.setdefault(f"ERC-{info['erc']}", {}).setdefault(info["orig_file"], deployed)
    return {standard: dict(sorted(files.items())) for standard, files in pool.items()}


def select_scbench(checkout: Path, standard: str, files: dict[str, str]) -> tuple[list[dict], list[dict]]:
    order = sorted(files)
    random.Random(f"{SEED}:{standard}").shuffle(order)
    kept: list[dict[str, Any]] = []
    log: list[dict[str, Any]] = []
    prefix = standard.replace("-", "")
    for rank, relative in enumerate(order):
        if len(kept) == QUOTA:
            break
        path = checkout / relative
        text = path.read_text(encoding="utf-8", errors="replace")
        target_name = files[relative]
        entry = {"rank": rank, "source": "scbench", "path": relative, "deployedContract": target_name}
        # The deployed contract is the one under study, not another contract of the same file.
        try:
            context = analyze_contract_file(path, target_name)
        except ValueError:
            log.append({**entry, "decision": f"deployed contract {target_name} not found in the file"})
            print(f"{standard} #{rank} {Path(relative).name}: deployed contract not found")
            continue
        reason, facts = assess(context, standard, kept)
        entry.update({k: v for k, v in facts.items() if k != "_lines"})
        log.append({**entry, "decision": reason or "selected"})
        print(f"{standard} #{rank} {Path(relative).name}: {reason or 'selected'}")
        if reason is None:
            identifier = f"{prefix}-{len(kept) + 1:02d}"
            target = CONTRACTS_DIR / f"{identifier}.sol"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            kept.append({"id": identifier, **entry, "sha256": sha256_text(text), "localFile": target.name, "_lines": facts["_lines"]})
    return kept, log


def select_sourcify(pool_file: Path) -> tuple[list[dict], list[dict]]:
    pool = json.loads(pool_file.read_text(encoding="utf-8"))
    # One candidate per compilation: deployments of the same code are not distinct contracts.
    by_compilation: dict[str, dict[str, Any]] = {}
    for candidate in sorted(pool["candidates"], key=lambda c: (c["compilationId"], c["address"])):
        by_compilation.setdefault(candidate["compilationId"], candidate)
    order = sorted(by_compilation.values(), key=lambda c: c["address"])
    random.Random(f"{SEED}:ERC-4626").shuffle(order)
    kept: list[dict[str, Any]] = []
    log: list[dict[str, Any]] = []
    for rank, candidate in enumerate(order):
        if len(kept) == QUOTA:
            break
        entry = {"rank": rank, "source": "sourcify", "chainId": candidate["chainId"], "address": candidate["address"],
                 "compilationId": candidate["compilationId"]}
        try:
            bundle = bundle_of(fetch_contract(candidate["chainId"], candidate["address"]))
        except Exception as error:  # network or API error: logged, the next candidate is examined
            log.append({**entry, "decision": f"not retrievable from Sourcify ({type(error).__name__})"})
            continue
        if bundle["language"] != "Solidity" or not bundle["solcVersion"].startswith("0.8."):
            log.append({**entry, "decision": f"{bundle['language']} {bundle['solcVersion']} is out of scope (Solidity 0.8.x only)"})
            print(f"ERC-4626 #{rank} {candidate['address']}: out of scope")
            continue
        identifier = f"ERC4626-{len(kept) + 1:02d}"
        target = CONTRACTS_DIR / f"{identifier}.json"
        write_bundle(bundle, target)
        context = analyze_contract_file(target, bundle["contractName"], solc_version=bundle["solcVersion"])
        reason, facts = assess(context, "ERC-4626", kept)
        entry.update({k: v for k, v in facts.items() if k != "_lines"})
        log.append({**entry, "decision": reason or "selected"})
        print(f"ERC-4626 #{rank} {candidate['address']}: {reason or 'selected'}")
        if reason is None:
            kept.append({"id": identifier, **entry, "sha256": bundle_digest(bundle), "localFile": target.name, "_lines": facts["_lines"]})
        else:
            target.unlink()
    return kept, log


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scbench", type=Path, required=True, help="SC-Bench checkout at the pinned commit.")
    parser.add_argument("--pool", type=Path, default=DATASET_DIR / "erc4626_pool.json")
    args = parser.parse_args()
    check_scbench(args.scbench)
    pool = scbench_pool(args.scbench)
    strata: dict[str, Any] = {}
    for path in CONTRACTS_DIR.glob("*"):
        path.unlink()  # files of a previous selection
    for standard in ("ERC-20", "ERC-721", "ERC-1155"):
        kept, log = select_scbench(args.scbench, standard, pool[standard])
        strata[standard] = {"poolSize": len(pool[standard]), "selected": kept, "examined": log}
    kept, log = select_sourcify(args.pool)
    pool_info = json.loads(args.pool.read_text(encoding="utf-8"))
    strata["ERC-4626"] = {"poolSize": len({c["compilationId"] for c in pool_info["candidates"]}), "selected": kept, "examined": log}
    for stratum in strata.values():
        for item in stratum["selected"]:
            item.pop("_lines", None)
    selection = {
        "protocol": {
            "seed": SEED,
            "quotaPerStandard": QUOTA,
            "maxPromptTokens": MAX_PROMPT_TOKENS,
            "cloneSimilarity": CLONE_SIMILARITY,
            "compilers": "solc 0.8.x only; the exact release of the pragma (SC-Bench) or of the verification (Sourcify)",
            "scbench": {"repository": SCBENCH_URL, "commit": SCBENCH_COMMIT, "files": "dataset/err-inj/origin (non-injected)"},
            "sourcify": {"pool": str(args.pool.relative_to(PROJECT_ROOT).as_posix()), "exportGeneratedAt": pool_info["sourcifyExportGeneratedAt"]},
        },
        "strata": strata,
    }
    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    (DATASET_DIR / "selection.json").write_text(json.dumps(selection, indent=1) + "\n", encoding="utf-8")
    print({standard: len(s["selected"]) for standard, s in strata.items()})


if __name__ == "__main__":
    main()
