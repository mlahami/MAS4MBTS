"""Recreate evaluation/contracts/ from the versioned selection (evaluation/dataset/selection.json).

SC-Bench files are copied from a checkout at the pinned commit; Sourcify vaults are downloaded
again. Every file is checked against the SHA-256 recorded at selection time, so the contracts
under study are exactly those of the selection.

Usage:
  python -m tools.dataset.fetch_contracts --scbench <checkout of SC-Bench at the pinned commit>
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from tools.dataset.select_contracts import CONTRACTS_DIR, DATASET_DIR, check_scbench, sha256_text
from tools.dataset.sourcify import bundle_digest, bundle_of, fetch_contract, write_bundle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scbench", type=Path, required=True, help="SC-Bench checkout at the pinned commit.")
    parser.add_argument("--selection", type=Path, default=DATASET_DIR / "selection.json")
    args = parser.parse_args()
    check_scbench(args.scbench)
    selection = json.loads(args.selection.read_text(encoding="utf-8"))
    mismatches = []
    count = 0
    for stratum in selection["strata"].values():
        for item in stratum["selected"]:
            target = CONTRACTS_DIR / item["localFile"]
            target.parent.mkdir(parents=True, exist_ok=True)
            if item["source"] == "scbench":
                text = (args.scbench / item["path"]).read_text(encoding="utf-8", errors="replace")
                digest = sha256_text(text)
                target.write_text(text, encoding="utf-8")
            else:
                bundle = bundle_of(fetch_contract(item["chainId"], item["address"]))
                digest = bundle_digest(bundle)
                write_bundle(bundle, target)
            count += 1
            if digest != item["sha256"]:
                mismatches.append(item["id"])
            print(f"{item['id']}: {'OK' if digest == item['sha256'] else 'SHA-256 MISMATCH'}")
    if mismatches:
        raise SystemExit(f"{len(mismatches)} of {count} contracts differ from the selection: {', '.join(mismatches)}")
    print(f"{count} contracts written to {CONTRACTS_DIR}")


if __name__ == "__main__":
    main()
