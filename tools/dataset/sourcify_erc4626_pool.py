"""Candidate pool of ERC-4626 vaults: every compilation verified on Sourcify that exposes
the ten ERC-4626 functions and is deployed on Ethereum mainnet.

The pool is computed from the public Parquet export of the Sourcify database
(https://docs.sourcify.dev/docs/repository/download-dataset/), with DuckDB reading
only the needed columns over HTTPS. The export changes over time: the date of the
export used is recorded in the output, and the output file is versioned.

Usage: python -m tools.dataset.sourcify_erc4626_pool [--output evaluation/dataset/erc4626_pool.json]
Needs: pip install duckdb (about 10 GB are read over the network; it takes a while).
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.request
from pathlib import Path

from src.mas4mbts.knowledge.paths import PROJECT_ROOT

EXPORT = "https://export.sourcify.dev"
CHAIN_ID = 1
# The functions of the ERC-4626 interface (asset, accounting, limits, previews, actions).
ERC4626_FUNCTIONS = [
    "asset()",
    "totalAssets()",
    "convertToShares(uint256)",
    "convertToAssets(uint256)",
    "maxDeposit(address)",
    "previewDeposit(uint256)",
    "deposit(uint256,address)",
    "mint(uint256,address)",
    "withdraw(uint256,address,address)",
    "redeem(uint256,address,address)",
]


def table_files(table: str) -> list[str]:
    """URLs of the Parquet files of one table (the listing is paginated)."""
    keys: list[str] = []
    marker = ""
    while True:
        url = f"{EXPORT}/?prefix=v2/{table}/" + (f"&marker={marker}" if marker else "")
        xml = urllib.request.urlopen(url, timeout=120).read().decode("utf-8")
        page = re.findall(r"<Key>([^<]+\.parquet)</Key>", xml)
        keys += page
        if "<IsTruncated>true</IsTruncated>" not in xml or not page:
            break
        marker = page[-1]
    return [f"{EXPORT}/{key}" for key in sorted(set(keys))]


def export_date() -> str:
    stats = json.load(urllib.request.urlopen(f"{EXPORT}/v2/stats.json", timeout=120))
    return stats.get("generatedAt", "unknown")


def build_pool() -> dict:
    import duckdb

    con = duckdb.connect()
    con.execute("INSTALL httpfs; LOAD httpfs;")
    files = {t: table_files(t) for t in ("signatures", "compiled_contracts_signatures", "verified_contracts", "contract_deployments")}

    def source(table: str) -> str:
        return "read_parquet([" + ", ".join(f"'{url}'" for url in files[table]) + "])"

    names = ", ".join(f"'{name}'" for name in ERC4626_FUNCTIONS)
    con.execute(f"CREATE TABLE wanted AS SELECT DISTINCT signature_hash_32, signature FROM {source('signatures')} WHERE signature IN ({names})")
    found = {row[0] for row in con.execute("SELECT signature FROM wanted").fetchall()}
    missing = sorted(set(ERC4626_FUNCTIONS) - found)
    if missing:
        raise RuntimeError(f"Signatures absent from the export: {missing}")
    print("signatures: ok")
    con.execute(
        f"""CREATE TABLE vault_compilations AS
        SELECT s.compilation_id FROM {source('compiled_contracts_signatures')} s
        JOIN wanted w ON s.signature_hash_32 = w.signature_hash_32
        WHERE s.signature_type = 'function'
        GROUP BY s.compilation_id HAVING COUNT(DISTINCT s.signature_hash_32) = {len(ERC4626_FUNCTIONS)}"""
    )
    print("compilations:", con.execute("SELECT COUNT(*) FROM vault_compilations").fetchone()[0])
    con.execute(
        f"""CREATE TABLE vault_verified AS
        SELECT v.deployment_id, v.compilation_id, v.runtime_match, v.creation_match FROM {source('verified_contracts')} v
        JOIN vault_compilations c ON v.compilation_id = c.compilation_id"""
    )
    print("verified deployments (all chains):", con.execute("SELECT COUNT(*) FROM vault_verified").fetchone()[0])
    rows = con.execute(
        f"""SELECT '0x' || lower(hex(d.address)) AS address, d.block_number, v.compilation_id, v.runtime_match, v.creation_match
        FROM {source('contract_deployments')} d JOIN vault_verified v ON d.id = v.deployment_id
        WHERE d.chain_id = {CHAIN_ID} ORDER BY address"""
    ).fetchall()
    candidates = [
        {"chainId": CHAIN_ID, "address": a, "blockNumber": b, "compilationId": c, "runtimeMatch": r, "creationMatch": m}
        for a, b, c, r, m in rows
    ]
    return {
        "description": "Ethereum mainnet contracts verified on Sourcify whose compilation exposes the ten ERC-4626 functions.",
        "sourcifyExportGeneratedAt": export_date(),
        "erc4626Functions": ERC4626_FUNCTIONS,
        "count": len(candidates),
        "candidates": candidates,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "evaluation" / "dataset" / "erc4626_pool.json")
    args = parser.parse_args()
    pool = build_pool()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(pool, indent=1) + "\n", encoding="utf-8")
    print(f"{pool['count']} candidates written to {args.output}")


if __name__ == "__main__":
    main()
