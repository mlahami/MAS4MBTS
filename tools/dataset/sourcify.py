"""Fetch a contract verified on Sourcify and store it as a multi-file bundle for the analyzer."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

API = "https://sourcify.dev/server/v2/contract"


def fetch_contract(chain_id: int, address: str) -> dict[str, Any]:
    url = f"{API}/{chain_id}/{address}?fields=compilation,sources"
    request = urllib.request.Request(url, headers={"User-Agent": "mas4mbts-dataset/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


def bundle_of(record: dict[str, Any]) -> dict[str, Any]:
    """Bundle for tools/solc_compile.js: the sources, the remappings and the file of the target contract."""
    compilation = record["compilation"]
    entry, _, name = compilation["fullyQualifiedName"].rpartition(":")
    settings = compilation.get("compilerSettings") or {}
    return {
        "entry": entry,
        "contractName": name,
        "solcVersion": compilation["compilerVersion"].split("+")[0].lstrip("v"),
        "language": compilation.get("language"),
        "sources": {path: {"content": source["content"]} for path, source in record["sources"].items()},
        "remappings": settings.get("remappings", []),
        # Inline assembly may use opcodes that only some EVM versions know (mcopy needs cancun).
        "evmVersion": settings.get("evmVersion"),
    }


def bundle_digest(bundle: dict[str, Any]) -> str:
    """SHA-256 of the sources, independent of their order: identifies the code under study."""
    digest = hashlib.sha256()
    for path in sorted(bundle["sources"]):
        digest.update(path.encode("utf-8") + b"\0" + bundle["sources"][path]["content"].encode("utf-8") + b"\0")
    return digest.hexdigest()


def write_bundle(bundle: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=1), encoding="utf-8")
