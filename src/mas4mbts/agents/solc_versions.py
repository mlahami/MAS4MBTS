"""Exact solc 0.8.x compilers for contracts whose pragma the bundled compiler rejects.

Builds come from the official list (binaries.soliditylang.org), are checked against
their published SHA-256 and cached under outputs/cache/solc/. Only 0.8.x releases are
considered: older contracts are out of the scope of the analyzer.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from functools import lru_cache
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
CACHE_DIR = PROJECT_ROOT / "outputs" / "cache" / "solc"
BINARIES = "https://binaries.soliditylang.org/bin"
PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
COMPARATOR_RE = re.compile(r"(\^|~|>=|<=|>|<|=)?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?")

Version = tuple[int, int, int]


def parse_version(text: str) -> Version:
    major, minor, patch = (int(part) for part in text.split("+")[0].split("."))
    return major, minor, patch


def satisfies(version: Version, constraint: str) -> bool:
    """True if the version satisfies one pragma expression (``||`` alternatives, space-separated comparators)."""
    return any(_satisfies_all(version, alternative) for alternative in constraint.split("||"))


def _satisfies_all(version: Version, alternative: str) -> bool:
    comparators = COMPARATOR_RE.findall(alternative.replace(" - ", " "))
    if not comparators:
        return False
    for operator, major, minor, patch in comparators:
        wildcard_minor = minor in {"", "x", "*"}
        wildcard_patch = patch in {"", "x", "*"}
        target = (int(major), 0 if wildcard_minor else int(minor), 0 if wildcard_patch else int(patch))
        if operator == "^":
            # Caret keeps the leftmost non-zero component: ^0.8.4 means >=0.8.4 <0.9.0.
            if target[0] > 0:
                upper = (target[0] + 1, 0, 0)
            elif target[1] > 0:
                upper = (0, target[1] + 1, 0)
            else:
                upper = (0, 0, target[2] + 1)
            ok = target <= version < upper
        elif operator == "~":
            ok = target <= version < ((target[0] + 1, 0, 0) if wildcard_minor else (target[0], target[1] + 1, 0))
        elif operator == ">=":
            ok = version >= target
        elif operator == "<=":
            ok = version <= target
        elif operator == ">":
            ok = version > target
        elif operator == "<":
            ok = version < target
        elif wildcard_minor:
            ok = version[0] == target[0]
        elif wildcard_patch:
            ok = version[:2] == target[:2]
        else:
            ok = version == target
        if not ok:
            return False
    return True


def fetch(url: str, timeout: int) -> bytes:
    # The server rejects the default Python user agent.
    request = urllib.request.Request(url, headers={"User-Agent": "mas4mbts-solc-fetcher/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


@lru_cache(maxsize=1)
def release_list() -> dict:
    cached = CACHE_DIR / "list.json"
    try:
        data = fetch(f"{BINARIES}/list.json", 120)
    except OSError:
        if not cached.exists():
            raise
        data = cached.read_bytes()  # offline: the last list seen
    else:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(data)
    return json.loads(data)


def releases_08() -> list[str]:
    """Released 0.8.x versions, newest first."""
    versions = [v for v in release_list()["releases"] if v.startswith("0.8.")]
    return sorted(versions, key=parse_version, reverse=True)


def pragmas_of(source: str) -> list[str]:
    return [p.strip() for p in PRAGMA_RE.findall(source)]


def resolve_version(source: str) -> str | None:
    """Newest 0.8.x release satisfying every solidity pragma of the source, or None."""
    pragmas = pragmas_of(source)
    for version in releases_08():
        if all(satisfies(parse_version(version), pragma) for pragma in pragmas):
            return version
    return None


def soljson_path(version: str) -> Path:
    """Local path of the soljson build of a release, downloaded and checked if needed."""
    version = version.lstrip("v").split("+")[0]
    filename = release_list()["releases"].get(version)
    if not filename:
        raise ValueError(f"Unknown solc release: {version}")
    target = CACHE_DIR / filename
    if target.exists():
        return target
    build = next(b for b in release_list()["builds"] if b["path"] == filename)
    data = fetch(f"{BINARIES}/{filename}", 300)
    digest = "0x" + hashlib.sha256(data).hexdigest()
    if digest != build["sha256"]:
        raise RuntimeError(f"Checksum mismatch for {filename}: {digest} != {build['sha256']}")
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target
