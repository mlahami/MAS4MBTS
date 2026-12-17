"""Hybrid RAG retriever: BM25 + dense vectors fused with reciprocal ranks."""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from functools import lru_cache
from typing import Any

from src.mas4mbts.knowledge.embeddings import DenseIndex, resolve_backend
from src.mas4mbts.knowledge.paths import INDEX_DIR

TOKEN_RE = re.compile(r"[A-Za-z0-9_:-]+")


def tokenize(text: str) -> list[str]:
    return [token.lower() for token in TOKEN_RE.findall(text)]


def read_jsonl(name: str) -> list[dict[str, Any]]:
    path = INDEX_DIR / name
    if not path.exists():
        raise FileNotFoundError(f"Index not found: {path}. Run build_knowledge_base first.")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


@lru_cache(maxsize=1)
def load_chunks() -> list[dict[str, Any]]:
    return read_jsonl("chunks.jsonl")


@lru_cache(maxsize=1)
def load_documents() -> dict[str, dict[str, Any]]:
    return {document["id"]: document for document in read_jsonl("documents.jsonl")}


def metadata_matches(chunk: dict[str, Any], erc: str | list[str] | None = None, kind: str | None = None) -> bool:
    if kind and chunk.get("kind") != kind:
        return False
    if not erc:
        return True
    wanted = {erc} if isinstance(erc, str) else set(erc)
    metadata = chunk.get("metadata", {})
    if metadata.get("erc") and metadata["erc"] not in wanted:
        return False
    applicable = set(metadata.get("applicable_to", []))
    return not applicable or "*" in applicable or bool(applicable & wanted)


class BM25Index:
    """Small in-memory BM25 implementation for reproducible sparse retrieval."""

    def __init__(self, texts: list[str], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1, self.b = k1, b
        documents = [tokenize(text) for text in texts]
        self.frequencies = [Counter(document) for document in documents]
        self.lengths = [len(document) for document in documents]
        self.average = (sum(self.lengths) / len(self.lengths)) if documents else 1.0
        self.document_frequency: Counter[str] = Counter()
        for document in documents:
            self.document_frequency.update(set(document))

    def scores(self, query: str) -> list[float]:
        count = len(self.lengths)
        terms = [(t, math.log(1 + (count - self.document_frequency[t] + 0.5) / (self.document_frequency[t] + 0.5)))
                 for t in tokenize(query) if t in self.document_frequency]
        result = []
        for frequency, length in zip(self.frequencies, self.lengths):
            norm = self.k1 * (1 - self.b + self.b * length / max(self.average, 1.0))
            result.append(sum(idf * frequency[t] * (self.k1 + 1) / (frequency[t] + norm) for t, idf in terms if t in frequency))
        return result


@lru_cache(maxsize=1)
def sparse_index() -> BM25Index:
    return BM25Index([f"{c['title']} {c['text']}" for c in load_chunks()])


@lru_cache(maxsize=4)
def dense_index(backend: str) -> DenseIndex:
    return DenseIndex([f"{c['title']} {c['text']}" for c in load_chunks()], backend)


def rank(scores: list[float], allowed: list[int], ids: list[str], top_n: int) -> list[tuple[int, float]]:
    ranked = [(index, scores[index]) for index in allowed if scores[index] > 0]
    ranked.sort(key=lambda item: (-item[1], ids[item[0]]))
    return ranked[:top_n]


def retrieve(
    query: str,
    k: int = 5,
    erc: str | list[str] | None = None,
    kind: str | None = None,
    candidate_k: int = 30,
    rrf_k: int = 60,
    strategy: str = "hybrid",
    backend: str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve chunks. ``strategy`` is hybrid, sparse or dense (for ablations)."""
    chunks = load_chunks()
    ids = [chunk["id"] for chunk in chunks]
    allowed = [i for i, chunk in enumerate(chunks) if metadata_matches(chunk, erc=erc, kind=kind)]
    backend = resolve_backend(backend)
    sparse = rank(sparse_index().scores(query), allowed, ids, candidate_k) if strategy != "dense" else []
    dense = rank(dense_index(backend).scores(query), allowed, ids, candidate_k) if strategy != "sparse" else []
    fused: dict[int, float] = {}
    for ranking in (sparse, dense):
        for position, (index, _) in enumerate(ranking, start=1):
            fused[index] = fused.get(index, 0.0) + 1.0 / (rrf_k + position)
    best = sorted(fused.items(), key=lambda item: (-item[1], ids[item[0]]))[:k]
    sparse_scores, dense_scores = dict(sparse), dict(dense)
    mode = "sparse:bm25" if strategy == "sparse" else f"{strategy}:{'bm25+' if strategy == 'hybrid' else ''}{backend}"
    return [
        {
            **chunks[index],
            "retrieval": {
                "mode": mode,
                "fused_score": score,
                "sparse_score": sparse_scores.get(index, 0.0),
                "dense_score": dense_scores.get(index, 0.0),
            },
        }
        for index, score in best
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description="Query the hybrid RAG chunk index.")
    parser.add_argument("query", help="Search query.")
    parser.add_argument("--erc", help="Optional ERC filter, e.g. ERC-20.")
    parser.add_argument("--kind", help="Optional kind filter: erc_standard, erc_specification, vulnerability, threat_pattern, auxiliary.")
    parser.add_argument("-k", type=int, default=5, help="Number of fused results.")
    parser.add_argument("--strategy", choices=["hybrid", "sparse", "dense"], default="hybrid")
    parser.add_argument("--backend", choices=["hash", "fastembed"], help="Dense backend (default: auto).")
    args = parser.parse_args()
    results = retrieve(args.query, k=args.k, erc=args.erc, kind=args.kind, strategy=args.strategy, backend=args.backend)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
