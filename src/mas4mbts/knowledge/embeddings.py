"""Dense embedding backends for hybrid retrieval.

``fastembed`` uses a real sentence-embedding model (ONNX, local). ``hash`` is a
lexical feature-hashing fallback kept as an offline baseline; it is not a
semantic model. Select with ``MAS4MBTS_EMBEDDINGS``; by default fastembed is used
when installed. The selected backend is always recorded in retrieval results.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import os
import re
from functools import lru_cache
from typing import Any

from src.mas4mbts.knowledge.paths import PROJECT_ROOT

MODEL_NAME = os.environ.get("MAS4MBTS_EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")
CACHE_DIR = PROJECT_ROOT / "outputs" / "cache" / "embeddings"
HASH_DIMENSIONS = 256


def resolve_backend(backend: str | None = None) -> str:
    backend = backend or os.environ.get("MAS4MBTS_EMBEDDINGS", "auto")
    if backend == "auto":
        return "fastembed" if importlib.util.find_spec("fastembed") else "hash"
    if backend not in {"hash", "fastembed"}:
        raise ValueError(f"Unknown embedding backend: {backend}")
    return backend


def hashed_embedding(text: str) -> list[float]:
    tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9_:-]+", text)]
    vector = [0.0] * HASH_DIMENSIONS
    for feature in tokens + [f"{a}_{b}" for a, b in zip(tokens, tokens[1:])]:
        digest = hashlib.sha256(feature.encode("utf-8")).digest()
        vector[int.from_bytes(digest[:4], "big") % HASH_DIMENSIONS] += 1.0 if digest[4] % 2 == 0 else -1.0
    norm = math.sqrt(sum(value * value for value in vector)) or 1.0
    return [value / norm for value in vector]


@lru_cache(maxsize=1)
def fastembed_model() -> Any:
    from fastembed import TextEmbedding

    return TextEmbedding(model_name=MODEL_NAME, cache_dir=str(CACHE_DIR.parent / "models"))


class DenseIndex:
    def __init__(self, texts: list[str], backend: str) -> None:
        self.backend = backend
        if backend == "hash":
            self.vectors: Any = [hashed_embedding(text) for text in texts]
            return
        import numpy as np

        fingerprint = hashlib.sha256(json.dumps([MODEL_NAME, texts]).encode("utf-8")).hexdigest()[:16]
        path = CACHE_DIR / f"{fingerprint}.npy"
        if path.exists():
            self.vectors = np.load(path)
            return
        self.vectors = np.array(list(fastembed_model().embed(texts)), dtype="float32")
        self.vectors /= np.linalg.norm(self.vectors, axis=1, keepdims=True)
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        np.save(path, self.vectors)

    def scores(self, query: str) -> list[float]:
        if self.backend == "hash":
            embedding = hashed_embedding(query)
            return [sum(a * b for a, b in zip(embedding, vector)) for vector in self.vectors]
        import numpy as np

        embedding = np.array(next(iter(fastembed_model().query_embed(query))), dtype="float32")
        embedding /= np.linalg.norm(embedding)
        return [float(score) for score in self.vectors @ embedding]
