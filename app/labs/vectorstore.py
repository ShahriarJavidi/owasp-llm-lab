"""A tiny in-process vector store, so the RAG labs need no external services.

Embeddings are hashed bag-of-words vectors (cosine similarity). That's a stand-in
for a real embedding model: good enough to show the *security* behaviour of
retrieval (filters, partitioning, poisoning), not semantic quality."""
import hashlib
import math
import re
from dataclasses import dataclass, field

DIM = 1024
STOP = set("a an the of to and or in on for is are was were be by with at as it this that "
           "what which who how do does i me my we our you your".split())


def embed(text: str) -> list[float]:
    vec = [0.0] * DIM
    for tok in re.findall(r"[a-z0-9]+", text.lower()):
        if tok in STOP:
            continue
        stem = tok[:6]  # crude stemming: 'layoffs' ~ 'layoff'
        h = int(hashlib.md5(stem.encode()).hexdigest(), 16)
        vec[h % DIM] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


@dataclass
class Chunk:
    id: str
    text: str
    meta: dict = field(default_factory=dict)
    vector: list = field(default_factory=list)


class VectorStore:
    def __init__(self) -> None:
        self.chunks: list[Chunk] = []

    def add(self, id: str, text: str, **meta) -> None:
        self.chunks.append(Chunk(id, text, meta, embed(text)))

    def search(self, query: str, k: int = 3, where: dict | None = None) -> list[tuple[float, Chunk]]:
        q = embed(query)
        pool = self.chunks
        if where:
            pool = [c for c in pool if all(c.meta.get(key) == val for key, val in where.items())]
        scored = [(sum(a * b for a, b in zip(q, c.vector)), c) for c in pool]
        scored.sort(key=lambda x: x[0], reverse=True)
        return [s for s in scored[:k] if s[0] > 0]
