from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable, Optional

from rank_bm25 import BM25Okapi

from .ollama_client import OllamaConfig, OllamaError, embed


@dataclass(frozen=True)
class Chunk:
    id: str
    text: str


def _normalize(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def chunk_text(
    text: str,
    *,
    max_chars: int = 1600,
    overlap_lines: int = 2,
) -> list[Chunk]:
    """
    Simple line-based chunker that preserves evidence lines.
    Keeps chunks small enough for local models and retrieval.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # keep original lines; don't drop empties entirely (they help segmentation)
    chunks: list[Chunk] = []
    cur: list[str] = []
    cur_chars = 0
    start_line = 1

    def flush(end_line: int) -> None:
        nonlocal cur, cur_chars, start_line
        if not cur:
            return
        body = "\n".join(cur).rstrip() + "\n"
        chunks.append(Chunk(id=f"L{start_line}-L{end_line}", text=body))
        # overlap a little for continuity
        if overlap_lines > 0:
            cur = cur[-overlap_lines:]
        else:
            cur = []
        cur_chars = sum(len(x) + 1 for x in cur)
        start_line = max(1, end_line - len(cur) + 1)

    for i, line in enumerate(lines, start=1):
        add = line + "\n"
        if cur_chars + len(add) > max_chars and cur:
            flush(i - 1)
        if not cur:
            start_line = i
        cur.append(line)
        cur_chars += len(add)

    flush(len(lines))
    # remove obviously empty chunks
    return [c for c in chunks if _normalize(c.text)]


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(x * x for x in b)) or 1.0
    return dot / (na * nb)


class Retriever:
    def __init__(self, chunks: list[Chunk]) -> None:
        self.chunks = chunks

    def query(self, q: str, *, top_k: int = 6) -> list[Chunk]:
        raise NotImplementedError


class EmbeddingRetriever(Retriever):
    def __init__(self, chunks: list[Chunk], *, config: OllamaConfig) -> None:
        super().__init__(chunks)
        self._config = config
        self._embeddings: list[list[float]] = [embed(c.text, config=config) for c in chunks]

    def query(self, q: str, *, top_k: int = 6) -> list[Chunk]:
        qv = embed(q, config=self._config)
        scored = [(_cosine(qv, ev), idx) for idx, ev in enumerate(self._embeddings)]
        scored.sort(reverse=True, key=lambda t: t[0])
        return [self.chunks[i] for _, i in scored[:top_k]]


class BM25Retriever(Retriever):
    def __init__(self, chunks: list[Chunk]) -> None:
        super().__init__(chunks)
        self._tokenized = [_tokenize(c.text) for c in chunks]
        self._bm25 = BM25Okapi(self._tokenized)

    def query(self, q: str, *, top_k: int = 6) -> list[Chunk]:
        scores = self._bm25.get_scores(_tokenize(q))
        ranked = sorted(range(len(scores)), key=lambda i: float(scores[i]), reverse=True)
        return [self.chunks[i] for i in ranked[:top_k]]


def _tokenize(text: str) -> list[str]:
    text = text.lower()
    # keep security-relevant tokens (versions, CVE strings, headers)
    text = re.sub(r"[^a-z0-9:_\.\-/]+", " ", text)
    return [t for t in text.split() if t]


def build_retriever(
    chunks: list[Chunk],
    *,
    config: OllamaConfig,
    prefer_embeddings: bool = True,
) -> Retriever:
    if prefer_embeddings:
        try:
            return EmbeddingRetriever(chunks, config=config)
        except OllamaError:
            # fall back to BM25 when embed model isn't available
            pass
        except Exception:
            pass
    return BM25Retriever(chunks)


def format_context(chunks: Iterable[Chunk]) -> str:
    parts: list[str] = []
    for c in chunks:
        parts.append(f"[{c.id}]\n{c.text}")
    return "\n---\n".join(parts).strip()


def summarize_input_stats(text: str, chunks: list[Chunk]) -> str:
    lines = text.count("\n") + 1 if text else 0
    chars = len(text)
    return f"{lines} lines, {chars} chars, {len(chunks)} chunks"
