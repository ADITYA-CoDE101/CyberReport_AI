from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

import requests


@dataclass(frozen=True)
class OllamaConfig:
    base_url: str = "http://127.0.0.1:11434"
    model: str = "dolphin-phi:latest"
    embed_model: str = "nomic-embed-text"
    timeout_s: int = 300


class OllamaError(RuntimeError):
    pass


def _post_json(url: str, payload: dict[str, Any], timeout_s: int) -> dict[str, Any]:
    try:
        resp = requests.post(url, json=payload, timeout=timeout_s)
    except requests.RequestException as e:
        raise OllamaError(f"Failed to reach Ollama at {url}: {e}") from e
    if resp.status_code != 200:
        raise OllamaError(f"Ollama error {resp.status_code}: {resp.text}")
    try:
        return resp.json()
    except ValueError as e:
        raise OllamaError(f"Invalid JSON from Ollama: {resp.text[:500]}") from e


def generate_markdown(
    prompt: str,
    *,
    config: OllamaConfig,
    system: Optional[str] = None,
) -> str:
    url = f"{config.base_url}/api/generate"
    payload: dict[str, Any] = {
        "model": config.model,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.1,
            "top_p": 0.9,
        },
    }
    if system:
        payload["system"] = system
    data = _post_json(url, payload, timeout_s=config.timeout_s)
    return str(data.get("response", "")).strip()


def embed(
    text: str,
    *,
    config: OllamaConfig,
    model: Optional[str] = None,
) -> list[float]:
    url = f"{config.base_url}/api/embeddings"
    payload: dict[str, Any] = {
        "model": model or config.embed_model,
        "prompt": text,
    }
    data = _post_json(url, payload, timeout_s=config.timeout_s)
    emb = data.get("embedding")
    if not isinstance(emb, list) or not emb:
        raise OllamaError("Ollama embeddings returned empty result.")
    return [float(x) for x in emb]
