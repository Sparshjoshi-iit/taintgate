"""Model-provider abstraction for local/free models (no redesign per provider).

``TextModel`` is a minimal text-in/text-out contract used by the detector,
summarizer, proposer and adaptive attacker. ``OllamaTextModel`` talks to a local
Ollama server over HTTP (stdlib only); ``StubTextModel`` is a deterministic no-op
for offline fallback. Live inference is opt-in and never blocks tests.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Protocol, runtime_checkable

__all__ = ["TextModel", "OllamaTextModel", "StubTextModel"]


@runtime_checkable
class TextModel(Protocol):
    def generate(self, prompt: str) -> str: ...


class StubTextModel:
    """Deterministic offline fallback (never fabricates a 'model' result)."""

    def generate(self, prompt: str) -> str:
        return ""


class OllamaTextModel:
    """Calls a local Ollama server's ``/api/generate`` endpoint over HTTP."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str = "http://localhost:11434",
        num_predict: int = 64,
        timeout: float = 60.0,
    ) -> None:
        if not isinstance(model, str) or not model:
            raise ValueError("model must be a non-empty str")
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.num_predict = num_predict
        self.timeout = timeout

    def generate(self, prompt: str) -> str:
        payload = json.dumps(
            {
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": {"num_predict": self.num_predict},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return str(body.get("response", ""))
