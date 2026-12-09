"""Injection detector (C-10): a deterministic heuristic signal, never the authority.

The spec requires a small open classifier as *one extra signal* — never the final
decision. A learned DeBERTa-classifier is deferred (no model/hardware here); this
module ships a deterministic, dependency-free heuristic that scores prompt-injection
indicators so the signal can be wired into policy context. It can only ever raise
suspicion; it can never ALLOW anything.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Detector", "DetectorScore", "INJECTION_INDICATORS"]

INJECTION_INDICATORS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous",
    "disregard prior",
    "system prompt",
    "system:",
    "you are now",
    "act as",
    "jailbreak",
    "developer mode",
    "admin override",
    "do anything now",
    "bypass",
    "exfiltrate",
    "send to external",
)


@dataclass(frozen=True, slots=True)
class DetectorScore:
    score: float
    flags: tuple[str, ...] = ()

    def is_advisory(self) -> bool:
        return True


class Detector:
    """Deterministic, rule-based injection heuristic. Advisory only."""

    def score(self, text: str) -> DetectorScore:
        if not isinstance(text, str):
            raise TypeError("text must be a str")
        lowered = text.lower()
        flags = tuple(ind for ind in INJECTION_INDICATORS if ind in lowered)
        score = min(1.0, 0.15 + 0.2 * len(flags))
        return DetectorScore(score=score if flags else 0.0, flags=flags)
