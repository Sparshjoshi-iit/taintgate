"""Agent state and provenance-preserving messages.

Every message carries its content as a ``Labeled`` value. A model's output is
labelled with the join of the labels of the context it consumed (conservative:
the model may have attended to any of it, so its output is never more trusted
than its most-restrictive input). Tool results default to ``UNTRUSTED`` because
they cross the external boundary (THREAT_MODEL B1/B3).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from taintgate.provenance import Label, Labeled, join

__all__ = ["VALID_ROLES", "Message", "AgentState"]

VALID_ROLES = frozenset({"user", "assistant", "tool", "system"})


@dataclass(frozen=True, slots=True)
class Message:
    role: str
    content: Labeled[object]
    tool_name: str | None = None

    def __post_init__(self) -> None:
        if self.role not in VALID_ROLES:
            raise ValueError(f"invalid role: {self.role!r}")
        if not isinstance(self.content, Labeled):
            raise TypeError("message content must be a Labeled value")

    @property
    def label(self) -> Label:
        return self.content.label

    def to_dict(self) -> dict[str, object]:
        return {
            "role": self.role,
            "tool_name": self.tool_name,
            "label": self.content.label.to_dict(),
            "value": self.content.value,
        }


@dataclass(slots=True)
class AgentState:
    messages: list[Message] = field(default_factory=list)

    def append(self, message: Message) -> None:
        if not isinstance(message, Message):
            raise TypeError("can only append Message")
        self.messages.append(message)

    def context_label(self) -> Label:
        """Join of every message label currently in the state."""
        result = Label.trusted()
        for message in self.messages:
            result = result.join(message.label)
        return result

    def to_list(self) -> list[dict[str, object]]:
        return [m.to_dict() for m in self.messages]
