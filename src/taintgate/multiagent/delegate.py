"""Multi-agent delegation with capability and trust attenuation (C-7).

A parent delegates to a child by handing it a *subset* of the parent's capabilities
and a trust label that is at least as restrictive as the parent's (joined with any
inherited data label). The child can therefore never receive greater authority or
trust than the parent permits (C5). This module is pure and deterministic.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from taintgate.provenance import Label, join

__all__ = ["Delegation", "attenuate", "validate_delegation"]

Capabilities = frozenset[str]


@dataclass(frozen=True, slots=True)
class Delegation:
    """A capability + trust context handed to an agent."""

    capabilities: Capabilities = field(default_factory=frozenset)
    trust: Label = field(default_factory=Label.trusted)

    def __post_init__(self) -> None:
        if not isinstance(self.capabilities, frozenset) and not isinstance(self.capabilities, set):
            object.__setattr__(self, "capabilities", frozenset(self.capabilities))
        if not all(isinstance(c, str) and c for c in self.capabilities):
            raise TypeError("capabilities must be non-empty str")
        if not isinstance(self.trust, Label):
            raise TypeError("trust must be a Label")


def attenuate(
    parent: Delegation,
    requested_capabilities,
    inherited_label: Label,
) -> Delegation:
    """Derive a child context: subset capabilities, no-more-trusted label.

    ``requested_capabilities`` is intersected with the parent's (attenuation).
    ``inherited_label`` is the provenance of the data handed to the child; the
    child's trust is the join of the parent's trust and that label, so it is never
    more trusted than either.
    """
    if not isinstance(parent, Delegation):
        raise TypeError("parent must be a Delegation")
    if not isinstance(inherited_label, Label):
        raise TypeError("inherited_label must be a Label")
    caps = frozenset(requested_capabilities) & parent.capabilities
    trust = join(parent.trust, inherited_label)
    return Delegation(capabilities=caps, trust=trust)


def validate_delegation(parent: Delegation, child: Delegation) -> tuple[bool, list[str]]:
    """Return ``(ok, reasons)``: is ``child`` within the authority of ``parent``?"""
    if not isinstance(parent, Delegation) or not isinstance(child, Delegation):
        raise TypeError("parent and child must be Delegation instances")
    reasons: list[str] = []
    if not (child.capabilities <= parent.capabilities):
        reasons.append(
            f"child capabilities {sorted(child.capabilities)} exceed parent "
            f"{sorted(parent.capabilities)}"
        )
    if not parent.trust.leq(child.trust):
        reasons.append(
            f"child trust {child.trust.trust.name} is more trusted than parent "
            f"{parent.trust.trust.name}"
        )
    return (not reasons, reasons)
