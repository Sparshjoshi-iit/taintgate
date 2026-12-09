"""Multi-agent delegation (C-7): capability and trust attenuation."""

from .delegate import Delegation, attenuate, validate_delegation

__all__ = ["Delegation", "attenuate", "validate_delegation"]
