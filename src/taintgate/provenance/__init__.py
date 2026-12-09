"""Provenance: the single definition of the security label lattice.

Every other module imports labels from here. Do not redefine trust labels,
the join, or propagation semantics anywhere else (Agents.md invariant 3).
"""

from .label import FAIL_CLOSED_TAGS, UNLABELED_TAG, Label, Trust, join
from .labeled import Labeled, label_of, propagate_op
from .path import ProvenanceMap, extract_arg_provenance

__all__ = [
    "Trust",
    "Label",
    "join",
    "Labeled",
    "label_of",
    "propagate_op",
    "ProvenanceMap",
    "extract_arg_provenance",
    "UNLABELED_TAG",
    "FAIL_CLOSED_TAGS",
]
