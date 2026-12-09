"""Detector (C-10): deterministic advisory signal."""

from .detector import INJECTION_INDICATORS, Detector, DetectorScore
from .learned import LearnedDetector

__all__ = ["Detector", "DetectorScore", "LearnedDetector", "INJECTION_INDICATORS"]
