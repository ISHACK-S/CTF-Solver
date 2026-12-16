"""Modular cryptanalysis engines with compatibility entry points."""

from __future__ import annotations

from typing import Any

from .classical import analyze_classical
from .pipeline import analyze_crypto_pipeline
from .rsa import analyze_rsa
from .xor import analyze_repeating_key_xor, estimate_repeating_xor_key_lengths, rank_single_byte_xor


def analyze_crypto(text: str, source_file: str = "input") -> dict[str, Any]:
    """Backward-compatible general analysis entry point."""
    return analyze_crypto_pipeline(text, source_file)


__all__ = [
    "analyze_crypto", "analyze_crypto_pipeline", "analyze_rsa", "analyze_classical",
    "analyze_repeating_key_xor", "estimate_repeating_xor_key_lengths", "rank_single_byte_xor",
]
