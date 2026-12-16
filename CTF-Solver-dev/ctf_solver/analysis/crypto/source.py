"""Static-only inspection of supplied source for custom crypto construction clues."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from ..models import make_finding

MAX_SOURCE_BYTES = 256 * 1024
_PATTERNS = {
    "lcg": r"(?is)(?:state|seed)\s*=\s*\([^\n]{0,180}(?:\*|\+)[^\n]{0,180}%\s*(?:modulus|mod|m)\b|\blcg\b",
    "xorshift": r"(?is)xorshift|state\s*\^=\s*state\s*<<|state\s*\^=\s*state\s*>>",
    "lfsr": r"(?is)lfsr|feedback\s*(?:bit|tap)|\bpolynomial\b.{0,80}(?:xor|\^)",
    "xor_stream": r"(?is)\^\s*(?:key|stream|keystream|mask)|(?:cipher|encrypted)\s*\[[^\]]+\]\s*\^",
    "substitution": r"(?is)s.?box|substitution.{0,40}(?:table|map|lookup)|permutation.{0,40}(?:table|map)",
    "feistel": r"(?is)feistel|round_function|left\s*,\s*right\s*=",
    "aes": r"(?is)\bAES\b|AES\.new|Cipher\s*\(\s*algorithms\.AES|createCipheriv",
    "weak_kdf": r"(?is)md5\s*\(.*password|sha1\s*\(.*password|pbkdf2.{0,80}(?:iterations\s*=\s*[0-9]{1,5}|[0-9]{1,5})",
}


def inspect_crypto_source(path: Path, source_file: str) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        return _error(type(error).__name__)
    if len(raw) > MAX_SOURCE_BYTES:
        return _error("source file exceeds the 256 KiB static-inspection bound")
    text = raw.decode("utf-8", "replace")
    indicators = []
    for name, pattern in _PATTERNS.items():
        for match in re.finditer(pattern, text[:MAX_SOURCE_BYTES]):
            line = text.count("\n", 0, match.start()) + 1
            excerpt = text[max(0, match.start()-60):min(len(text), match.end()+60)].replace("\r", " ").replace("\n", " ")[:240]
            indicators.append({"construction": name, "line": line, "excerpt": excerpt})
            if len(indicators) >= 64: break
    findings = []
    if indicators:
        findings.append(make_finding("Found source-level cryptographic construction indicators without executing the supplied code",
            {"indicators": indicators, "source_sha256": hashlib.sha256(raw).hexdigest(),
             "execution_performed": False}, source_file, "static_crypto_source_pattern_review", .66,
            "Trace constants and data flow statically; do not treat pattern matches as proof of a vulnerability").to_dict())
    return {"success": True, "status": "analyzed" if indicators else "insufficient_evidence",
        "engine": "crypto", "findings": findings, "indicators": indicators,
        "source_sha256": hashlib.sha256(raw).hexdigest(), "execution_performed": False,
        "limitations": ["Pattern matches can be false positives and do not reconstruct arbitrary programs."]}


def _error(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": message}
