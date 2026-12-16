"""Bounded hash-family identification and candidate verification."""
from __future__ import annotations

import hashlib
import re
from typing import Any

_BY_HEX_LENGTH = {
    32: ["md5", "md4 (unsupported)", "ntlm (md4-based)"],
    40: ["sha1", "ripemd160"],
    56: ["sha224", "sha3_224"],
    64: ["sha256", "sha3_256", "blake2s"],
    96: ["sha384", "sha3_384"],
    128: ["sha512", "sha3_512", "blake2b"],
}
_SUPPORTED = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "blake2s", "blake2b", "ripemd160"}


def analyze_hash(digest: object, candidate: object = None, algorithms: object = None) -> dict[str, Any]:
    if not isinstance(digest, str) or len(digest) > 256 or not re.fullmatch(r"[0-9a-fA-F]+", digest):
        return _error("digest must be a bounded hexadecimal string")
    if len(digest) % 2:
        return _error("hexadecimal digest must have an even number of characters")
    if candidate is not None and (not isinstance(candidate, str) or len(candidate.encode("utf-8")) > 65536):
        return _error("candidate plaintext must be text no larger than 64 KiB")
    possible = list(_BY_HEX_LENGTH.get(len(digest), []))
    selected = algorithms if algorithms is not None else sorted(_SUPPORTED)
    if not isinstance(selected, list) or len(selected) > 16 or any(not isinstance(name, str) or name not in _SUPPORTED for name in selected):
        return _error("algorithms must be a list of at most 16 supported hashlib names")
    matches = []
    if candidate is not None:
        raw = candidate.encode("utf-8")
        for name in selected:
            try:
                calculated = hashlib.new(name, raw).hexdigest()
            except (ValueError, TypeError):
                continue
            if calculated.lower() == digest.lower():
                matches.append({"algorithm": name, "candidate_sha256": hashlib.sha256(raw).hexdigest(), "verified": True})
    return {"success": True, "status": "analyzed", "engine": "crypto", "operations_attempted": ["digest_length_classification"] + (["candidate_digest_verification"] if candidate is not None else []),
            "findings": [], "evidence": {"digest_hex": digest.lower(), "hex_length": len(digest), "possible_families": possible,
                                        "algorithm_matches": matches, "candidate_checked": candidate is not None},
            "limitations": ["Digest length narrows possible families but does not uniquely identify an algorithm.",
                            "A candidate match verifies only that the candidate produces this digest; it does not prove the candidate is the challenge answer."],
            "suggested_follow_up_operations": ["crypto.rsa", "crypto.text"], "candidate_values": [], "verification_status": "unverified"}


def _error(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": message}
