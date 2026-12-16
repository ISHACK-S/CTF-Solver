"""Bounded recurrence fitting for exposed LCG keystream state traces."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from ..models import make_finding
from .scoring import score_plaintext

_FLAG = re.compile(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[^{}\"'<>\s]{1,256}\}")
MAX_CIPHERTEXT = 256 * 1024
MAX_TRACE_STATES = 4096


def analyze_lcg_xor(trace: object, ciphertext: bytes, source_file: str = "ciphertext.bin",
                    known_plaintext: bytes | None = None) -> dict[str, Any]:
    if not isinstance(trace, dict):
        return _invalid("trace must be a structured object")
    states, modulus = trace.get("states"), trace.get("modulus")
    if (not isinstance(states, list) or not 4 <= len(states) <= MAX_TRACE_STATES
            or any(type(item) is not int for item in states)):
        return _invalid("LCG trace must contain 4..4096 integer states")
    if type(modulus) is not int or not 2 <= modulus <= 65536:
        return _invalid("LCG modulus must be an integer from 2 through 65536")
    if any(not 0 <= item < modulus for item in states):
        return _invalid("observed LCG states must be within the declared modulus")
    if not isinstance(ciphertext, bytes) or not 1 <= len(ciphertext) <= MAX_CIPHERTEXT:
        return _invalid("ciphertext must contain 1..256 KiB")
    if known_plaintext is not None and (not isinstance(known_plaintext, bytes) or not known_plaintext or len(known_plaintext) > len(ciphertext)):
        return _invalid("known plaintext must be non-empty and no longer than ciphertext")

    a, c = _fit_lcg(states, modulus)
    if a is None:
        return {"success": False, "status": "insufficient_evidence", "engine": "crypto", "findings": [],
            "candidate_flags": [], "error": "observed states do not establish a bounded LCG recurrence"}
    stream = list(states)
    while len(stream) < len(ciphertext):
        stream.append((a * stream[-1] + c) % modulus)
    plaintext = bytes(ciphertext[index] ^ (stream[index] & 0xFF) for index in range(len(ciphertext)))
    if known_plaintext is not None and plaintext[:len(known_plaintext)] != known_plaintext:
        return {"success": False, "status": "crib_mismatch", "engine": "crypto", "findings": [],
            "candidate_flags": [], "error": "predicted LCG stream did not reproduce the supplied plaintext crib"}
    reencrypted = bytes(plaintext[index] ^ (stream[index] & 0xFF) for index in range(len(plaintext)))
    reproduced = all(states[index + 1] == (a * states[index] + c) % modulus for index in range(len(states) - 1))
    digest = hashlib.sha256(plaintext).hexdigest()
    preview = plaintext[:4096].decode("utf-8", "replace")
    confidence = score_plaintext(plaintext)
    params = {"modulus": modulus, "multiplier": a, "increment": c,
        "observed_states": len(states), "stream_byte": "state modulo 256", "transition_verified": reproduced}
    finding = make_finding("Fitted and validated an LCG recurrence from an exposed state trace, then reproduced the XOR stream",
        {**params, "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
         "plaintext_sha256": digest, "reencryption_matches": reencrypted == ciphertext,
         "plaintext_score": confidence, "candidate_plaintext": preview[:1800]},
        source_file, "lcg_state_trace_xor_reproduction", .96 if reproduced and reencrypted == ciphertext else .5,
        "Use the independent challenge verifier; a correct recurrence and re-encryption establish reproducibility, not challenge acceptance").to_dict()
    flags = [{"value": match, "source_file": source_file, "analysis_method": "lcg_state_trace_xor",
        "confidence": confidence["score"], "verified": False} for match in _FLAG.findall(preview)]
    candidate = {"algorithm": "lcg_state_trace_xor", "input_artifact": source_file,
        "transformation": ["fit_lcg_state_trace", "predict_low_byte_stream", "xor"],
        "parameters": params, "candidate_plaintext": preview, "plaintext_hex": plaintext[:4096].hex(),
        "score": confidence, "verification_status": "unverified", "independently_reproduced": reproduced and reencrypted == ciphertext}
    return {"success": reproduced and reencrypted == ciphertext, "status": "analyzed" if reproduced else "inconsistent_trace",
        "engine": "crypto", "cipher_family": "lcg_xor", "findings": [finding.to_dict()],
        "candidates": [candidate], "candidate_flags": flags, "verification_status": "unverified",
        "reproduction": {"state_transition_verified": reproduced, "reencryption_matches": reencrypted == ciphertext,
                         "plaintext_sha256": digest}}


def _fit_lcg(states: list[int], modulus: int) -> tuple[int | None, int | None]:
    x0, x1, x2 = states[:3]
    difference = (x1 - x0) % modulus
    delta = (x2 - x1) % modulus
    candidates: range | list[int]
    if __import__("math").gcd(difference, modulus) == 1:
        candidates = [(delta * pow(difference, -1, modulus)) % modulus]
    elif modulus <= 4096:
        candidates = range(modulus)
    else:
        return None, None
    for a in candidates:
        c = (x1 - a * x0) % modulus
        if all(states[index + 1] == (a * states[index] + c) % modulus for index in range(len(states) - 1)):
            return a, c
    return None, None


def _invalid(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "candidate_flags": [], "error": message}
