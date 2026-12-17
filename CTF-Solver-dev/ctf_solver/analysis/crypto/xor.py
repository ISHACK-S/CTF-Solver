"""Single-byte and repeating-key XOR analysis."""

from __future__ import annotations

import base64
import re
from typing import Any

from .scoring import english_byte_score, score_plaintext


def rank_single_byte_xor(data: bytes, limit: int = 10) -> list[dict[str, Any]]:
    if not data or len(data) > 256 * 1024:
        return []
    ranked = []
    for key in range(256):
        plaintext = bytes(byte ^ key for byte in data)
        ranked.append({"key": key, "key_hex": f"{key:02x}", "score": score_plaintext(plaintext), "plaintext_preview": _preview(plaintext), "plaintext_hex": plaintext[:4096].hex(), "plaintext_base64": base64.b64encode(plaintext[:4096]).decode("ascii")})
    return sorted(ranked, key=lambda item: (-item["score"]["score"], -item["score"]["printable_ratio"], item["key"]))[:max(1, min(limit, 32))]


def estimate_repeating_xor_key_lengths(data: bytes, min_length: int = 2, max_length: int = 40) -> list[dict[str, Any]]:
    if not isinstance(data, bytes) or type(min_length) is not int or type(max_length) is not int or not 2 <= min_length <= max_length <= 64:
        raise ValueError("key length range must be within 2..64")
    if len(data) > 256 * 1024:
        raise ValueError("XOR input exceeds 256 KiB")
    ranked = []
    for size in range(min_length, min(max_length, len(data) // 4) + 1):
        blocks = [data[offset:offset + size] for offset in range(0, min(len(data), size * 9), size)]
        distances = [_hamming(a, b) / (size * 8) for a, b in zip(blocks, blocks[1:]) if len(a) == len(b) == size]
        if len(distances) >= 2:
            ranked.append({"key_length": size, "normalized_hamming_distance": round(sum(distances) / len(distances), 6), "block_pairs": len(distances)})
    return sorted(ranked, key=lambda item: (item["normalized_hamming_distance"], item["key_length"]))


def analyze_repeating_key_xor(data: bytes, max_key_length: int = 40, candidate_key_lengths: int = 5,
                              known_plaintext: bytes | None = None, mode: str = "text", key_length: int | None = None,
                              source_file: str = "input") -> dict[str, Any]:
    if not isinstance(data, bytes) or not 8 <= len(data) <= 256 * 1024:
        return _invalid("ciphertext must be bytes between 8 bytes and 256 KiB")
    if mode not in {"text", "binary"}:
        return _invalid("mode must be text or binary")
    if mode == "binary" and (known_plaintext is None or key_length is None):
        return {"success": False, "status": "insufficient_evidence", "findings": [], "error": "binary XOR analysis needs an explicit key length and known-plaintext crib"}
    if (type(max_key_length) is not int or type(candidate_key_lengths) is not int
            or not 2 <= max_key_length <= 64 or not 1 <= candidate_key_lengths <= 12):
        return _invalid("key-search bounds are outside the supported limits")
    if key_length is not None and (not isinstance(key_length, int) or isinstance(key_length, bool) or not 2 <= key_length <= min(max_key_length, 64)):
        return _invalid("explicit key length is outside the configured bounds")
    lengths = estimate_repeating_xor_key_lengths(data, key_length, key_length) if key_length is not None else estimate_repeating_xor_key_lengths(data, 2, min(max_key_length, len(data) // 4))
    if known_plaintext is not None:
        crib = bytes(known_plaintext)
        if not crib or len(crib) > len(data):
            return _invalid("known plaintext must be non-empty and no longer than ciphertext")
        lengths = sorted(lengths, key=lambda item: (item["key_length"] > len(crib), item["normalized_hamming_distance"], item["key_length"]))
    lengths = lengths[:candidate_key_lengths]
    candidates = []
    flag_candidates = []
    for item in lengths:
        size = item["key_length"]
        if known_plaintext is not None:
            key = [None] * size
            for index, plain_byte in enumerate(known_plaintext):
                position = index % size
                value = data[index] ^ plain_byte
                if key[position] is not None and key[position] != value:
                    key = []
                    break
                key[position] = value
            if not key or any(value is None for value in key):
                continue
            key_bytes = bytes(key)
        else:
            sample = data[:16384]
            columns = [sample[index::size] for index in range(size)]
            key_bytes = bytes(_best_column_key(column) for column in columns)
        plaintext = bytes(byte ^ key_bytes[index % size] for index, byte in enumerate(data))
        score = score_plaintext(plaintext) if mode == "text" else {"score": 1.0 if known_plaintext else 0.0, "crib_matches": len(known_plaintext or b"")}
        if known_plaintext is not None and plaintext[:len(known_plaintext)] != known_plaintext:
            continue
        canonical = _minimal_period(key_bytes)
        candidate = {"key_length": len(canonical), "estimated_key_length": size, "key_hex": canonical.hex(), "key_base64": base64.b64encode(canonical).decode("ascii"), "normalized_hamming_distance": item["normalized_hamming_distance"], "score": score, "plaintext_preview": _preview(plaintext), "plaintext_hex": plaintext[:4096].hex(), "plaintext_base64": base64.b64encode(plaintext[:4096]).decode("ascii"), "verified": False, "input_artifact": source_file}
        if not any(existing["plaintext_hex"] == candidate["plaintext_hex"] for existing in candidates):
            candidates.append(candidate)
            for match in re.findall(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[^{}\"'<>\s]{1,256}\}", plaintext.decode("utf-8", errors="replace")):
                flag_candidates.append({"value": match, "source_file": source_file,
                    "analysis_method": "repeating_xor_column_frequency", "confidence": score["score"],
                    "verified": False})
    candidates.sort(key=lambda item: (-item["score"]["score"], item["normalized_hamming_distance"], item["estimated_key_length"]))
    findings = []
    if lengths:
        findings.append({"description": "Estimated repeating-XOR key lengths using normalized adjacent-block Hamming distance", "evidence": {"ranked_key_lengths": lengths}, "source_file": source_file, "analysis_method": "repeating_xor_hamming_distance", "algorithm": "repeating_key_xor", "input_artifact": source_file, "transformation": ["key_length_estimation"], "parameters": {"max_key_length": max_key_length}, "candidate_plaintext": None, "verification_status": "unverified", "confidence": 0.5, "suggested_next_step": "Compare plaintext scores across candidate key lengths and verify with a known crib"})
    if candidates:
        findings.append({"description": "Recovered repeating-XOR key candidates by transposed single-byte column analysis", "evidence": {"candidates": candidates}, "source_file": source_file, "analysis_method": "repeating_xor_column_frequency", "algorithm": "repeating_key_xor", "input_artifact": source_file, "transformation": ["column_transposition", "single_byte_xor"], "parameters": {"mode": mode, "candidate_key_lengths": [item["key_length"] for item in lengths]}, "candidate_plaintext": candidates[0]["plaintext_preview"], "verification_status": "unverified", "confidence": candidates[0]["score"]["score"] if mode == "text" else 1.0, "suggested_next_step": "Independently verify the recovered key against the ciphertext and challenge context"})
    return {"success": bool(candidates), "status": "analyzed" if candidates else "insufficient_evidence", "engine": "crypto", "cipher_family": "repeating_key_xor", "input_artifact": source_file, "findings": findings, "ranked_key_lengths": lengths, "candidates": candidates, "candidate_flags": flag_candidates, "verification_status": "unverified"}


def _best_column_key(column: bytes) -> int:
    return max(range(256), key=lambda key: (english_byte_score(bytes(byte ^ key for byte in column)), -key))


def _hamming(left: bytes, right: bytes) -> int:
    return sum((a ^ b).bit_count() for a, b in zip(left, right))


def _minimal_period(key: bytes) -> bytes:
    for size in range(1, len(key) + 1):
        if len(key) % size == 0 and key == key[:size] * (len(key) // size):
            return key[:size]
    return key


def _preview(value: bytes, limit: int = 160) -> str:
    return "".join(char if char.isprintable() or char in "\r\n\t" else "�" for char in value[:limit].decode("utf-8", errors="replace"))


def _invalid(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "findings": [], "error": message}
