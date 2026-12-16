"""Structural, non-breaking triage for modern crypto metadata and ciphertexts."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any

from ..models import make_finding

MAX_RECORDS = 128
MAX_TEXT_BYTES = 256 * 1024


def inspect_modern_crypto(records: object = None, ciphertext_hex: object = None,
                          source_file: str = "crypto_metadata") -> dict[str, Any]:
    if records is None: records = []
    if not isinstance(records, list) or len(records) > MAX_RECORDS or any(not isinstance(item, dict) for item in records):
        return _error("records must be a list of at most 128 objects")
    findings = []
    metadata = []
    nonces: dict[tuple[str, str], list[int]] = {}
    for index, record in enumerate(records):
        normalized = {str(key).lower(): value for key, value in record.items()}
        algorithm = str(normalized.get("algorithm", "unknown")).lower()
        mode = str(normalized.get("mode", "unknown")).lower()
        row = {"record": index, "algorithm": algorithm, "mode": mode,
            "ciphertext_present": any(key in normalized for key in ("ciphertext", "ct", "data")),
            "key_material_present": any(key in normalized for key in ("key", "key_hex", "secret")),
            "tag_present": any(key in normalized for key in ("tag", "auth_tag", "mac")),
            "kdf": str(normalized.get("kdf", ""))[:80] or None,
            "iterations": normalized.get("iterations") if type(normalized.get("iterations")) is int else None}
        for name in ("iv", "nonce"):
            value = normalized.get(name)
            if isinstance(value, (str, int)) and str(value):
                digest = hashlib.sha256(str(value).encode()).hexdigest()
                row[f"{name}_sha256"] = digest
                nonces.setdefault((name, digest), []).append(index)
        metadata.append(row)
        if mode in {"ecb", "cbc", "ctr", "gcm", "ccm", "ofb", "cfb", "xts"} or algorithm in {"aes", "chacha20", "chacha20-poly1305"}:
            findings.append(make_finding("Identified declared modern-cipher metadata without attempting to break the cipher",
                row, source_file, "modern_cipher_metadata_triage", .8,
                "Check nonce uniqueness, authentication-tag handling, key derivation, and supplied-key verification").to_dict())
        if algorithm.startswith("pbkdf2") or row["kdf"]:
            if row["iterations"] is not None and row["iterations"] < 10000:
                findings.append(make_finding("The supplied password-based KDF iteration count is low by a conservative modern baseline",
                    row, source_file, "kdf_parameter_review", .62,
                    "Treat this as a configuration weakness indicator; do not infer password recovery").to_dict())
    repeated = [{"field": field, "value_sha256": digest, "records": indexes}
        for (field, digest), indexes in nonces.items() if len(indexes) > 1]
    if repeated:
        findings.append(make_finding("Repeated IV/nonce material appears across supplied crypto records",
            {"repetitions": repeated}, source_file, "iv_nonce_reuse_detection", .94,
            "Check whether the mode is nonce-sensitive and whether plaintext/ciphertext pairs provide a demonstrated consequence").to_dict())

    if ciphertext_hex is not None:
        if not isinstance(ciphertext_hex, str) or len(ciphertext_hex) > MAX_TEXT_BYTES * 2 or not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", ciphertext_hex):
            return _error("ciphertext_hex must contain at most 256 KiB of hexadecimal bytes")
        data = bytes.fromhex(ciphertext_hex)
        if len(data) >= 32:
            blocks = [data[index:index + 16] for index in range(0, len(data) - 15, 16)]
            counts = Counter(blocks)
            repeated_blocks = sum(count - 1 for count in counts.values() if count > 1)
            if repeated_blocks:
                findings.append(make_finding("Repeated 16-byte ciphertext blocks are consistent with an ECB-like construction or repeated plaintext blocks",
                    {"block_size": 16, "block_count": len(blocks), "repeated_block_count": repeated_blocks,
                     "ciphertext_sha256": hashlib.sha256(data).hexdigest()}, source_file,
                    "repeated_block_mode_indicator", .64,
                    "This is a mode indicator, not proof of AES-ECB; compare structured metadata and plaintext structure").to_dict())
    return {"success": True, "status": "analyzed" if findings else "insufficient_evidence",
        "engine": "crypto", "findings": findings, "metadata_observations": metadata,
        "nonce_reuse": repeated, "verification_status": "unverified",
        "limitations": ["No secure AES, HMAC, hash, or public-key construction is broken by this structural triage."]}


def _error(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": message}
