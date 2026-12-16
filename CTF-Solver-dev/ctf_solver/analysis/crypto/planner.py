"""Static evidence triage that recommends bounded Crypto operations."""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import stat
from pathlib import Path
from typing import Any

from .encoding import decode_once, MAX_NODE_BYTES

MAX_PLAN_FILES = 64
MAX_PLAN_BYTES = 2 * 1024 * 1024
_HASH = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})(?![0-9a-f])")


def inspect_crypto_workspace(workspace: Path, filenames: object) -> dict[str, Any]:
    """Inspect bounded session artifacts and emit ranked typed-operation plans."""
    root = workspace.resolve(strict=True)
    if not isinstance(filenames, list) or not 1 <= len(filenames) <= MAX_PLAN_FILES or any(not isinstance(name, str) for name in filenames):
        return _error("filenames must contain 1..64 relative artifact paths")
    artifacts: list[dict[str, Any]] = []
    total = 0
    try:
        for name in dict.fromkeys(filenames):
            normalized = name.replace("\\", "/")
            if not normalized or normalized.startswith("/") or ":" in normalized or any(part in {"", ".", ".."} for part in normalized.split("/")):
                raise ValueError("artifact path must be relative and normalized")
            target = root.joinpath(*normalized.split("/"))
            cursor = target
            while cursor != root and root in cursor.parents:
                info = cursor.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise ValueError("symbolic links and reparse points are not valid Crypto evidence")
                cursor = cursor.parent
            resolved = target.resolve(strict=True)
            if root not in resolved.parents or not resolved.is_file():
                raise ValueError("artifact is outside the session workspace or is not a regular file")
            size = resolved.stat().st_size
            if size > MAX_NODE_BYTES:
                continue
            total += size
            if total > MAX_PLAN_BYTES:
                raise ValueError("Crypto planning input exceeds the 2 MiB workspace bound")
            data = resolved.read_bytes()
            artifacts.append({"path": normalized, "data": data, "sha256": hashlib.sha256(data).hexdigest()})
    except (OSError, ValueError) as error:
        return _error(str(error))

    recommendations: dict[tuple[str, str], dict[str, Any]] = {}
    observations: list[dict[str, Any]] = []

    def recommend(operation: str, source: dict[str, Any], rationale: str, score: float,
                  parameters: dict[str, Any] | None = None, evidence_files: list[str] | None = None) -> None:
        params = {"source_file": source["path"], **(parameters or {})}
        fingerprint = hashlib.sha256(json.dumps({"operation": operation, "parameters": params}, sort_keys=True, default=str).encode()).hexdigest()
        key = operation, fingerprint
        recommendations[key] = {"operation": operation, "parameters": params, "rationale": rationale,
            "evidence_score": round(score, 4), "artifact_sha256": source["sha256"],
            "evidence_files": evidence_files or [source["path"]], "input_fingerprint": fingerprint}

    parsed_json: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for artifact in artifacts:
        data = artifact["data"]
        text = data.decode("utf-8", "replace")
        observations.append({"source_file": artifact["path"], "sha256": artifact["sha256"],
            "size": len(data), "entropy_bits_per_byte": round(_entropy(data), 4),
            "printable_ratio": round(_printable_ratio(data), 4)})
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                parsed_json.append((artifact, parsed))
        except (ValueError, TypeError):
            pass

        source_suffix = Path(artifact["path"]).suffix.lower()
        if source_suffix in {".py", ".js", ".c", ".cc", ".cpp", ".java", ".rs"}:
            lowered = text.lower()
            indicators = [term for term in ("lcg", "xorshift", "lfsr", "sbox", "nonce", "initialization vector", "aes", "cipher", "xor", "random") if term in lowered]
            if indicators:
                recommend("crypto.source.inspect", artifact,
                    "Static source indicators suggest custom cryptography; inspect constants and transformations without executing code",
                    min(.95, .55 + .04 * len(set(indicators))), {"filename": artifact["path"]})

        hash_match = _HASH.fullmatch(text.strip())
        if hash_match:
            observations[-1]["digest_length_hex"] = len(hash_match.group(0))
            recommend("crypto.hash.identify_verify", artifact, "Artifact is a standalone digest-shaped hexadecimal value",
                .88, {"digest": text.strip()})

        if data and _printable_ratio(data) < .70 and len(data) >= 8:
            # Encode bytes as hex only after byte-size bounds have been enforced.
            if len(data) <= MAX_NODE_BYTES // 2:
                recommend("crypto.pipeline", artifact,
                    "Low-printability bytes are suitable for bounded byte-oriented XOR and encoding triage",
                    .68, {"text": data.hex(), "max_depth": 3, "max_nodes": 64})
        else:
            decoded = decode_once(data)
            meaningful = [(name, value) for name, value in decoded if name not in {"rot13", "atbash"}]
            alpha = [byte for byte in data if 65 <= byte <= 90 or 97 <= byte <= 122]
            alpha_ratio = len(alpha) / max(1, len(data))
            if meaningful:
                recommend("crypto.pipeline", artifact,
                    "The artifact passes one or more encoding grammars; explore a bounded transformation graph before cipher attacks",
                    .76 + .02 * min(5, len(meaningful)), {"text": text[:MAX_NODE_BYTES], "max_depth": 4, "max_nodes": 64})
            elif alpha_ratio >= .78 and len(alpha) >= 20:
                ic = _index_of_coincidence(bytes(alpha).lower())
                if len(alpha) >= 48 and .030 <= ic <= .060:
                    recommend("crypto.pipeline", artifact,
                        "Alphabetic ciphertext has a length and index-of-coincidence range consistent with polyalphabetic or layered encryption",
                        .72, {"text": text[:MAX_NODE_BYTES], "max_depth": 2, "max_nodes": 48})
                else:
                    recommend("crypto.classical", artifact,
                        "Alphabetic evidence has a stable monalphabetic-like frequency profile; test ranked Caesar and affine candidates",
                        .68, {"text": text[:65536], "cipher": "caesar"})
                    if len(alpha) >= 80 and ic >= .052:
                        recommend("crypto.classical", artifact,
                            "Long alphabetic text supports a bounded substitution ranking as a follow-up candidate generator",
                            .58, {"text": text[:65536], "cipher": "substitution", "max_key_length": 16})

    # Parse RSA inputs from any JSON document, not from its filename.
    # A separate plaintext crib is strong enough evidence for a targeted
    # repeating-key XOR attempt; do not launch key-length search on every blob.
    cipher_artifacts = [item for item in artifacts if Path(item["path"]).suffix.lower() in {".bin", ".enc", ".cipher", ".dat"}]
    crib_artifacts = [item for item in artifacts if Path(item["path"]).suffix.lower() in {".crib", ".known", ".hint"}]
    for ciphertext in cipher_artifacts:
        for crib in crib_artifacts:
            if crib["path"] == ciphertext["path"] or not crib["data"] or len(crib["data"]) > len(ciphertext["data"]):
                continue
            recommend("crypto.xor.repeating", ciphertext,
                "A separate plaintext crib is paired with ciphertext; derive a repeating-key XOR key only where crib bytes determine it consistently",
                .97, {"ciphertext_hex": ciphertext["data"].hex(), "known_plaintext_hex": crib["data"].hex(),
                      "mode": "text", "max_key_length": min(40, max(2, len(crib["data"]))),
                      "candidate_key_lengths": min(12, max(1, len(crib["data"]) - 1)),
                      "source_file": ciphertext["path"]}, [ciphertext["path"], crib["path"]])

    for artifact, document in parsed_json:
        records = document.get("records") if isinstance(document.get("records"), list) else None
        if records is None and {"n", "e"} <= document.keys():
            records = [document]
        if records and all(isinstance(row, dict) and {"n", "e"} <= row.keys() for row in records[:64]):
            recommend("crypto.rsa", artifact, "Structured public-key fields include modulus and exponent; run exact bounded RSA weakness checks",
                .98, {"records": records[:64]})
        if any(str(key).lower() in {"iv", "nonce", "tag", "ciphertext", "mode", "algorithm", "salt", "iterations", "kdf"} for key in document):
            recommend("crypto.modern.inspect", artifact,
                "Structured encryption metadata exposes mode, nonce, IV, tag, or KDF indicators for configuration and reuse checks",
                .82, {"records": [document]})
        if document.get("type") == "lcg_trace" and isinstance(document.get("states"), list):
            cipher_artifacts = [item for item in artifacts if item["path"] != artifact["path"]
                and Path(item["path"]).suffix.lower() in {".bin", ".enc", ".cipher", ".dat"}]
            known = [item for item in artifacts if item["path"] != artifact["path"]
                and Path(item["path"]).suffix.lower() in {".crib", ".known", ".hint"}]
            if cipher_artifacts:
                params = {"trace": document, "ciphertext_filename": cipher_artifacts[0]["path"]}
                if known: params["known_plaintext"] = known[0]["data"][:256].hex()
                recommend("crypto.prng", artifact,
                    "A state trace is paired with an encrypted byte artifact; test a bounded recurrence fit and verify all observed states before predicting bytes",
                    .99, params, [artifact["path"], cipher_artifacts[0]["path"]] + ([known[0]["path"]] if known else []))
        if document.get("type") == "crypto_metadata":
            pass

    # Detect a repeated IV/nonce only across artifacts; this is a weakness indicator,
    # never a decryption claim.
    nonce_groups: dict[tuple[str, str], list[str]] = {}
    for artifact, document in parsed_json:
        for field in ("iv", "nonce"):
            value = document.get(field)
            algorithm = str(document.get("algorithm", document.get("mode", "unknown"))).lower()
            if isinstance(value, (str, int)):
                nonce_groups.setdefault((field, str(value).lower()), []).append(artifact["path"])
    duplicates = [{"field": key[0], "value_sha256": hashlib.sha256(key[1].encode()).hexdigest(), "artifacts": sorted(set(paths))}
        for key, paths in nonce_groups.items() if len(set(paths)) > 1]
    if duplicates:
        first = parsed_json[0][0]
        recommend("crypto.modern.inspect", first, "Matching IV/nonce values occur in multiple structured artifacts",
            .93, {"nonce_reuse_evidence": duplicates}, sorted({name for row in duplicates for name in row["artifacts"]}))

    ordered = sorted(recommendations.values(), key=lambda item: (-item["evidence_score"], item["operation"], item["input_fingerprint"]))[:12]
    return {"success": True, "status": "planned" if ordered else "insufficient_crypto_evidence",
        "engine": "crypto", "observations": observations, "recommendations": ordered,
        "rejected_strategies": _rejected_summaries(observations, ordered),
        "bounds": {"files_inspected": len(artifacts), "input_bytes": total, "max_files": MAX_PLAN_FILES,
                   "max_total_bytes": MAX_PLAN_BYTES, "recommendations": len(ordered)}}


def _entropy(data: bytes) -> float:
    if not data: return 0.0
    counts = [0] * 256
    for byte in data: counts[byte] += 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts if count)


def _printable_ratio(data: bytes) -> float:
    return sum(byte in (9, 10, 13) or 32 <= byte < 127 for byte in data) / max(1, len(data))


def _index_of_coincidence(data: bytes) -> float:
    counts = [0] * 26
    for byte in data:
        if 97 <= byte <= 122: counts[byte - 97] += 1
    length = sum(counts)
    return sum(value * (value - 1) for value in counts) / (length * (length - 1)) if length > 1 else 0.0


def _rejected_summaries(observations: list[dict[str, Any]], recommendations: list[dict[str, Any]]) -> list[dict[str, str]]:
    selected = {item["operation"] for item in recommendations}
    output = []
    for operation, explanation in (
        ("crypto.rsa", "No structured n/e/c public-key fields were found"),
        ("crypto.prng", "No paired state trace and encrypted byte artifact were found"),
        ("crypto.classical", "No sufficiently long alphabetic ciphertext profile was found"),
        ("crypto.hash.identify_verify", "No standalone digest-shaped value was found"),
    ):
        if operation not in selected: output.append({"operation": operation, "reason": explanation})
    return output


def _error(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": message}
