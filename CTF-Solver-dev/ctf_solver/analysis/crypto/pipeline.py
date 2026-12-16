"""Coordinator for bounded encoding exploration and cipher-family analysis."""

from __future__ import annotations

import re
from typing import Any

from ..models import make_finding
from .classical import analyze_classical
from .encoding import MAX_NODE_BYTES, transform_payloads
from .scoring import score_plaintext
from .xor import analyze_repeating_key_xor, rank_single_byte_xor


_FLAG = re.compile(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[^{}\"'<>\\s]{1,256}\}")


def analyze_crypto_pipeline(text: str, source_file: str = "input", max_depth: int = 4,
                            max_nodes: int = 96, specific_cipher: str | None = None) -> dict[str, Any]:
    if not isinstance(text, str) or not text or len(text) > MAX_NODE_BYTES:
        return _invalid("input must be non-empty text up to 256 KiB")
    allowed = {None, "single_byte_xor", "xor", "caesar", "affine", "vigenere", "substitution", "repeating_key_xor"}
    if specific_cipher is not None and (not isinstance(specific_cipher, str) or specific_cipher not in allowed):
        return {"success": False, "status": "unsupported", "findings": [], "error": "requested cipher family is unsupported"}
    findings: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    transformations = []
    candidate_flags = []
    try:
        nodes = transform_payloads(text, max_depth, max_nodes)
    except ValueError as error:
        return _invalid(str(error))
    for node in nodes:
        transformations.append({key: node[key] for key in ("path", "depth", "sha256", "size", "score", "preview")})
        if node["depth"] == 1:
            operation = node["path"][-1]
            method = {"hex": "hex_decode", "base64": "base64_decode", "base32": "base32_decode", "binary": "binary_decode", "url_decode": "url_decode", "rot13": "rot13_transform", "atbash": "atbash_transform"}.get(operation, "encoding_transform")
            findings.append(make_finding(f"Applied {operation} decoding", {"transformation": node["path"], "sha256": node["sha256"], "size": node["size"], "preview": node["preview"]}, source_file, method, 0.75, "Inspect this intermediate and continue only if its structure supports another transformation").to_dict())
        if node["score"]["score"] >= 0.55 and node["size"] <= 65536:
            decoded_text = node["payload"].decode("utf-8", errors="replace")
            if sum(char.isprintable() or char in "\r\n\t" for char in decoded_text) / max(1, len(decoded_text)) >= 0.9:
                candidates.append({"algorithm": "encoding_chain", "input_artifact": source_file, "transformation": node["path"], "parameters": {}, "score": node["score"], "candidate_plaintext": decoded_text[:4096], "plaintext_hex": node["payload"][:4096].hex(), "verification_status": "unverified"})
                _extract_flags(node["payload"], source_file, "encoding_chain", {"transformation": node["path"]}, node["score"]["score"], candidate_flags)

    xor_sources = [("raw_text", text.encode("utf-8"), [])]
    xor_sources.extend(("/".join(node["path"]), node["payload"], node["path"]) for node in nodes)
    if specific_cipher in (None, "xor", "single_byte_xor"):
        for source, data, chain in xor_sources:
            if not data or len(data) > 65536:
                continue
            ranked = rank_single_byte_xor(data, 10)
            if not ranked or ranked[0]["score"]["score"] < 0.65:
                continue
            evidence = {"input_encoding": source, "transformation": chain, "keys_tested": 256, "ranked_candidates": ranked}
            findings.append(make_finding("Ranked single-byte XOR keys using printable, character-frequency and n-gram evidence", evidence, source_file, "single_byte_xor_rank", ranked[0]["score"]["score"], "Recompute the plaintext independently and verify it against challenge context").to_dict())
            for ranked_item in ranked:
                raw = bytes.fromhex(ranked_item["plaintext_hex"])
                candidate = {"algorithm": "single_byte_xor", "input_artifact": source_file, "transformation": chain + ["xor"], "parameters": {"key": ranked_item["key"], "key_hex": ranked_item["key_hex"]}, "score": ranked_item["score"], "candidate_plaintext": ranked_item["plaintext_preview"], "plaintext_hex": ranked_item["plaintext_hex"], "plaintext_base64": ranked_item["plaintext_base64"], "verification_status": "unverified"}
                candidates.append(candidate)
                _extract_flags(raw, source_file, "single_byte_xor", candidate["parameters"], candidate["score"]["score"], candidate_flags)

    if specific_cipher in (None, "caesar", "affine", "vigenere", "substitution"):
        # Apply classical ranking to alphabetic transformation nodes as well as
        # the original input (e.g. Base64(Caesar(plaintext))). This is evidence
        # gated: binary and short incidental text nodes are ignored.
        classical_sources = [("raw_text", text, [])]
        classical_sources.extend(("/".join(node["path"]), node["payload"].decode("utf-8", "replace"), node["path"])
                                 for node in nodes if node["size"] <= 65536)
        seen_classical: set[bytes] = set()
        for source_name, source_text, source_chain in classical_sources:
            fingerprint = source_text.encode("utf-8", "replace")
            if fingerprint in seen_classical:
                continue
            seen_classical.add(fingerprint)
            alpha_count = sum(char.isascii() and char.isalpha() for char in source_text)
            alpha_ratio = alpha_count / max(1, len(source_text))
            if alpha_count < 16 or alpha_ratio < 0.72:
                continue
            requested = [specific_cipher] if specific_cipher else ["caesar", "affine"] + (["vigenere"] if alpha_count >= 24 else []) + (["substitution"] if alpha_count >= 40 else [])
            for cipher in requested:
                result = analyze_classical(source_text, cipher, source_file=source_file)
                for finding in result.get("findings", []):
                    finding["source_file"] = source_file
                    finding["input_encoding"] = source_name
                    finding["transformation_prefix"] = source_chain
                    findings.append(finding)
                for item in result.get("candidates", []):
                    plaintext = item.get("plaintext", "")
                    candidates.append({"algorithm": result.get("cipher_family", cipher), "input_artifact": source_file,
                        "transformation": list(source_chain) + [cipher],
                        "parameters": {key: value for key, value in item.items() if key not in {"plaintext", "score"}},
                        "score": item.get("score", score_plaintext(plaintext)), "candidate_plaintext": plaintext[:4096],
                        "verification_status": "unverified"})

    if specific_cipher in (None, "repeating_key_xor") and len(text) >= 48:
        try:
            encoded = bytes.fromhex("".join(text.split())) if re.fullmatch(r"[0-9a-fA-F\s]+", text) and len("".join(text.split())) % 2 == 0 else text.encode("utf-8")
            repeated = analyze_repeating_key_xor(encoded)
        except ValueError:
            repeated = {"success": False, "findings": [], "candidates": []}
        findings.extend(repeated.get("findings", []))
        for item in repeated.get("candidates", []):
            candidates.append({"algorithm": "repeating_key_xor", "input_artifact": source_file, "transformation": ["repeating_key_xor"], "parameters": {key: value for key, value in item.items() if key not in {"plaintext_preview", "plaintext_hex", "plaintext_base64", "score"}}, "score": item["score"], "candidate_plaintext": item["plaintext_preview"], "plaintext_hex": item["plaintext_hex"], "plaintext_base64": item["plaintext_base64"], "verification_status": "unverified"})

    candidates.sort(key=lambda item: (-item["score"].get("score", 0.0), item["algorithm"], str(item["parameters"])))
    candidates = candidates[:50]
    for item in candidates:
        _extract_flags(item.get("candidate_plaintext", "").encode("utf-8", errors="replace"), source_file, item["algorithm"], item["parameters"], item["score"].get("score", 0.0), candidate_flags)
    if candidate_flags:
        findings.append(make_finding("Extracted generic flag-shaped candidate strings", {"candidates": candidate_flags}, source_file, "generic_flag_pattern", 0.7, "Check candidates against the challenge checker; syntax and statistical scores do not verify a flag").to_dict())
    for finding in findings:
        evidence = finding.get("evidence", {})
        finding["algorithm"] = finding.get("algorithm") or finding.get("analysis_method", "cryptanalysis")
        finding["input_artifact"] = source_file
        finding["transformation"] = finding.get("transformation") or evidence.get("transformation") or [finding.get("analysis_method", "analysis")]
        finding["parameters"] = finding.get("parameters") or evidence.get("parameters") or {}
        if finding.get("candidate_plaintext") is None:
            finding["candidate_plaintext"] = evidence.get("preview")
        finding["verification_status"] = finding.get("verification_status") or "unverified"
        finding["source_file"] = source_file
    return {"success": True, "status": "analyzed", "engine": "crypto", "cipher_family": specific_cipher or "automatic", "input_artifact": source_file, "findings": findings, "transformations": transformations[:48], "candidates": candidates, "candidate_flags": candidate_flags, "verification_status": "unverified", "bounds": {"input_bytes": len(text.encode("utf-8")), "max_depth": max_depth, "max_nodes": max_nodes}}


def _extract_flags(data: bytes, source_file: str, method: str, parameters: dict[str, Any], confidence: float, output: list[dict[str, Any]]) -> None:
    text = data.decode("utf-8", errors="replace")
    for match in _FLAG.findall(text):
        record = {"value": match, "source_file": source_file, "analysis_method": method, "parameters": parameters, "confidence": confidence, "verified": False}
        if record not in output:
            output.append(record)


def _invalid(error: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "findings": [], "error": error}
