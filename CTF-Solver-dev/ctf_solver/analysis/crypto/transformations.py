"""Bounded, allow-listed classical transformation-chain helpers."""

from __future__ import annotations

import re
from typing import Any

from .scoring import score_plaintext


def apply_classical_step(value: str, step: dict[str, Any]) -> str:
    operation = step.get("operation")
    if operation == "reverse":
        return value[::-1]
    if operation == "subtract":
        amount = _bounded_int(step.get("amount"), 0, 255, "amount")
        return "".join(chr((ord(char) - amount) % 256) for char in value)
    if operation == "add":
        amount = _bounded_int(step.get("amount"), 0, 255, "amount")
        return "".join(chr((ord(char) + amount) % 256) for char in value)
    if operation == "xor":
        key = _bounded_int(step.get("key"), 0, 255, "key")
        return "".join(chr(ord(char) ^ key) for char in value)
    if operation == "xor_hex":
        key = _bounded_int(step.get("key"), 0, 255, "key")
        try:
            raw = bytes.fromhex(value)
        except ValueError as error:
            raise ValueError("xor_hex input must be hexadecimal bytes") from error
        return bytes(byte ^ key for byte in raw).decode("utf-8", errors="replace")
    if operation in {"atbash", "caesar", "affine", "vigenere"}:
        alphabet = step.get("alphabet", "abcdefghijklmnopqrstuvwxyz")
        if not isinstance(alphabet, str) or not 2 <= len(alphabet) <= 64 or len(set(alphabet)) != len(alphabet):
            raise ValueError("alphabet must contain 2..64 unique symbols")
        preserve_case = step.get("preserve_case", alphabet == "abcdefghijklmnopqrstuvwxyz")
        if not isinstance(preserve_case, bool):
            raise ValueError("preserve_case must be a boolean")
        indexes = {char: index for index, char in enumerate(alphabet)}
        length = len(alphabet)
        if operation == "caesar":
            shift = _bounded_int(step.get("shift"), 0, length - 1, "shift")
        elif operation == "affine":
            a = _bounded_int(step.get("a"), 0, length - 1, "a")
            b = _bounded_int(step.get("b"), 0, length - 1, "b")
            if __import__("math").gcd(a, length) != 1:
                raise ValueError("affine multiplier must be invertible modulo alphabet size")
            inverse = pow(a, -1, length)
        elif operation == "vigenere":
            key = step.get("key")
            if not isinstance(key, str) or not key or any(char not in indexes for char in key):
                raise ValueError("Vigenere key must use symbols from the selected alphabet")
        output, position = [], 0
        decrypt = step.get("direction", "decrypt") == "decrypt"
        for char in value:
            lower = char.lower()
            if lower not in indexes:
                output.append(char)
                continue
            index = indexes[lower]
            if operation == "atbash":
                mapped = length - 1 - index
            elif operation == "caesar":
                mapped = (index - shift) % length if decrypt else (index + shift) % length
            elif operation == "affine":
                mapped = (inverse * (index - b)) % length if decrypt else (a * index + b) % length
            else:
                shift_value = indexes[key[position % len(key)]]
                mapped = (index - shift_value) % length if decrypt else (index + shift_value) % length
                position += 1
            symbol = alphabet[mapped]
            output.append(symbol.upper() if preserve_case and char.isupper() and symbol.isalpha() else symbol)
        return "".join(output)
    if operation == "null_every_n":
        stride = _bounded_int(step.get("stride"), 1, 256, "stride")
        start = _bounded_int(step.get("start", stride - 1), 0, 255, "start")
        return value[start::stride]
    if operation == "polybius6x6":
        alphabet = step.get("alphabet", "abcdefghijklmnopqrstuvwxyz0123456789")
        if len(alphabet) != 36 or len(set(alphabet)) != 36:
            raise ValueError("Polybius 6x6 requires 36 unique alphabet symbols")
        digits = "".join(char for char in value if char.isdigit())
        if len(digits) % 2:
            raise ValueError("Polybius input must contain an even number of coordinate digits")
        decoded = []
        ignore_invalid = step.get("ignore_invalid", False)
        if not isinstance(ignore_invalid, bool):
            raise ValueError("ignore_invalid must be a boolean")
        for index in range(0, len(digits), 2):
            row, column = int(digits[index]) - 1, int(digits[index + 1]) - 1
            if not 0 <= row < 6 or not 0 <= column < 6:
                if ignore_invalid:
                    continue
                raise ValueError("Polybius coordinates must be in 1..6")
            decoded.append(alphabet[row * 6 + column])
        return "".join(decoded)
    raise ValueError(f"transformation is not allow-listed: {operation}")


def analyze_transform_chain(text: str, steps: list[dict[str, Any]], source_file: str = "input") -> dict[str, Any]:
    if not isinstance(text, str) or len(text) > 65536 or not isinstance(steps, list) or not 1 <= len(steps) <= 12:
        return _invalid("text must be <=64 KiB and chain must contain 1..12 steps")
    try:
        value = text
        evidence = []
        for step in steps:
            if not isinstance(step, dict):
                raise ValueError("each transformation step must be an object")
            value = apply_classical_step(value, step)
            evidence.append({"operation": step["operation"], "parameters": {key: val for key, val in step.items() if key != "operation"}, "output_preview": value[:160], "output_size": len(value), "score": score_plaintext(value)})
    except (ValueError, KeyError, TypeError) as error:
        return _invalid(str(error))
    candidate = {"algorithm": "allowlisted_transform_chain", "input_artifact": source_file, "transformation": [step["operation"] for step in steps], "parameters": steps, "candidate_plaintext": value[:4096], "score": score_plaintext(value), "verification_status": "unverified"}
    finding = {"description": "Applied a caller-selected allow-listed transformation chain", "evidence": {"steps": evidence, "candidate": candidate}, "source_file": source_file, "analysis_method": "explicit_transform_chain", "algorithm": candidate["algorithm"], "input_artifact": source_file, "transformation": candidate["transformation"], "parameters": steps, "confidence": candidate["score"]["score"], "candidate_plaintext": value[:4096], "verification_status": "unverified", "suggested_next_step": "Confirm each transformation parameter from challenge evidence and validate the final result"}
    return {"success": True, "status": "analyzed", "engine": "crypto", "cipher_family": "transform_chain", "findings": [finding], "candidates": [candidate], "candidate_flags": [], "verification_status": "unverified"}


def search_reverse_add_xor(values: list[int], max_offset: int = 32, max_candidates: int = 10) -> dict[str, Any]:
    """Bounded search for reverse -> add constant -> XOR-byte encoded text."""
    if not isinstance(values, list) or not 8 <= len(values) <= 128 or any(type(value) is not int or not 0 <= value <= 255 for value in values):
        return _invalid("byte values must be a list of 8..128 integers in [0,255]")
    if type(max_offset) is not int or type(max_candidates) is not int or not 0 <= max_offset <= 255 or not 1 <= max_candidates <= 32:
        return _invalid("search bounds exceed configured limits")
    candidates = []
    for key in range(256):
        after_xor = [value ^ key for value in values]
        for amount in range(max_offset + 1):
            plaintext = bytes((value - amount) & 0xFF for value in after_xor)[::-1]
            printable = sum(byte in (9, 10, 13) or 32 <= byte < 127 for byte in plaintext) / len(plaintext)
            if printable < 0.90:
                continue
            score = score_plaintext(plaintext)
            decoded = plaintext.decode("utf-8", errors="replace")
            has_flag_syntax = bool(re.search(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[!-~]{1,256}\}", decoded))
            candidates.append({"algorithm": "reverse_add_xor", "parameters": {"xor_key": key, "subtract_amount": amount, "operation_order": ["xor", "subtract", "reverse"]}, "candidate_plaintext": decoded, "plaintext_hex": plaintext.hex(), "score": score, "flag_syntax_candidate": has_flag_syntax, "verification_status": "unverified"})
    candidates.sort(key=lambda item: (-int(item["flag_syntax_candidate"]), -item["score"]["score"], item["parameters"]["xor_key"], item["parameters"]["subtract_amount"]))
    candidates = candidates[:max_candidates]
    findings = [{"description": "Ranked reverse/add/XOR inverse chains over bounded byte parameters", "evidence": {"keys_tested": 256, "additive_offsets_tested": max_offset + 1, "candidates": candidates}, "source_file": "input", "analysis_method": "reverse_add_xor_search", "algorithm": "reverse_add_xor", "input_artifact": "input", "transformation": ["xor", "subtract", "reverse"], "parameters": {"max_offset": max_offset}, "candidate_plaintext": candidates[0]["candidate_plaintext"] if candidates else None, "confidence": candidates[0]["score"]["score"] if candidates else 0.0, "verification_status": "unverified", "suggested_next_step": "Validate the recovered transformation parameters against the checker or source"}]
    flags = [{"value": re.search(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[!-~]{1,256}\}", item["candidate_plaintext"]).group(), "source_file": "input", "analysis_method": "reverse_add_xor_search", "parameters": item["parameters"], "confidence": item["score"]["score"], "verified": False} for item in candidates if item["flag_syntax_candidate"]]
    return {"success": bool(candidates), "status": "analyzed" if candidates else "no_candidates", "engine": "crypto", "findings": findings, "candidates": candidates, "candidate_flags": flags, "verification_status": "unverified"}


def _bounded_int(value: Any, minimum: int, maximum: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _invalid(error: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "findings": [], "error": error}
