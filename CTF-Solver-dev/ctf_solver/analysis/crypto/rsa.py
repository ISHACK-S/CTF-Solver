"""Bounded RSA weakness detection and assumption-checked recoveries."""

from __future__ import annotations

import math
import re
from fractions import Fraction
from typing import Any

from ..models import make_finding


MAX_RECORDS = 64
MAX_INTEGER_BITS = 8192
MAX_FERMAT_STEPS = 50000


def analyze_rsa(parameters: dict[str, Any], source_file: str = "rsa_parameters") -> dict[str, Any]:
    try:
        if not isinstance(parameters, dict):
            raise ValueError("RSA parameters must be an object")
        supplied = parameters.get("records", [parameters])
        if not isinstance(supplied, list) or not 1 <= len(supplied) <= MAX_RECORDS:
            raise ValueError(f"records must contain 1..{MAX_RECORDS} RSA parameter sets")
        records = []
        for record in supplied:
            if not isinstance(record, dict):
                raise ValueError("each RSA record must be an object")
            item = {key: int(record[key]) for key in ("n", "e", "c") if key in record}
            if not {"n", "e"} <= item.keys() or item["n"] <= 1 or item["e"] <= 1:
                raise ValueError("RSA records require n > 1 and e > 1")
            if item["e"].bit_length() > 32:
                raise ValueError("RSA public exponent may not exceed 32 bits")
            if any(value.bit_length() > MAX_INTEGER_BITS for value in item.values()):
                raise ValueError(f"RSA values may not exceed {MAX_INTEGER_BITS} bits")
            if "c" in item and not 0 <= item["c"] < item["n"]:
                raise ValueError("ciphertext must be in [0, n)")
            records.append(item)
    except (ValueError, TypeError, KeyError, OverflowError) as error:
        return _error(str(error))

    findings = []
    candidates = []
    for index, record in enumerate(records):
        evidence = {"record": index, "modulus_bits": record["n"].bit_length(), "public_exponent": record["e"], "ciphertext_present": "c" in record}
        if record["n"].bit_length() < 2048:
            evidence["modulus_size_assessment"] = "below a contemporary RSA modulus size baseline; this is a key-strength warning, not proof of recoverability"
        if record["e"] <= 5:
            evidence["low_exponent_note"] = "Small e is not by itself a vulnerability; unpadded m^e < n or broadcast reuse conditions must also hold"
        findings.append(make_finding("Inspected RSA modulus size and public exponent", evidence, source_file, "rsa_parameter_profile", 1.0, "Check key generation quality and whether ciphertext padding is used").to_dict())

    fermat_budget = MAX_FERMAT_STEPS
    for index, record in enumerate(records):
        if fermat_budget <= 0: break
        factors, used = _fermat_factor(record["n"], min(fermat_budget, 5000 if record["n"].bit_length() > 2048 else 20000))
        fermat_budget -= used
        if not factors: continue
        p, q = factors
        evidence = {"record": index, "factors": [str(p), str(q)], "steps": used,
            "factor_product_verified": p * q == record["n"], "primality_checks": "bounded Miller-Rabin probable-prime checks"}
        findings.append(make_finding("RSA modulus factors are close enough for bounded Fermat factorization",
            evidence, source_file, "fermat_close_prime_factorization", .98,
            "Re-encrypt recovered plaintext and treat the weak modulus as challenge evidence").to_dict())
        decrypted = _decrypt_from_factor(record, p)
        if decrypted is not None:
            candidates.append({"attack": "fermat_close_primes", "record": index, **decrypted, "verified": True})

    shared = []
    for right in range(1, len(records)):
        for left in range(right):
            n1, n2 = records[left]["n"], records[right]["n"]
            factor = math.gcd(n1, n2)
            if 1 < factor < min(n1, n2):
                evidence = {"records": [left, right], "shared_factor": str(factor)}
                shared.append(evidence)
                for index in (left, right):
                    decrypted = _decrypt_from_factor(records[index], factor)
                    if decrypted is not None:
                        candidates.append({"attack": "shared_prime", "record": index, **decrypted, "verified": True})
    if shared:
        findings.append(make_finding("RSA moduli share a nontrivial common factor", {"pairs": shared}, source_file, "pairwise_gcd", 0.99, "Validate recovered plaintext against the original challenge data").to_dict())

    for index, record in enumerate(records):
        d = _wiener_private_exponent(record["n"], record["e"])
        if d is not None:
            evidence = {"record": index, "private_exponent": str(d)}
            findings.append(make_finding("RSA parameters satisfy Wiener's small-private-exponent condition", evidence, source_file, "wiener_convergents", 0.95, "If ciphertext is present, verify decryption by re-encryption").to_dict())
            decrypted = _decrypt_record(record, d)
            if decrypted is not None:
                candidates.append({"attack": "wiener", "record": index, **decrypted, "verified": True})

    common = _common_modulus(records)
    for evidence in common:
        findings.append(make_finding("RSA ciphertexts reuse a modulus with coprime exponents", evidence, source_file, "common_modulus_detection", 0.95, "Inspect the re-encryption-verified common-modulus plaintext candidate").to_dict())
        if "message_integer" in evidence:
            candidates.append({"attack": "common_modulus", **evidence, "verified": True})

    broadcast = _hastad(records)
    for evidence in broadcast:
        findings.append(make_finding("Recovered an RSA broadcast plaintext using CRT and an exact integer root", evidence, source_file, "broadcast_attack_detection", 0.99, "Compare the recovered bytes with challenge context; recovery assumes identical unpadded plaintext").to_dict())
        candidates.append({"attack": "hastad_broadcast", **evidence, "verified": True})

    low_e = _low_exponent(records)
    for evidence in low_e:
        findings.append(make_finding("Found a possible unpadded low-public-exponent RSA case", evidence, source_file, "low_exponent_exact_root", 0.85, "Check padding and independently re-encrypt the recovered message").to_dict())
        candidates.append({"attack": "low_exponent_exact_root", **evidence, "verified": True})

    flags = []
    for candidate in candidates:
        value = candidate.get("plaintext_preview", "")
        for match in re.findall(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[!-~]{1,256}\}", value):
            flags.append({"value": match, "source_file": source_file, "analysis_method": candidate["attack"], "confidence": 0.95, "verified": False})
    for finding in findings:
        finding["algorithm"] = "rsa"
        finding["input_artifact"] = source_file
        finding["transformation"] = [finding.get("analysis_method", "rsa_analysis")]
        finding["parameters"] = finding.get("evidence", {})
        finding["verification_status"] = "unverified"
    return {"success": True, "status": "analyzed", "engine": "crypto", "cipher_family": "rsa", "input_artifact": source_file, "findings": findings, "candidates": candidates, "candidate_flags": flags, "verification_status": "unverified"}


def _common_modulus(records: list[dict[str, int]]) -> list[dict[str, Any]]:
    found = []
    for i, first in enumerate(records):
        if "c" not in first:
            continue
        for j in range(i + 1, len(records)):
            second = records[j]
            if first["n"] != second["n"] or "c" not in second or math.gcd(first["e"], second["e"]) != 1:
                continue
            a, b, gcd = _extended_gcd(first["e"], second["e"])
            if gcd != 1:
                continue
            try:
                left = pow(first["c"], a, first["n"]) if a >= 0 else pow(pow(first["c"], -1, first["n"]), -a, first["n"])
                right = pow(second["c"], b, second["n"]) if b >= 0 else pow(pow(second["c"], -1, second["n"]), -b, second["n"])
            except ValueError:
                continue
            message = (left * right) % first["n"]
            if pow(message, first["e"], first["n"]) == first["c"] and pow(message, second["e"], second["n"]) == second["c"]:
                found.append({"records": [i, j], "modulus": str(first["n"]), "exponents": [first["e"], second["e"]], "message_integer": str(message), **_integer_plaintext(message)})
    return found


def _hastad(records: list[dict[str, int]]) -> list[dict[str, Any]]:
    found = []
    for exponent in sorted({item["e"] for item in records if 2 <= item["e"] <= 5}):
        group = [item for item in records if item["e"] == exponent and "c" in item]
        if len(group) < exponent:
            continue
        # Bound candidate sets and only use the smallest number of ciphertexts needed.
        for start in range(min(len(group) - exponent + 1, 8)):
            selected = group[start:start + exponent]
            moduli = [item["n"] for item in selected]
            if any(math.gcd(moduli[i], moduli[j]) != 1 for i in range(len(moduli)) for j in range(i)):
                continue
            combined, product = 0, 1
            for item in selected:
                combined, product = _crt(combined, product, item["c"], item["n"])
            root = _integer_nth_root(combined, exponent)
            if root is None or any(pow(root, exponent, item["n"]) != item["c"] for item in selected):
                continue
            found.append({"exponent": exponent, "records": [start, start + exponent - 1], "message_integer": str(root), **_integer_plaintext(root)})
            break
    return found


def _low_exponent(records: list[dict[str, int]]) -> list[dict[str, Any]]:
    found = []
    for index, record in enumerate(records):
        exponent, cipher = record["e"], record.get("c")
        if cipher is None or not 2 <= exponent <= 5:
            continue
        root = _integer_nth_root(cipher, exponent)
        if root is not None and root ** exponent == cipher and pow(root, exponent, record["n"]) == cipher:
            found.append({"record": index, "exponent": exponent, "message_integer": str(root), **_integer_plaintext(root)})
    return found


def _decrypt_from_factor(record: dict[str, int], factor: int):
    n = record["n"]
    other = n // factor
    if factor * other != n or not _probable_prime(factor) or not _probable_prime(other):
        return None
    phi = (factor - 1) * (other - 1)
    if math.gcd(record["e"], phi) != 1:
        return None
    d = pow(record["e"], -1, phi)
    return _decrypt_record(record, d)


def _fermat_factor(n: int, max_steps: int) -> tuple[tuple[int, int] | None, int]:
    """Bounded exact-integer Fermat search; return factors only after product checks."""
    if n <= 3 or n % 2 == 0 or type(max_steps) is not int or max_steps < 0:
        return None, 0
    a = math.isqrt(n)
    if a * a < n: a += 1
    for steps in range(1, max_steps + 1):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n and _probable_prime(p) and _probable_prime(q):
                return (p, q), steps
        a += 1
    return None, max_steps


def _decrypt_record(record: dict[str, int], private_exponent: int):
    if "c" not in record:
        return None
    message = pow(record["c"], private_exponent, record["n"])
    if pow(message, record["e"], record["n"]) != record["c"]:
        return None
    return {"message_integer": str(message), **_integer_plaintext(message)}


def _integer_plaintext(value: int) -> dict[str, str]:
    length = max(1, (value.bit_length() + 7) // 8)
    raw = value.to_bytes(length, "big")
    return {"plaintext_hex": raw.hex(), "plaintext_preview": raw.decode("utf-8", errors="replace")}


def _wiener_private_exponent(n: int, e: int) -> int | None:
    for k, d in _convergents(Fraction(e, n)):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        discriminant = s * s - 4 * n
        if discriminant >= 0:
            root = math.isqrt(discriminant)
            if root * root == discriminant and (s + root) % 2 == 0:
                p, q = (s + root) // 2, (s - root) // 2
                if p * q == n and _probable_prime(p) and _probable_prime(q):
                    return d
    return None


def _convergents(value: Fraction):
    numerator, denominator = value.numerator, value.denominator
    p0, p1, q0, q1 = 0, 1, 1, 0
    while denominator:
        a, remainder = divmod(numerator, denominator)
        p0, p1 = p1, a * p1 + p0
        q0, q1 = q1, a * q1 + q0
        yield p1, q1
        numerator, denominator = denominator, remainder


def _crt(a: int, m: int, b: int, n: int) -> tuple[int, int]:
    return (a + (b - a) * m * pow(m, -1, n)) % (m * n), m * n


def _integer_nth_root(value: int, exponent: int) -> int | None:
    if value < 0 or not 2 <= exponent <= 5 or value.bit_length() > MAX_INTEGER_BITS * exponent:
        return None
    low, high = 0, 1 << ((value.bit_length() + exponent - 1) // exponent)
    while low <= high:
        middle = (low + high) // 2
        powered = middle ** exponent
        if powered == value:
            return middle
        if powered < value:
            low = middle + 1
        else:
            high = middle - 1
    return None


def _extended_gcd(a: int, b: int):
    if b == 0:
        return (1 if a >= 0 else -1), 0, abs(a)
    x, y, gcd = _extended_gcd(b, a % b)
    return y, x - (a // b) * y, gcd


def _probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for prime in small:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for base in small:
        x = pow(base, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _error(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "findings": [], "error": message}
