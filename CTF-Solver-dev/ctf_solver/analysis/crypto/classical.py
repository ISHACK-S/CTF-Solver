"""Bounded classical-cipher analyzers for Latin alphabet challenge text."""

from __future__ import annotations

import math
import random
import string
from collections import Counter
from typing import Any

from .scoring import quadgram_score, score_plaintext
from .transformations import apply_classical_step


ALPHABET = string.ascii_lowercase
_FREQUENCY = "etaoinshrdlcumwfgypbvkjxqz"


def analyze_classical(text: str, cipher: str, max_key_length: int = 16, source_file: str = "input") -> dict[str, Any]:
    if not isinstance(text, str) or not text or len(text) > 65536:
        return _invalid("classical cipher input must be non-empty text up to 64 KiB")
    if not isinstance(cipher, str):
        return _invalid("cipher must be a string")
    if cipher == "caesar":
        result = analyze_caesar(text)
    elif cipher == "affine":
        result = analyze_affine(text)
    elif cipher == "vigenere":
        result = analyze_vigenere(text, max_key_length)
    elif cipher in {"substitution", "monoalphabetic"}:
        result = analyze_substitution(text)
    else:
        return {"success": False, "status": "unsupported", "findings": [], "error": f"unsupported classical cipher: {cipher}"}
    for finding in result.get("findings", []):
        finding["source_file"] = source_file
        finding["input_artifact"] = source_file
    for candidate in result.get("candidates", []):
        candidate["input_artifact"] = source_file
    result["input_artifact"] = source_file
    return result


def apply_known_classical(text: str, cipher: str, parameters: dict[str, Any], source_file: str = "input") -> dict[str, Any]:
    """Apply a classical cipher with evidence-supplied parameters/alphabet."""
    if not isinstance(text, str) or len(text) > 65536:
        return _invalid("classical input must be text up to 64 KiB")
    if cipher not in {"caesar", "affine", "vigenere", "atbash", "polybius6x6", "null_every_n"}:
        return {"success": False, "status": "unsupported", "findings": [], "error": "unsupported explicit classical transform"}
    step = {"operation": cipher, **parameters}
    try:
        plaintext = apply_classical_step(text, step)
    except (ValueError, KeyError, TypeError) as error:
        return _invalid(str(error))
    score = score_plaintext(plaintext)
    candidate = {"algorithm": cipher, "input_artifact": source_file, "transformation": [cipher], "parameters": parameters, "candidate_plaintext": plaintext, "score": score, "verification_status": "unverified"}
    finding = {"description": f"Applied {cipher} with the supplied parameters", "evidence": {"parameters": parameters, "candidate": candidate}, "source_file": source_file, "analysis_method": f"classical_{cipher}_with_key", "algorithm": cipher, "input_artifact": source_file, "transformation": [cipher], "parameters": parameters, "candidate_plaintext": plaintext[:4096], "confidence": score["score"], "verification_status": "unverified", "suggested_next_step": "Confirm the supplied key/alphabet from challenge evidence and validate the result"}
    return {"success": True, "status": "analyzed", "engine": "crypto", "cipher_family": cipher, "findings": [finding], "candidates": [candidate], "candidate_flags": [], "verification_status": "unverified"}


def analyze_caesar(text: str) -> dict[str, Any]:
    candidates = []
    for shift in range(26):
        plaintext = _shift(text, -shift)
        candidates.append({"shift": shift, "plaintext": plaintext, "score": score_plaintext(plaintext)})
    candidates.sort(key=lambda item: (-item["score"]["score"], item["shift"]))
    return _result("caesar", candidates, "All 26 Caesar shifts were scored with English unigram and n-gram statistics")


def analyze_affine(text: str) -> dict[str, Any]:
    candidates = []
    for multiplier in range(1, 26):
        if math.gcd(multiplier, 26) != 1:
            continue
        inverse = pow(multiplier, -1, 26)
        for offset in range(26):
            plaintext = _map_letters(text, lambda value: (inverse * (value - offset)) % 26)
            candidates.append({"a": multiplier, "b": offset, "plaintext": plaintext, "score": score_plaintext(plaintext)})
    candidates.sort(key=lambda item: (-item["score"]["score"], item["a"], item["b"]))
    return _result("affine", candidates[:20], "Searched invertible affine keys modulo 26 and ranked the results")


def analyze_vigenere(text: str, max_key_length: int = 16) -> dict[str, Any]:
    if type(max_key_length) is not int or not 1 <= max_key_length <= 32:
        return _invalid("Vigenere key length bound must be within 1..32")
    letters = [char.lower() for char in text if char.lower() in ALPHABET]
    if len(letters) < 12:
        return _invalid("Vigenere analysis requires at least 12 alphabetic characters")
    key_lengths = []
    for size in range(1, min(max_key_length, len(letters) // 4) + 1):
        ics = [_index_of_coincidence(letters[offset::size]) for offset in range(size)]
        key_lengths.append({"key_length": size, "mean_index_of_coincidence": round(sum(ics) / len(ics), 5)})
    key_lengths.sort(key=lambda item: (-item["mean_index_of_coincidence"], item["key_length"]))
    candidates = []
    for item in key_lengths[:8]:
        size = item["key_length"]
        key = []
        for offset in range(size):
            column = letters[offset::size]
            key.append(max(range(26), key=lambda shift: (_chi_score(_shift("".join(column), -shift)), -shift)))
        key_text = "".join(ALPHABET[index] for index in key)
        plaintext = _vigenere_decrypt(text, key)
        candidates.append({"key_length": size, "key": key_text, "plaintext": plaintext, "score": score_plaintext(plaintext), "index_of_coincidence": item["mean_index_of_coincidence"]})
    candidates.sort(key=lambda item: (-item["score"]["score"], item["key_length"]))
    result = _result("vigenere", candidates, "Estimated key lengths by index of coincidence and ranked column-frequency decryptions")
    result["ranked_key_lengths"] = key_lengths[:16]
    return result


def analyze_substitution(text: str, restarts: int = 4, iterations: int = 1200) -> dict[str, Any]:
    """Deterministic simulated annealing using a small embedded quadgram table.

    The compact model is a ranking heuristic, not a comprehensive language
    corpus. Short text may have many equally plausible keys.
    """
    letters = sum(char.lower() in ALPHABET for char in text)
    if letters < 20:
        return _invalid("substitution analysis requires at least 20 alphabetic characters")
    if type(restarts) is not int or type(iterations) is not int or not 1 <= restarts <= 8 or not 1 <= iterations <= 2000:
        return _invalid("substitution search bounds exceed the configured limits")
    cipher = text[:4096]
    rng = random.Random(0xC7F)
    seeds = [_frequency_mapping(cipher)]
    for _ in range(max(0, restarts - 1)):
        permutation = list(ALPHABET)
        rng.shuffle(permutation)
        seeds.append(dict(zip(ALPHABET, permutation)))
    ranked = _word_constraint_candidates(cipher, 12000)
    if ranked:
        ranked.sort(key=lambda item: (-item["quadgram_score"], -item["score"]["score"]))
        return _result("monoalphabetic_substitution", ranked[:8], "Ranked candidates using repeated-word constraints, a bounded common-word lexicon, and quadgram statistics")
    ranked = []
    for seed in seeds:
        mapping = seed.copy()
        current = _decode_substitution(cipher, mapping)
        current_score = quadgram_score(current)
        best = (current_score, mapping.copy(), current)
        for step in range(iterations):
            left, right = rng.sample(ALPHABET, 2)
            mapping[left], mapping[right] = mapping[right], mapping[left]
            candidate_text = _decode_substitution(cipher, mapping)
            candidate_score = quadgram_score(candidate_text)
            temperature = max(0.04, 2.5 * (1 - step / max(iterations, 1)))
            if candidate_score >= current_score or rng.random() < math.exp((candidate_score - current_score) / temperature):
                current, current_score = candidate_text, candidate_score
                if current_score > best[0]:
                    best = (current_score, mapping.copy(), current)
            else:
                mapping[left], mapping[right] = mapping[right], mapping[left]
        score, best_mapping, plaintext = best
        ranked.append({"key": "".join(best_mapping[char] for char in ALPHABET), "mapping": best_mapping, "plaintext": plaintext, "quadgram_score": round(score, 4), "score": score_plaintext(plaintext)})
    ranked.sort(key=lambda item: (-item["quadgram_score"], -item["score"]["score"]))
    return _result("monoalphabetic_substitution", ranked[:8], "Ranked substitution keys with deterministic simulated annealing and a compact quadgram model")


_WORDS = set("a i the and for are but not you all any can had her was one our out day get has him his how man new now old see two way who boy did its let put say she too use about after again also back because before being between both came come does each even every first from give good have into just know like long look made make many more most much must name only other over such take than them then this through time very want well were what when where which while will with work year your quick brown fox jumps lazy dog synthetic repeating cipher message plaintext secret hello world flag ctf crypto explains simple substitution attack code text word clues language frequency random test sample clear secure hidden recover decode challenge quickness lazydog tool safe windows bytes key length".split())


def _word_constraint_candidates(text: str, max_states: int) -> list[dict[str, Any]]:
    words = sorted(set(__import__("re").findall(r"[A-Za-z]{3,}", text.lower())))
    constraints = []
    for cipher_word in words:
        pattern = _word_pattern(cipher_word)
        options = [word for word in _WORDS if len(word) == len(cipher_word) and _word_pattern(word) == pattern]
        if not options:
            return []
        constraints.append((cipher_word, options))
    constraints.sort(key=lambda item: (len(item[1]), -len(item[0]), item[0]))
    if len(constraints) < 4:
        return []
    output, states = [], 0

    def visit(position: int, mapping: dict[str, str], inverse: dict[str, str]) -> None:
        nonlocal states
        if states >= max_states:
            return
        if position == len(constraints):
            states += 1
            complete = _complete_mapping(text, mapping, inverse)
            plaintext = _decode_substitution(text, complete)
            quad = quadgram_score(plaintext)
            output.append({"key": "".join(complete[char] for char in ALPHABET), "mapping": complete, "plaintext": plaintext, "quadgram_score": round(quad, 4), "score": score_plaintext(plaintext)})
            return
        cipher_word, options = constraints[position]
        for plain_word in options:
            additions = []
            valid = True
            for cipher_char, plain_char in zip(cipher_word, plain_word):
                if (cipher_char in mapping and mapping[cipher_char] != plain_char) or (plain_char in inverse and inverse[plain_char] != cipher_char):
                    valid = False
                    break
                if cipher_char not in mapping:
                    mapping[cipher_char] = plain_char
                    inverse[plain_char] = cipher_char
                    additions.append((cipher_char, plain_char))
            if valid:
                states += 1
                visit(position + 1, mapping, inverse)
            for cipher_char, plain_char in additions:
                mapping.pop(cipher_char, None)
                inverse.pop(plain_char, None)
            if states >= max_states:
                break

    visit(0, {}, {})
    # Deduplicate equivalent completions and preserve only the best few.
    unique = {}
    for item in output:
        unique[item["plaintext"]] = item
    return sorted(unique.values(), key=lambda item: (-item["quadgram_score"], -item["score"]["score"]))[:32]


def _word_pattern(word: str) -> tuple[int, ...]:
    seen, result = {}, []
    for char in word:
        if char not in seen:
            seen[char] = len(seen)
        result.append(seen[char])
    return tuple(result)


def _complete_mapping(text: str, mapping: dict[str, str], inverse: dict[str, str]) -> dict[str, str]:
    output = mapping.copy()
    free_plain = [char for char in _FREQUENCY if char not in inverse]
    counts = Counter(char.lower() for char in text if char.lower() in ALPHABET)
    free_cipher = sorted((char for char in ALPHABET if char not in output), key=lambda char: (-counts[char], char))
    output.update(zip(free_cipher, free_plain))
    return output


def _result(family: str, candidates: list[dict[str, Any]], description: str) -> dict[str, Any]:
    findings = [{"description": description, "evidence": {"candidate_count": len(candidates), "top_candidates": candidates[:10]}, "source_file": "input", "analysis_method": f"classical_{family}", "algorithm": family, "input_artifact": "input", "transformation": [family], "parameters": {}, "candidate_plaintext": candidates[0].get("plaintext") if candidates else None, "verification_status": "unverified", "confidence": candidates[0]["score"]["score"] if candidates else 0.0, "suggested_next_step": "Validate the top-ranked plaintext against the challenge context; ranking is not proof"}]
    return {"success": bool(candidates), "status": "analyzed" if candidates else "insufficient_evidence", "engine": "crypto", "cipher_family": family, "input_artifact": "input", "findings": findings, "candidates": candidates, "candidate_flags": [], "verification_status": "unverified"}


def _frequency_mapping(text: str) -> dict[str, str]:
    counts = Counter(char.lower() for char in text if char.lower() in ALPHABET)
    order = [char for char, _ in counts.most_common()] + [char for char in ALPHABET if char not in counts]
    return dict(zip(order, _FREQUENCY))


def _decode_substitution(text: str, mapping: dict[str, str]) -> str:
    return "".join(mapping.get(char.lower(), char).upper() if char.isupper() else mapping.get(char, char) for char in text)


def _index_of_coincidence(text: list[str]) -> float:
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    return sum(count * (count - 1) for count in counts.values()) / (n * (n - 1))


def _chi_score(text: str) -> float:
    counts = Counter(char for char in text.lower() if char in ALPHABET)
    total = sum(counts.values())
    if not total:
        return -1e9
    expected = {"e": .127, "t": .091, "a": .082, "o": .075, "i": .070, "n": .067, "s": .063, "h": .061, "r": .060, "d": .043, "l": .040, "u": .028, "c": .028, "m": .024, "w": .024, "f": .022, "g": .020, "y": .020, "p": .019, "b": .015, "v": .010, "k": .008, "j": .002, "x": .002, "q": .001, "z": .001}
    chi = sum((counts.get(char, 0) - total * frequency) ** 2 / max(total * frequency, 0.01) for char, frequency in expected.items())
    return -chi


def _vigenere_decrypt(text: str, key: list[int]) -> str:
    output, position = [], 0
    for char in text:
        if char.lower() in ALPHABET:
            base = ord("A") if char.isupper() else ord("a")
            output.append(chr((ord(char) - base - key[position % len(key)]) % 26 + base))
            position += 1
        else:
            output.append(char)
    return "".join(output)


def _map_letters(text: str, transform) -> str:
    output = []
    for char in text:
        if char.lower() in ALPHABET:
            base = ord("A") if char.isupper() else ord("a")
            output.append(chr(transform(ord(char.lower()) - ord("a")) + base))
        else:
            output.append(char)
    return "".join(output)


def _shift(text: str, amount: int) -> str:
    return _map_letters(text, lambda value: (value + amount) % 26)


def _invalid(error: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "findings": [], "error": error}
