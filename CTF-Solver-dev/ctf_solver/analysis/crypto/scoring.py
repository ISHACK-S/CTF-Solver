"""Deterministic, dependency-free plaintext scoring heuristics."""

from __future__ import annotations

import math
import re
from collections import Counter


_ENGLISH = {
    "a": .08167, "b": .01492, "c": .02782, "d": .04253, "e": .12702,
    "f": .02228, "g": .02015, "h": .06094, "i": .06966, "j": .00153,
    "k": .00772, "l": .04025, "m": .02406, "n": .06749, "o": .07507,
    "p": .01929, "q": .00095, "r": .05987, "s": .06327, "t": .09056,
    "u": .02758, "v": .00978, "w": .02360, "x": .00150, "y": .01974,
    "z": .00074,
}
_COMMON = (" the ", " and ", "ing", "ion", " to ", " of ", " in ", " is ", " that ", " with ", "flag", "ctf")
_QUADGRAMS = {
    "tion": 4.0, "ther": 3.8, "that": 3.6, "ofth": 3.5, "fthe": 3.5,
    "thes": 3.3, "with": 3.2, "atio": 3.2, "ment": 3.1, "ions": 3.0,
    "this": 3.0, "here": 2.8, "ould": 2.8, "ight": 2.7, "have": 2.7,
    "hich": 2.6, "whic": 2.6, "ctio": 2.5, "ever": 2.4, "from": 2.4,
    "ough": 2.4, "were": 2.3, "hing": 2.3, "edge": 2.0, "flag": 2.0,
}
_COMMON_WORDS = set("a i the and for are but not you all any can had her was one our out day get has him his how man new now old see two way who boy did its let put say she too use about after again also back because before being between both came come does each even every first from give good have into just know like long look made make many more most much must name only other over such take than them then this through time very want well were what when where which while will with work year your quick brown fox jumps lazy dog synthetic repeating cipher message plaintext secret hello world flag ctf crypto explains simple substitution".split())
_BYTE_FREQUENCY = {32: .18, **{ord(char): frequency for char, frequency in _ENGLISH.items()}, **{ord(str(digit)): .002 for digit in range(10)}, 46: .015, 44: .012, 39: .008, 45: .006, 34: .003, 63: .002, 33: .002, 59: .001, 58: .001}


def score_plaintext(data: bytes | str) -> dict[str, float]:
    """Return independent text-likelihood features; none proves correctness.

    Uses printable/alphanumeric rates, English unigram chi-square, common
    n-grams and quadgrams. For tiny or non-English samples the language score
    is intentionally weak.
    """
    raw = data.encode("latin1", errors="replace") if isinstance(data, str) else bytes(data)
    if not raw:
        return {"score": 0.0, "printable_ratio": 0.0, "alphanumeric_ratio": 0.0, "english_score": 0.0, "ngram_score": 0.0}
    printable = sum(byte in (9, 10, 13) or 32 <= byte < 127 for byte in raw) / len(raw)
    alnum = sum(byte < 128 and chr(byte).isalnum() for byte in raw) / len(raw)
    text = raw.decode("latin1").lower()
    letters = [char for char in text if "a" <= char <= "z"]
    english_score = 0.0
    if len(letters) >= 8:
        counts = Counter(letters)
        chi = sum((counts.get(char, 0) - len(letters) * expected) ** 2 / (len(letters) * expected) for char, expected in _ENGLISH.items())
        english_score = math.exp(-chi / 80.0)
    normalized = f" {re.sub(r'[^a-z ]', ' ', text)} "
    common_score = min(1.0, sum(normalized.count(term) for term in _COMMON) / max(1, len(text) / 24))
    quads = [text[index:index + 4] for index in range(max(0, len(text) - 3)) if text[index:index + 4].isalpha()]
    ngram_score = min(1.0, sum(_QUADGRAMS.get(quad, 0.0) for quad in quads) / max(1.0, len(quads) * 2.5))
    # Language evidence is down-weighted for short payloads and structured
    # strings; alphanumeric density helps flags, hashes and identifiers.
    word_score = _common_word_score(text)
    language = 0.45 * english_score + 0.15 * common_score + 0.15 * ngram_score + 0.25 * word_score
    score = 0.32 * printable + 0.28 * alnum + 0.40 * language
    byte_score = english_byte_score(raw)
    return {"score": round(score, 4), "printable_ratio": round(printable, 4), "alphanumeric_ratio": round(alnum, 4), "english_score": round(english_score, 4), "ngram_score": round(ngram_score, 4), "common_word_score": round(word_score, 4), "byte_frequency_score": round(byte_score, 4)}


def english_byte_score(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    observed = len(data)
    total_probability = sum(_BYTE_FREQUENCY.values())
    chi = 0.0
    for byte, frequency in _BYTE_FREQUENCY.items():
        expected = observed * frequency / total_probability
        chi += (counts.get(byte, 0) - expected) ** 2 / max(expected, 0.25)
    unsupported = sum(count for byte, count in counts.items() if byte not in _BYTE_FREQUENCY)
    chi += unsupported * 5.0
    return math.exp(-chi / max(120.0, observed * 0.9))


def _common_word_score(text: str) -> float:
    words = re.findall(r"[a-z]{2,}", text)
    if not words:
        return 0.0
    return sum(word in _COMMON_WORDS for word in words) / len(words)


def quadgram_score(text: str) -> float:
    """Score against compact quadgram, unigram and common-word statistics."""
    quads = [text[index:index + 4].lower() for index in range(max(0, len(text) - 3)) if text[index:index + 4].isalpha()]
    if not quads:
        return 0.0
    quad_score = sum(_QUADGRAMS.get(quad, -0.5) for quad in quads) / len(quads)
    features = score_plaintext(text)
    return 0.45 * quad_score + 0.25 * features["english_score"] + 0.30 * features["common_word_score"]
