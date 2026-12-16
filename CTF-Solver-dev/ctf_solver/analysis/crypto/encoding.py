"""Bounded encoding and ASCII-transform graph exploration."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import urllib.parse
from collections import deque
from typing import Any

from .scoring import score_plaintext


MAX_NODE_BYTES = 256 * 1024
MAX_SEARCH_NODES = 96
MAX_SEARCH_DEPTH = 4


def decode_once(data: bytes) -> list[tuple[str, bytes]]:
    """Try only syntactically valid, bounded decoders applicable to this input."""
    if len(data) > MAX_NODE_BYTES:
        return []
    output: list[tuple[str, bytes]] = []
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    if text:
        compact = "".join(text.split())
        if len(compact) >= 8 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
            try:
                output.append(("hex", bytes.fromhex(compact)))
            except ValueError:
                pass
        if len(compact) >= 8 and len(compact) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", compact):
            try:
                value = base64.b64decode(compact, validate=True)
                if value:
                    output.append(("base64", value))
            except (binascii.Error, ValueError):
                pass
        if len(compact) >= 8 and len(compact) % 8 == 0 and re.fullmatch(r"[A-Z2-7]+=*", compact.upper()):
            try:
                output.append(("base32", base64.b32decode(compact.upper())))
            except (binascii.Error, ValueError):
                pass
        if len(compact) >= 8 and re.fullmatch(r"[01]+", compact) and len(compact) % 8 == 0:
            output.append(("binary", bytes(int(compact[index:index + 8], 2) for index in range(0, len(compact), 8))))
        if "%" in text:
            value = urllib.parse.unquote_to_bytes(text)
            if value != data and len(value) <= MAX_NODE_BYTES:
                output.append(("url_decode", value))
        if text.isascii() and text.isalpha():
            output.append(("rot13", text.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")).encode()))
            output.append(("atbash", text.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba")).encode()))
    # Stable dedup by transform name and output bytes.
    unique, seen = [], set()
    for name, value in output:
        marker = (name, hashlib.sha256(value).digest())
        if value and len(value) <= MAX_NODE_BYTES and marker not in seen:
            unique.append((name, value))
            seen.add(marker)
    return unique


def explore_transformations(value: str | bytes, max_depth: int = MAX_SEARCH_DEPTH, max_nodes: int = MAX_SEARCH_NODES) -> list[dict[str, Any]]:
    """Breadth-first bounded search with cycle detection and provenance paths."""
    if not 0 <= max_depth <= MAX_SEARCH_DEPTH or not 1 <= max_nodes <= MAX_SEARCH_NODES:
        raise ValueError("encoding search bounds exceed configured limits")
    initial = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    if len(initial) > MAX_NODE_BYTES:
        raise ValueError("encoding input exceeds 256 KiB")
    queue = deque([(initial, [], 0)])
    seen = {hashlib.sha256(initial).digest()}
    output: list[dict[str, Any]] = []
    while queue and len(seen) <= max_nodes:
        data, path, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for operation, decoded in decode_once(data):
            digest = hashlib.sha256(decoded).digest()
            if digest in seen:
                continue
            seen.add(digest)
            chain = path + [operation]
            score = score_plaintext(decoded)
            output.append({"path": chain, "depth": depth + 1, "sha256": digest.hex(), "size": len(decoded), "score": score, "preview": _preview(decoded)})
            if len(seen) >= max_nodes:
                break
            queue.append((decoded, chain, depth + 1))
    return sorted(output, key=lambda item: (-item["score"]["score"], item["depth"], item["path"]))


def transform_payloads(value: str | bytes, max_depth: int = MAX_SEARCH_DEPTH, max_nodes: int = MAX_SEARCH_NODES) -> list[dict[str, Any]]:
    """Internal variant retaining payload bytes for downstream family engines."""
    if type(max_depth) is not int or type(max_nodes) is not int or not 0 <= max_depth <= MAX_SEARCH_DEPTH or not 1 <= max_nodes <= MAX_SEARCH_NODES:
        raise ValueError("encoding search bounds exceed configured limits")
    initial = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    if len(initial) > MAX_NODE_BYTES:
        raise ValueError("encoding input exceeds 256 KiB")
    queue = deque([(initial, [], 0)])
    seen = {hashlib.sha256(initial).digest()}
    output = []
    while queue and len(seen) <= max_nodes:
        data, path, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for operation, decoded in decode_once(data):
            digest = hashlib.sha256(decoded).digest()
            if digest in seen:
                continue
            seen.add(digest)
            chain = path + [operation]
            output.append({"path": chain, "depth": depth + 1, "sha256": digest.hex(), "size": len(decoded), "score": score_plaintext(decoded), "preview": _preview(decoded), "payload": decoded})
            if len(seen) >= max_nodes:
                break
            queue.append((decoded, chain, depth + 1))
    return output


def _preview(data: bytes, limit: int = 160) -> str:
    return "".join(char if char.isprintable() or char in "\r\n\t" else "�" for char in data[:limit].decode("utf-8", errors="replace"))
