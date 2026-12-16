"""Safe challenge ZIP intake and deterministic first-pass reconnaissance."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import zipfile
import stat
from pathlib import Path


DEFAULT_LIMITS = {
    "max_entries": 2000,
    "max_total_bytes": 256 * 1024 * 1024,
    "max_file_bytes": 64 * 1024 * 1024,
    "max_nesting_depth": 3,
    "max_archive_bytes": 64 * 1024 * 1024,
}


class IntakeError(ValueError):
    pass


def inspect_challenge_archive(archive_path: str | Path, destination: str | Path, limits: dict[str, int] | None = None) -> dict[str, object]:
    limits = {**DEFAULT_LIMITS, **(limits or {})}
    archive_path = Path(archive_path).resolve(strict=True)
    destination = Path(destination).resolve()
    if archive_path.stat().st_size > limits["max_archive_bytes"]:
        raise IntakeError("archive_size_limit")
    destination.mkdir(parents=True, exist_ok=False)
    state = {"files": 0, "bytes": 0, "archives": []}
    try:
        _extract_zip(archive_path.read_bytes(), destination, destination, 0, limits, state)
    except Exception:
        # Keep the original artifact, but remove partial extracted output.
        import shutil
        shutil.rmtree(destination, ignore_errors=True)
        raise
    report = {
        "archive": archive_path.name,
        "archive_sha256": _sha256_file(archive_path),
        "file_count": state["files"],
        "total_extracted_bytes": state["bytes"],
        "nested_archives": state["archives"],
        "files": [],
    }
    for item in sorted(destination.rglob("*")):
        if item.is_file() and not item.is_symlink():
            report["files"].append(analyze_file(item, destination))
    report["classification"] = classify_challenge(report["files"])
    return report


def _extract_zip(data: bytes, root: Path, target: Path, depth: int, limits: dict[str, int], state: dict[str, object]) -> None:
    if depth > limits["max_nesting_depth"]:
        raise IntakeError("nested_archive_depth_limit")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as error:
        raise IntakeError("malformed_zip") from error
    with archive:
        entries = archive.infolist()
        if len(entries) > limits["max_entries"] - int(state["files"]):
            raise IntakeError("archive_entry_count_limit")
        seen_paths: set[str] = set()
        for info in entries:
            if info.flag_bits & 0x1:
                raise IntakeError("encrypted_entries_unsupported")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode) or (info.external_attr & 0x400):
                raise IntakeError("link_or_reparse_entry_rejected")
            if info.is_dir():
                continue
            relative = _validate_member(info.filename)
            folded = relative.as_posix().casefold()
            if folded in seen_paths:
                raise IntakeError("duplicate_archive_path")
            seen_paths.add(folded)
            state["files"] = int(state["files"]) + 1
            state["bytes"] = int(state["bytes"]) + info.file_size
            if int(state["files"]) > limits["max_entries"]:
                raise IntakeError("file_count_limit")
            if info.file_size > limits["max_file_bytes"]:
                raise IntakeError("individual_file_size_limit")
            if int(state["bytes"]) > limits["max_total_bytes"]:
                raise IntakeError("total_extracted_size_limit")
            if info.file_size and info.compress_size == 0:
                raise IntakeError("invalid_compression_ratio")
            if info.compress_size and info.file_size / info.compress_size > 1000:
                raise IntakeError("compression_ratio_limit")
            output = (target / relative).resolve()
            if os.path.commonpath((str(root).casefold(), str(output).casefold())) != str(root).casefold():
                raise IntakeError("zip_slip")
            try:
                payload = archive.read(info)
            except (zipfile.BadZipFile, RuntimeError, OSError) as error:
                raise IntakeError("malformed_zip_entry") from error
            if len(payload) != info.file_size:
                raise IntakeError("archive_size_mismatch")
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(payload)
            if zipfile.is_zipfile(io.BytesIO(payload)):
                state["archives"].append(relative.as_posix())
                _extract_zip(payload, root, output.with_name(output.name + ".contents"), depth + 1, limits, state)


def _validate_member(name: str) -> Path:
    normalized = name.replace("\\", "/")
    if not normalized or normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise IntakeError("zip_slip")
    parts = normalized.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise IntakeError("zip_slip")
    return Path(*parts)


def analyze_file(path: Path, root: Path) -> dict[str, object]:
    data = path.read_bytes()
    head = data[:4096]
    file_type = _signature_type(head)
    strings = _extract_strings(data) if len(data) <= 16 * 1024 * 1024 else []
    return {
        "path": path.relative_to(root).as_posix(),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "type": file_type,
        "strings_sample": strings[:100],
        "metadata": {"extension": path.suffix.lower()},
        "embedded_zip_signature": b"PK\x03\x04" in data,
    }


def _signature_type(data: bytes) -> str:
    signatures = (
        (b"PK\x03\x04", "ZIP archive"), (b"\x7fELF", "ELF executable"),
        (b"MZ", "Windows PE candidate"), (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"), (b"GIF87a", "GIF image"),
        (b"GIF89a", "GIF image"), (b"%PDF-", "PDF document"),
        (b"SQLite format 3\x00", "SQLite database"),
        (b"\x1f\x8b", "Gzip archive"), (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    )
    for signature, label in signatures:
        if data.startswith(signature):
            return label
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class or Mach-O universal binary"
    if b"<html" in data.lower() or b"<!doctype html" in data.lower():
        return "HTML document"
    try:
        data.decode("utf-8")
        return "UTF-8 text"
    except UnicodeDecodeError:
        return "Unknown binary"


def _extract_strings(data: bytes, minimum: int = 4) -> list[str]:
    values = []
    for match in re.finditer(rb"[\x20-\x7e]{" + str(minimum).encode() + rb",}", data):
        values.append(match.group().decode("ascii", errors="replace"))
    return values


def classify_challenge(files: list[dict[str, object]]) -> list[str]:
    names = " ".join(str(item["path"]).lower() for item in files)
    types = " ".join(str(item["type"]).lower() for item in files)
    text = " ".join(" ".join(item.get("strings_sample", [])) for item in files).lower()
    joined = names + " " + types + " " + text
    categories = []
    patterns = {
        "Crypto": ("rsa", "crypto", "cipher", "aes", "flag", "encrypt", "decrypt"),
        "Pwn": ("elf executable", "pwn", "overflow", "rop", "libc"),
        "Reverse Engineering": ("reverse", "apk", "dex", "java class", "elf executable", "pe candidate"),
        "Forensics": ("pcap", "memory", "dump", "forensic", "zip archive", "png image"),
        "Web": ("index.html", "web", "sql", "php", "http"),
    }
    for category, terms in patterns.items():
        if any(term in joined for term in terms):
            categories.append(category)
    if not categories:
        categories.append("Misc")
    return categories


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()
