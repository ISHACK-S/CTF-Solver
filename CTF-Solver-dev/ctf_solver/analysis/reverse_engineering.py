"""Bounded static executable inspection; never loads or executes a target binary."""
from __future__ import annotations

import re
import struct
import zipfile
import io
import hashlib
from pathlib import Path
from typing import Any

from .models import make_finding

MAX_FILE = 128 * 1024 * 1024
MAX_DISCOVERY_FILES = 256
MAX_DISCOVERY_BYTES = 256 * 1024 * 1024
MAX_DISCOVERY_FILE_BYTES = 32 * 1024 * 1024
MAX_TRANSFORM_SCAN_BYTES = 64 * 1024
MAX_EMBEDDED_SCAN_BYTES = 16 * 1024 * 1024
MAX_FLAG_CANDIDATES = 512
FLAG_BYTES = re.compile(rb"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[!-~]{1,256}\}")

def analyze_binary(path: str | Path, source_name: str | None = None,
                   candidate_verifier_sha256: str | None = None) -> dict[str, Any]:
    if candidate_verifier_sha256 is not None and (
        not isinstance(candidate_verifier_sha256, str)
        or not re.fullmatch(r"[0-9a-fA-F]{64}", candidate_verifier_sha256)
    ):
        return {"success": False, "status": "invalid_arguments", "findings": [],
                "error": "candidate_verifier_sha256 must be a 64-character SHA-256 digest"}
    p = Path(path).resolve(strict=True)
    if not p.is_file() or p.stat().st_size > MAX_FILE:
        return {"success": False, "status": "invalid_arguments", "findings": [], "error": "binary must be a regular file no larger than 128 MiB"}
    data = p.read_bytes(); name = source_name or p.name
    findings = []
    info = _inspect_format(data, p.name)
    if info:
        method = f"{info['format'].lower()}_header_parse" if info["format"] in {"PE", "ELF", "APK"} else f"{info['format'].lower()}_structure_parse"
        findings.append(make_finding("Parsed static file structure without running the artifact", info, name, method, .98, "Review supported structure and static evidence; this is not decompilation").to_dict())
    strings = _strings(data[:16 * 1024 * 1024])
    if strings:
        findings.append(make_finding("Extracted bounded printable strings", {"count":len(strings),"strings":strings[:200]}, name, "ascii_utf16le_strings", .85, "Search strings for prompts, URLs, keys, and flag checks").to_dict())
    embedded = _embedded_artifacts(data)
    candidates, transformations = _transformation_candidates(
        data, name, strings, candidate_verifier_sha256)
    if embedded:
        findings.append(make_finding(
            "Found embedded format signatures that may represent related artifacts",
            {"artifacts": embedded, "extraction_performed": False,
             "scan_truncated": len(data) > MAX_EMBEDDED_SCAN_BYTES},
            name, "embedded_signature_scan", .65,
            "Validate each offset and inspect the parent format before carving any embedded object").to_dict())
    if transformations:
        findings.append(make_finding(
            "Detected candidate byte transformations using bounded static probes",
            {"hypotheses": transformations[:32], "candidate_count": len(candidates)},
            name, "bounded_transform_hypotheses", .55,
            "Treat recovered strings as candidates; verify them independently").to_dict())
    if candidates:
        findings.append(make_finding(
            "Recovered flag-shaped candidates from static bytes without executing the artifact",
            {"candidates": candidates[:32]},
            name, "bounded_flag_candidate_recovery", .6,
            "Independently verify candidates against a trusted challenge verifier").to_dict())
    file_format = info["format"] if info else _malformed_candidate_format(data, p.name)
    return {
        "success": True, "status": "analyzed", "engine": "reverse_engineering",
        "format": file_format, "findings": findings, "candidate_flags": candidates,
        "embedded_artifacts": embedded, "transformation_hypotheses": transformations[:32],
        "embedded_scan": {"bytes_scanned": min(len(data), MAX_EMBEDDED_SCAN_BYTES),
                          "truncated": len(data) > MAX_EMBEDDED_SCAN_BYTES},
        "capabilities": {
            "static_headers": bool(info), "strings": True,
            "pe_imports_exports": bool(info and info.get("format") in {"PE", "DOTNET"}),
            "elf_sections_symbols": bool(info and info.get("format") == "ELF"),
            "apk_inventory": bool(info and info.get("format") == "APK"),
            "dex_header": bool(info and info.get("format") == "DEX"),
            "jar_inventory": bool(info and info.get("format") == "JAR"),
            "dotnet_clr_header": bool(info and info.get("format") == "DOTNET"),
            "unity_metadata_header": bool(info and info.get("format") == "Unity IL2CPP global-metadata candidate"),
            "disassembly": False, "decompilation": False,
        },
        "verification_status": "unverified",
    }


def discover_artifacts(workspace: str | Path, filenames: list[str] | None = None) -> dict[str, Any]:
    """Inventory bounded session artifacts and report evidence-backed relationships."""
    root = Path(workspace).resolve(strict=True)
    if filenames is not None and (not isinstance(filenames, list) or any(not isinstance(item, str) for item in filenames)):
        return {"success": False, "status": "invalid_arguments", "error": "filenames must be a list of relative paths"}
    paths = filenames if filenames is not None else [
        item.relative_to(root).as_posix() for item in root.rglob("*")
        if item.is_file() and item.name != ".session.json"
        and (not item.relative_to(root).parts or item.relative_to(root).parts[0].lower() != "reports")
    ]
    if len(paths) > MAX_DISCOVERY_FILES:
        return {"success": False, "status": "invalid_arguments", "error": "challenge exceeds artifact discovery file limit"}
    inventory = []
    skipped = []
    total = 0
    for relative in paths:
        normalized = relative.replace("\\", "/")
        if (not normalized or normalized.startswith("/") or ":" in normalized
                or any(part in {"", ".", ".."} for part in normalized.split("/"))):
            return {"success": False, "status": "invalid_arguments", "error": "artifact path must be relative and normalized"}
        lexical = root / Path(*normalized.split("/"))
        cursor = lexical
        while cursor != root and root in cursor.parents:
            if _is_link_or_reparse(cursor):
                return {"success": False, "status": "invalid_arguments", "error": "links and reparse points are not valid artifacts"}
            cursor = cursor.parent
        try:
            path = lexical.resolve(strict=True)
        except OSError:
            return {"success": False, "status": "invalid_arguments", "error": f"artifact does not exist: {normalized}"}
        if path == root or root not in path.parents or not path.is_file():
            return {"success": False, "status": "invalid_arguments", "error": "artifact path is outside the session workspace or is not a file"}
        size = path.stat().st_size
        if size > MAX_DISCOVERY_FILE_BYTES:
            skipped.append({"path": normalized, "reason": "per-artifact discovery size limit"})
            continue
        total += size
        if total > MAX_DISCOVERY_BYTES:
            return {"success": False, "status": "invalid_arguments", "error": "challenge exceeds artifact discovery byte limit"}
        try:
            data = path.read_bytes()
        except OSError:
            return {"success": False, "status": "analysis_error", "error": f"could not read artifact: {normalized}"}
        info = _inspect_format(data, path.name)
        strings = _strings(data[:4 * 1024 * 1024])
        artifact_format = info["format"] if info else _malformed_candidate_format(data, path.name)
        embedded = _embedded_artifacts(data) if _looks_binary(data, path.suffix.lower()) else []
        clues = _artifact_clues(path, strings, info)
        inventory.append({
            "path": normalized, "size": size, "sha256": hashlib.sha256(data).hexdigest(),
            "format": artifact_format, "kind": _artifact_kind(path, artifact_format),
            "priority": _artifact_priority(path, artifact_format, clues),
            "structural_clues": clues, "embedded_artifacts": embedded,
            "embedded_scan": {"bytes_scanned": min(len(data), MAX_EMBEDDED_SCAN_BYTES),
                              "truncated": len(data) > MAX_EMBEDDED_SCAN_BYTES},
            "container_entries": (info or {}).get("entries", []),
            "strings_sample": strings[:40],
        })
    inventory.sort(key=lambda item: (-item["priority"], item["path"].casefold()))
    relationships = _artifact_relationships(inventory)
    return {"success": True, "status": "discovered", "inventory": inventory,
            "relationships": relationships, "skipped_artifacts": skipped,
            "limits": {"max_files": MAX_DISCOVERY_FILES, "max_total_bytes": MAX_DISCOVERY_BYTES,
                       "max_file_bytes": MAX_DISCOVERY_FILE_BYTES}}


def inspect_artifact(path: str | Path, source_name: str | None = None) -> dict[str, Any]:
    """Return bounded structural clues for one already-authorized artifact."""
    p = Path(path).resolve(strict=True)
    if not p.is_file() or p.stat().st_size > MAX_DISCOVERY_FILE_BYTES:
        return {"format": "oversized_or_invalid", "structural_clues": [], "embedded_artifacts": []}
    data = p.read_bytes()
    info = _inspect_format(data, source_name or p.name)
    strings = _strings(data[:4 * 1024 * 1024])
    return {
        "format": info["format"] if info else _malformed_candidate_format(data, p.name),
        "structural_clues": _artifact_clues(p, strings, info),
        "embedded_artifacts": _embedded_artifacts(data) if _looks_binary(data, p.suffix.lower()) else [],
        "embedded_scan": {"bytes_scanned": min(len(data), MAX_EMBEDDED_SCAN_BYTES),
                          "truncated": len(data) > MAX_EMBEDDED_SCAN_BYTES},
        "container_entries": (info or {}).get("entries", []),
    }


def inspect_format(data: bytes, name: str) -> dict[str, Any] | None:
    return _inspect_format(data, name)


def looks_binary(data: bytes, suffix: str) -> bool:
    return _looks_binary(data, suffix)


def build_artifact_relationships(inventory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _artifact_relationships(inventory)


def _inspect_format(data: bytes, name: str) -> dict[str, Any] | None:
    if data.startswith(b"\x7fELF"):
        return _elf(data)
    if data.startswith(b"MZ"):
        return _pe(data)
    if data.startswith(b"dex\n"):
        return _dex(data)
    if data.startswith(b"PK\x03\x04"):
        return _archive(data, name)
    unity = _unity_metadata(data, name)
    if unity:
        return unity
    if data.startswith(b"\xca\xfe\xba\xbe") and len(data) >= 10:
        return {"format": "JAVA_CLASS", "major_version": int.from_bytes(data[6:8], "big"),
                "minor_version": int.from_bytes(data[4:6], "big"), "size": len(data)}
    return None


def _malformed_candidate_format(data: bytes, name: str) -> str:
    suffix = Path(name).suffix.lower()
    if data.startswith(b"MZ") or suffix in {".exe", ".dll"}:
        return "malformed_or_dos_executable_candidate"
    if data.startswith(b"\x7fELF") or suffix in {".elf", ".so", ".o"}:
        return "malformed_elf_candidate"
    if data.startswith(b"PK") or suffix in {".apk", ".jar", ".zip"}:
        return "malformed_archive_candidate"
    if data.startswith(b"dex\n") or suffix == ".dex":
        return "malformed_dex_candidate"
    if suffix in {".py", ".c", ".h", ".cpp", ".cc", ".rs", ".java", ".cs", ".js"}:
        return "source_or_script"
    if b"\x00" not in data[:4096] and data[:4096]:
        return "text_or_configuration"
    return "unknown_binary"


def _dex(data: bytes) -> dict[str, Any] | None:
    if len(data) < 0x70 or not re.fullmatch(rb"dex\n[0-9]{3}\x00", data[:8]):
        return None
    try:
        file_size, header_size, endian = struct.unpack_from("<III", data, 32)
        string_count, string_offset = struct.unpack_from("<II", data, 56)
        type_count, type_offset = struct.unpack_from("<II", data, 64)
        method_count, method_offset = struct.unpack_from("<II", data, 88)
        if (file_size < 0x70 or file_size > len(data) or header_size != 0x70
                or endian not in {0x12345678, 0x78563412}
                or string_count > 1_000_000 or string_offset > file_size
                or type_count > 1_000_000 or type_offset > file_size
                or method_count > 1_000_000 or method_offset > file_size):
            return None
        strings = []
        for index in range(min(string_count, 1000)):
            item_offset = string_offset + index * 4
            if item_offset + 4 > file_size:
                break
            string_data_offset = struct.unpack_from("<I", data, item_offset)[0]
            value = _dex_string(data, string_data_offset, file_size)
            if value:
                strings.append(value)
        return {"format": "DEX", "version": data[4:7].decode("ascii", "replace"),
                "file_size": file_size, "header_size": header_size, "endian_tag": hex(endian),
                "string_count": string_count, "type_count": type_count, "method_count": method_count,
                "strings_sample": strings[:100],
                "parsing": "bounded DEX header and string-ID inspection; no decompilation"}
    except (struct.error, UnicodeError):
        return None


def _dex_string(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= limit:
        return ""
    cursor = offset
    for _ in range(5):
        if cursor >= limit:
            return ""
        byte = data[cursor]
        cursor += 1
        if byte < 0x80:
            break
    end = data.find(b"\0", cursor, min(limit, cursor + 4096))
    if end < 0:
        return ""
    return data[cursor:end].decode("utf-8", "replace")[:512]


def _archive(data: bytes, name: str) -> dict[str, Any]:
    entries = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > 5000:
                return {"format": "container_entry_limit_exceeded", "entries": [],
                        "entry_count": len(infos)}
            names = [item.filename for item in infos[:5000]]
            apk = Path(name).suffix.lower() == ".apk" or (
                "AndroidManifest.xml" in names and any(re.fullmatch(r"classes\d*\.dex", item) for item in names))
            jar = Path(name).suffix.lower() == ".jar" or any(item.endswith(".class") for item in names)
            file_format = "APK" if apk else "JAR" if jar else "ZIP"
            for item in infos[:500]:
                entries.append({"path": item.filename, "size": item.file_size,
                                "kind": _container_entry_kind(item.filename)})
            dex_files = [item for item in names if re.fullmatch(r"classes\d*\.dex", item)]
            native_libraries = [item for item in names if item.startswith("lib/") and item.endswith(".so")]
            classes = [item for item in names if item.endswith(".class")][:500]
            return {"format": file_format, "entry_count": len(infos), "entries": entries,
                    "dex_files": dex_files[:100], "native_libraries": native_libraries[:100],
                    "class_files": classes, "android_manifest_present": "AndroidManifest.xml" in names,
                    "resources_present": any(item.startswith(("res/", "assets/")) for item in names),
                    "parsing": "bounded container inventory; contained code was not decompiled or executed"}
    except (zipfile.BadZipFile, RuntimeError, OSError):
        return {"format": "malformed_archive_candidate", "entries": [], "entry_count": 0}


def _container_entry_kind(name: str) -> str:
    suffix = Path(name).suffix.lower()
    if suffix in {".dex", ".class", ".dll", ".so", ".exe"}:
        return "executable_or_bytecode"
    if suffix in {".py", ".js", ".java", ".cs", ".xml", ".json", ".properties", ".cfg", ".ini"}:
        return "source_or_configuration"
    if name.startswith(("res/", "assets/")):
        return "resource"
    return "data"


def _looks_binary(data: bytes, suffix: str) -> bool:
    if data.startswith((b"\x7fELF", b"MZ", b"dex\n", b"\xca\xfe\xba\xbe")):
        return True
    if suffix in {".bin", ".dat", ".exe", ".dll", ".so", ".elf", ".o", ".dex"}:
        return True
    sample = data[:4096]
    return bool(sample) and (b"\x00" in sample or sum(byte < 9 or 13 < byte < 32 for byte in sample) > len(sample) // 8)


def _artifact_kind(path: Path, file_format: str) -> str:
    if file_format in {"PE", "DOTNET", "ELF", "APK", "DEX", "JAR", "JAVA_CLASS", "Unity IL2CPP global-metadata candidate"}:
        return "executable_or_bytecode"
    if file_format in {"ZIP", "malformed_archive_candidate"}:
        return "archive"
    suffix = path.suffix.lower()
    if suffix in {".py", ".c", ".h", ".cpp", ".cc", ".rs", ".java", ".cs", ".js", ".sh", ".ps1"}:
        return "source_or_script"
    if suffix in {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml"}:
        return "configuration"
    return "resource_or_unknown"


def _artifact_clues(path: Path, strings: list[str], info: dict[str, Any] | None) -> list[str]:
    clues = []
    name = path.name.lower()
    if any(token in name for token in ("flag", "crack", "reverse", "challenge", "key", "secret")):
        clues.append("challenge-relevant filename")
    if info:
        if info["format"] in {"PE", "DOTNET", "ELF"}:
            clues.append("native executable structure")
        if info["format"] in {"APK", "DEX", "JAR", "JAVA_CLASS", "Unity IL2CPP global-metadata candidate"}:
            clues.append("managed or mobile executable structure")
        if info.get("entry_point") or info.get("entry_point_rva"):
            clues.append("entry point present")
        if info.get("imports"):
            clues.append("imports present")
        if info.get("exports"):
            clues.append("exports present")
        if info.get("symbols"):
            clues.append("symbols present")
        if info.get("native_libraries"):
            clues.append("native mobile libraries present")
        if info.get("dex_files") or info.get("method_count"):
            clues.append("DEX bytecode metadata present")
    if any(re.search(r"(?i)(flag|password|correct|incorrect|wrong|secret|validate|verify|auth)", item) for item in strings):
        clues.append("possible validation prompt or routine name")
    return clues


def _artifact_priority(path: Path, file_format: str, clues: list[str]) -> int:
    base = {"PE": 90, "DOTNET": 90, "ELF": 90, "APK": 85, "DEX": 85,
            "JAR": 80, "JAVA_CLASS": 75, "Unity IL2CPP global-metadata candidate": 75}.get(file_format, 30)
    base += 20 if "possible validation prompt or routine name" in clues else 0
    base += 10 if "challenge-relevant filename" in clues else 0
    base += 5 if "symbols present" in clues else 0
    return base


def _artifact_relationships(inventory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    relations = []
    by_path = {item["path"]: item for item in inventory}
    by_stem: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in inventory:
        path = Path(item["path"])
        by_stem.setdefault((path.parent.as_posix().casefold(), path.stem.casefold()), []).append(item)
        for embedded in item["embedded_artifacts"]:
            relations.append({"source": item["path"], "target_offset": embedded["offset"],
                              "relationship": "embedded_signature", "format": embedded["format"],
                              "evidence": "validated embedded file signature; no extraction performed"})
        for entry in item.get("container_entries", []):
            if entry.get("kind") != "data":
                relations.append({"source": item["path"], "target_entry": entry["path"],
                                  "relationship": "container_member", "kind": entry["kind"],
                                  "evidence": "container directory entry metadata"})
        parts = item["path"].split("/")
        for index, part in enumerate(parts[:-1]):
            if part.lower().endswith((".zip", ".apk", ".jar")):
                possible_parent = "/".join(parts[:index + 1])
                if possible_parent in by_path:
                    relations.append({"source": possible_parent, "target": item["path"],
                                      "relationship": "nested_container_path",
                                      "evidence": "artifact path is nested beneath a stored container extraction"})
            if part.lower().endswith((".zip.contents", ".apk.contents", ".jar.contents")):
                container_name = part[:-len(".contents")]
                possible_parent = "/".join(parts[:index] + [container_name])
                if possible_parent in by_path:
                    relations.append({"source": possible_parent, "target": item["path"],
                                      "relationship": "nested_container_path",
                                      "evidence": "artifact was extracted beneath this stored nested archive"})
    for siblings in by_stem.values():
        if len(siblings) < 2:
            continue
        for left_index, left in enumerate(siblings):
            for right in siblings[left_index + 1:]:
                relations.append({"source": left["path"], "target": right["path"],
                                  "relationship": "shared_basename",
                                  "evidence": "artifacts share a directory and filename stem"})
    return relations[:4096]


def _embedded_artifacts(data: bytes) -> list[dict[str, Any]]:
    scan_data = data[:MAX_EMBEDDED_SCAN_BYTES]
    signatures = ((b"\x7fELF", "ELF"), (b"MZ", "PE candidate"),
                  (b"dex\n", "DEX candidate"), (b"PK\x03\x04", "ZIP candidate"),
                  (b"\xca\xfe\xba\xbe", "Java class candidate"),
                  (b"\xaf\x1b\xb1\xfa", "Unity metadata candidate"),
                  (b"\xfa\xb1\x1b\xaf", "Unity metadata candidate"))
    found = []
    for signature, label in signatures:
        cursor = 1
        for _ in range(16):
            offset = scan_data.find(signature, cursor)
            if offset < 0:
                break
            cursor = offset + len(signature)
            tail = scan_data[offset:]
            valid = (label == "PE candidate" and _pe(tail) is not None
                     or label == "ELF" and _elf(tail) is not None
                     or label == "DEX candidate" and _dex(tail) is not None
                     or label == "ZIP candidate" and zipfile.is_zipfile(io.BytesIO(tail))
                     or label == "Java class candidate" and len(tail) >= 10)
            if label.startswith("Unity"):
                valid = len(tail) >= 8
            if valid:
                found.append({"offset": offset, "format": label, "validation": "structural signature"})
                if len(found) >= 64:
                    return sorted(found, key=lambda item: item["offset"])
    return sorted(found, key=lambda item: item["offset"])


def _is_link_or_reparse(path: Path) -> bool:
    try:
        mode = path.lstat()
    except OSError:
        return True
    return path.is_symlink() or bool(getattr(mode, "st_file_attributes", 0) & 0x400)


def _transformation_candidates(data: bytes, source_name: str,
                               strings: list[str],
                               candidate_verifier_sha256: str | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sample = data[:MAX_TRANSFORM_SCAN_BYTES]
    candidates: dict[str, dict[str, Any]] = {}
    verifier_candidate: dict[str, Any] | None = None
    hypotheses = []

    def collect(decoded: bytes, transformation: str, parameters: dict[str, int]) -> bool:
        nonlocal verifier_candidate
        found = False
        for match in FLAG_BYTES.finditer(decoded):
            value = match.group().decode("ascii", "replace")
            candidate = {
                "value": value, "source_file": source_name, "confidence": .6,
                "analysis_method": "static_byte_transform_candidate",
                "transformation": transformation, "parameters": parameters,
                "offset": match.start(), "verification_status": "unverified",
            }
            if candidate_verifier_sha256 and hashlib.sha256(value.encode("utf-8")).hexdigest() == candidate_verifier_sha256.lower():
                verifier_candidate = candidate
            if value in candidates or len(candidates) < MAX_FLAG_CANDIDATES:
                candidates.setdefault(value, candidate)
            found = True
        return found

    if collect(sample, "none", {}):
        hypotheses.append({"transformation": "none", "status": "candidate_recovered"})
    identity = bytes(range(256))
    for key in range(1, 256):
        table = bytes(value ^ key for value in identity)
        if collect(sample.translate(table), "single_byte_xor", {"key": key}):
            hypotheses.append({"transformation": "single_byte_xor",
                               "parameters": {"key": key}, "status": "candidate_recovered"})
    for key in range(1, 256):
        for operation, table in (
            ("byte_addition", bytes((value - key) & 0xff for value in identity)),
            ("byte_subtraction", bytes((value + key) & 0xff for value in identity)),
        ):
            if collect(sample.translate(table), operation, {"key": key}):
                hypotheses.append({"transformation": operation, "parameters": {"key": key},
                                   "status": "candidate_recovered"})
    for amount in range(1, 8):
        tables = (
            ("rotate_left", bytes(((value >> amount) | (value << (8 - amount))) & 0xff for value in identity)),
            ("rotate_right", bytes(((value << amount) | (value >> (8 - amount))) & 0xff for value in identity)),
        )
        for operation, table in tables:
            if collect(sample.translate(table), operation, {"bits": amount}):
                hypotheses.append({"transformation": operation, "parameters": {"bits": amount},
                                   "status": "candidate_recovered"})

    clue_text = (source_name + " " + " ".join(strings[:80])).lower()
    if (len(sample) <= 256 and _looks_binary(data, Path(source_name).suffix.lower())
            and any(token in clue_text for token in ("crack", "flag", "xor", "rotate", "password"))):
        chain_types = (
            ("byte_addition", "single_byte_xor"),
            ("byte_subtraction", "single_byte_xor"),
            ("single_byte_xor", "byte_addition"),
            ("single_byte_xor", "byte_subtraction"),
        )
        tables = {
            "single_byte_xor": [bytes(value ^ key for value in identity) for key in range(1, 256)],
            "byte_addition": [bytes((value - key) & 0xff for value in identity) for key in range(1, 256)],
            "byte_subtraction": [bytes((value + key) & 0xff for value in identity) for key in range(1, 256)],
        }
        for first, second in chain_types:
            recovered = False
            for first_key, first_table in enumerate(tables[first], 1):
                intermediate = sample.translate(first_table)
                for second_key, second_table in enumerate(tables[second], 1):
                    if collect(intermediate.translate(second_table),
                               f"{first}_then_{second}",
                               {"first_key": first_key, "second_key": second_key}):
                        recovered = True
            if recovered:
                hypotheses.append({"transformation": f"{first}_then_{second}",
                    "status": "candidate_recovered"})
    if not hypotheses:
        hypotheses = [
            {"transformation": "single_byte_xor", "status": "tested_no_candidate",
             "input_bytes": len(sample)},
            {"transformation": "byte_addition_or_subtraction", "status": "tested_no_candidate",
             "input_bytes": len(sample)},
            {"transformation": "bit_rotation", "status": "tested_no_candidate",
             "input_bytes": len(sample)},
        ]
    recovered = list(candidates.values())
    recovered.sort(key=lambda item: (
        item["value"].lower().startswith(("ctf{", "flag{", "picoctf{")),
        len(item["value"]),
    ), reverse=True)
    if verifier_candidate and all(item["value"] != verifier_candidate["value"] for item in recovered):
        recovered.append(verifier_candidate)
    return recovered, hypotheses


def _detect_disassembly_architecture(output: str) -> str:
    lowered = output.lower()
    if "elf64-x86-64" in lowered or "x86-64" in lowered:
        return "x86-64"
    if "elf32-i386" in lowered or "intel 80386" in lowered:
        return "x86"
    if "aarch64" in lowered:
        return "AArch64"
    if "arm" in lowered:
        return "ARM"
    return "unknown_or_malformed"


def _detect_loop_candidates(branch_edges: list[dict[str, Any]],
                            basic_blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    block_addresses = {block["address"] for block in basic_blocks}
    loops = []
    for edge in branch_edges:
        if edge["to"] in block_addresses and edge["from"] in block_addresses:
            try:
                backward = int(edge["to"], 16) <= int(edge["from"], 16)
            except ValueError:
                backward = False
            if backward:
                loops.append({
                    "header": edge["to"], "back_edge_from": edge["from"],
                    "conditional": edge["conditional"], "evidence": "backward direct branch",
                })
                if len(loops) >= 256:
                    break
    return loops


def _parse_rodata_bytes(output: str) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    current_offset: int | None = None
    current = bytearray()
    for line in output.splitlines():
        match = re.match(r"^\s*([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{2,8}\s+)+)", line)
        if not match:
            if current and current_offset is not None:
                blocks.append({"offset": current_offset, "bytes": bytes(current)})
                current = bytearray()
                current_offset = None
            continue
        offset = int(match.group(1), 16)
        if current and current_offset is not None and offset != current_offset + len(current):
            blocks.append({"offset": current_offset, "bytes": bytes(current)})
            current = bytearray()
        if not current:
            current_offset = offset
        for token in re.findall(r"[0-9a-fA-F]{2}", match.group(2)):
            current.append(int(token, 16))
            if len(current) >= 4096:
                blocks.append({"offset": current_offset, "bytes": bytes(current)})
                current = bytearray()
                current_offset = offset + len(current)
    if current and current_offset is not None:
        blocks.append({"offset": current_offset, "bytes": bytes(current)})
    return blocks


def _parse_immediate_values(instructions: list[dict[str, Any]],
                            mnemonics: set[str]) -> dict[str, set[int]]:
    values: dict[str, set[int]] = {mnemonic: set() for mnemonic in mnemonics}
    for instruction in instructions:
        mnemonic = {
            "xorl": "xor", "pxor": "pxor", "addl": "add", "subl": "sub",
            "subb": "sub", "adcl": "adc", "sbbl": "sbb",
            "andl": "and", "orl": "or", "imull": "imul",
        }.get(instruction["mnemonic"], instruction["mnemonic"])
        if mnemonic not in mnemonics:
            continue
        for raw in re.findall(r"(?:\$|^|[^0-9A-Za-z])(?:0x)?([0-9a-fA-F]+)\b",
                              instruction["operands"]):
            try:
                value = int(raw, 16) & 0xff
            except ValueError:
                continue
            values[mnemonic].add(value)
    return values


UNKNOWN_VALUE = "unknown"


def _normalize_register(token: str) -> str:
    token = token.strip().lower().replace("%", "")
    aliases = {
        "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
        "esi": "rsi", "edi": "rdi", "ebp": "rbp", "esp": "rsp",
        "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
        "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
        "ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx",
        "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp",
        "al": "rax", "bl": "rbx", "cl": "rcx", "dl": "rdx",
        "ah": "rax", "bh": "rbx", "ch": "rcx", "dh": "rdx",
    }
    return aliases.get(token, token)


def _register_width(token: str) -> int:
    raw = token.lower().replace("%", "")
    if raw in {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"} or re.fullmatch(r"r(?:8|9|10|11|12|13|14|15)", raw):
        return 64
    if raw in {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"} or re.fullmatch(r"r(?:8|9|10|11|12|13|14|15)d", raw):
        return 32
    if raw in {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"}:
        return 16
    if raw in {"al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl"} or re.fullmatch(r"r(?:8|9|10|11|12|13|14|15)b", raw):
        return 8
    return 64


def _split_operands(text: str) -> list[str]:
    depth = 0
    result: list[str] = []
    current: list[str] = []
    for char in text:
        if char in "[(":
            depth += 1
        elif char in "])":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            result.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        result.append("".join(current).strip())
    return [item for item in result if item]


def _parse_immediate(operand: str) -> int | None:
    operand = operand.strip().replace("%", "")
    match = re.search(r"(?<![0-9A-Za-z])(?:0x([0-9a-fA-F]+)|(-?\d+)|\$0x([0-9a-fA-F]+)|\$(\-?\d+))",
                      operand)
    if not match:
        return None
    raw = next((item for item in match.groups() if item is not None), None)
    if raw is None:
        return None
    try:
        if match.group(1) or match.group(3):
            return int(raw, 16)
        return int(raw, 10)
    except ValueError:
        return None


def _known_state(value: int, width: int, origin: str,
                 address: str, operations: list[dict[str, Any]] | None = None,
                 dependencies: list[str] | None = None) -> dict[str, Any]:
    mask = (1 << width) - 1
    return {"known": True, "value": value & mask, "width": width,
            "origin": origin, "address": address,
            "operations": operations or [],
            "dependencies": dependencies or []}


def _unknown_state(width: int = 64, origin: str = "unknown",
                   address: str = "") -> dict[str, Any]:
    return {"known": False, "value": None, "width": width,
            "origin": origin, "address": address,
            "operations": [], "dependencies": []}


def _register_from_operand(operand: str) -> str | None:
    operand = operand.strip()
    match = re.search(r"(?:^|[,+\s])(?:%)?(r(?:8|9|10|11|12|13|14|15)d?|[a-z]+)",
                      operand)
    if match:
        candidate = match.group(1).lower()
        if candidate in {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
                         "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                         "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
                         "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl"} or re.fullmatch(r"r(?:8|9|10|11|12|13|14|15)(?:d|b)?", candidate):
            return _normalize_register(candidate)
    return None


def _stack_location(operand: str) -> str | None:
    match = re.search(r"-?(?:0x[0-9a-fA-F]+|\d+)\(%([re]?[a-z0-9]+)\)", operand)
    if match:
        return f"{_normalize_register(match.group(1))}:{match.group(0).split('(')[0]}"
    if re.search(r"\(%([re]?[a-z0-9]+)\)", operand):
        base = re.search(r"\(%([re]?[a-z0-9]+)\)", operand)
        return f"{_normalize_register(base.group(1))}:0"
    return None


def _input_origin_hypotheses(instructions: list[dict[str, Any]],
                             call_edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hypotheses: list[dict[str, Any]] = []
    input_calls = re.compile(r"(?i)(scanf|fgets|gets|read|getline|argv|strcmp|strncmp|memcmp)")
    for edge in call_edges:
        if input_calls.search(edge["callee"]):
            kind = "input_source" if re.search(r"(?i)(scanf|fgets|gets|read|getline|argv)", edge["callee"]) else "comparison_routine"
            hypotheses.append({
                "kind": kind, "evidence": f"direct call to {edge['callee']}",
                "address": edge["address"], "caller": edge["caller"],
                "confidence": .9 if kind == "input_source" else .7,
            })
    parameter_registers = []
    for function in sorted({item["function"] for item in instructions}, key=str):
        rows = [item for item in instructions if item["function"] == function]
        first_addresses = [item["address_hex"] for item in rows[:8]]
        for register in ("rcx", "rdi"):
            references = [item["address_hex"] for item in rows
                          if _register_from_operand(item["operands"]) == register]
            if references:
                parameter_registers.append(register)
                hypotheses.append({
                    "kind": "function_parameter",
                    "evidence": f"{register} is referenced in function {function}",
                    "address": references[0], "caller": function,
                    "confidence": .55,
                })
                break
    hypotheses.sort(key=lambda item: (-item["confidence"], item["address"], item["kind"]))
    return hypotheses[:128]


def _track_register_and_memory(instructions: list[dict[str, Any]]) -> dict[str, Any]:
    """Linear bounded constant propagation with explicit unknown and merge states."""
    registers: dict[str, dict[str, Any]] = {}
    memory: dict[str, dict[str, Any]] = {}
    assignments: list[dict[str, Any]] = []
    overwritten: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    merge_conflicts: list[dict[str, Any]] = []

    for instruction in instructions[:20000]:
        mnemonic = instruction["mnemonic"]
        operands = _split_operands(instruction["operands"])
        if mnemonic in {"mov", "movl", "movq", "movw", "movb", "movzx", "movsx",
                        "movzbl", "movzwl", "movsbl", "movswl"} and len(operands) >= 2:
            source, destination = operands[0], operands[1]
            dest_register = _register_from_operand(destination)
            dest_stack = _stack_location(destination)
            immediate = _parse_immediate(source)
            source_register = _register_from_operand(source)
            source_stack = _stack_location(source)
            state = _unknown_state(_register_width(destination),
                                   "unknown", instruction["address_hex"])
            if immediate is not None:
                state = _known_state(immediate, _register_width(destination),
                                     "immediate", instruction["address_hex"],
                                     [{"address": instruction["address_hex"], "operation": "observed_immediate",
                                       "value": immediate}],
                                     [instruction["address_hex"]])
            elif source_register and source_register in registers:
                previous = registers[source_register]
                state = dict(previous)
                state["address"] = instruction["address_hex"]
                state["dependencies"] = previous["dependencies"] + [instruction["address_hex"]]
                state["operations"] = previous["operations"] + [
                    {"address": instruction["address_hex"], "operation": "register_copy",
                     "source": source_register, "destination": dest_register or dest_stack}
                ]
            elif source_stack and source_stack in memory:
                state = dict(memory[source_stack])
                state["address"] = instruction["address_hex"]
                state["dependencies"] = state["dependencies"] + [instruction["address_hex"]]
            if dest_register:
                if dest_register in registers:
                    overwritten.append({"address": instruction["address_hex"],
                                        "location": dest_register,
                                        "previous": registers[dest_register]})
                registers[dest_register] = state
            elif dest_stack:
                memory[dest_stack] = state
            assignments.append({"address": instruction["address_hex"],
                                "destination": dest_register or dest_stack,
                                "state": state})
            continue

        if mnemonic == "lea" and len(operands) >= 2:
            destination = operands[1]
            dest_register = _register_from_operand(destination)
            source = operands[0]
            if dest_register:
                state = _unknown_state(_register_width(destination), "memory_address",
                                       instruction["address_hex"])
                state["operations"] = [{"address": instruction["address_hex"],
                                        "operation": "lea_address",
                                        "expression": source}]
                registers[dest_register] = state
            continue

        normalized_mnemonic = {
            "xorl": "xor", "addl": "add", "subl": "sub",
            "andl": "and", "orl": "or", "imull": "imul",
            "shll": "shl", "shrl": "shr", "sall": "sal",
            "sarl": "sar", "roll": "rol", "rorl": "ror",
        }.get(mnemonic, mnemonic)
        if normalized_mnemonic in {"xor", "add", "sub", "adc", "sbb", "and", "or",
                                   "imul", "mul", "shl", "shr", "sal", "sar",
                                   "rol", "ror"} and len(operands) >= 2:
            mnemonic = normalized_mnemonic
            destination = operands[1] if mnemonic in {"imul", "mul"} and len(operands) >= 2 else operands[-1]
            source = operands[0]
            dest_register = _register_from_operand(destination)
            dest_stack = _stack_location(destination)
            if dest_register:
                base = registers.get(dest_register, _unknown_state(_register_width(destination),
                                                                   "unknown",
                                                                   instruction["address_hex"]))
                source_state = base
                immediate = _parse_immediate(source)
                source_register = _register_from_operand(source)
                if immediate is not None:
                    source_state = _known_state(immediate, _register_width(source),
                                               "immediate", instruction["address_hex"])
                elif source_register and source_register in registers:
                    source_state = registers[source_register]
                width = _register_width(destination)
                result = _unknown_state(width, "transformed",
                                        instruction["address_hex"])
                if base["known"] and source_state["known"]:
                    left, right = base["value"], source_state["value"]
                    mask = (1 << width) - 1
                    operation_result = {
                        "xor": left ^ right,
                        "add": (left + right) & mask,
                        "adc": (left + right) & mask,
                        "sub": (left - right) & mask,
                        "sbb": (left - right) & mask,
                        "and": left & right,
                        "or": left | right,
                        "imul": (left * right) & mask,
                        "mul": (left * right) & mask,
                        "shl": (left << (right & 63)) & mask,
                        "sal": (left << (right & 63)) & mask,
                        "shr": (left >> (right & 63)) & mask,
                        "sar": (left >> (right & 63)) & mask,
                        "rol": 0,
                        "ror": 0,
                    }.get(mnemonic, 0)
                    if mnemonic == "rol":
                        amount = right & (width - 1)
                        operation_result = ((left << amount) | (left >> (width - amount))) & mask if amount else left
                    elif mnemonic == "ror":
                        amount = right & (width - 1)
                        operation_result = ((left >> amount) | (left << (width - amount))) & mask if amount else left
                    result = _known_state(operation_result, width, "transformed",
                                          instruction["address_hex"],
                                          base["operations"] + source_state["operations"] + [
                                              {"address": instruction["address_hex"],
                                               "operation": mnemonic,
                                               "operand": source}
                                          ],
                                          base["dependencies"] + source_state["dependencies"])
                else:
                    result["operations"] = [{"address": instruction["address_hex"],
                                             "operation": mnemonic,
                                             "operand": source,
                                             "resolved": False}]
                    unresolved.append({"address": instruction["address_hex"],
                                       "location": dest_register,
                                       "mnemonic": mnemonic,
                                       "operand": source})
                registers[dest_register] = result
            continue

        if mnemonic in {"cmp", "test", "cmps", "scas"}:
            unresolved.append({"address": instruction["address_hex"],
                               "mnemonic": mnemonic,
                               "operands": operands,
                               "kind": "comparison"})

    current_register_snapshot = {key: dict(value) for key, value in registers.items()}
    return {
        "registers": current_register_snapshot,
        "memory": memory,
        "assignments": assignments[:4096],
        "overwritten_locations": overwritten[:4096],
        "unresolved_operations": unresolved[:4096],
        "merge_conflicts": merge_conflicts,
        "unknown_state": UNKNOWN_VALUE,
        "instruction_count": len(instructions),
        "status": "bounded_linear_tracking",
    }


def _backward_slices(instructions: list[dict[str, Any]],
                     branch_edges: list[dict[str, Any]],
                     input_hypotheses: list[dict[str, Any]],
                     max_slices: int = 256,
                     max_depth: int = 32) -> list[dict[str, Any]]:
    slices: list[dict[str, Any]] = []
    input_addresses = {item["address"] for item in input_hypotheses}
    comparisons = {"cmp", "cmpl", "cmpb", "cmpw", "test", "testl", "testb", "testw",
                   "cmps", "scas", "comisd", "comiss",
                   "ucomisd", "ucomiss"}
    comparison_instructions = [item for item in instructions
                               if item["mnemonic"] in comparisons][:max_slices]
    for comparison in comparison_instructions:
        operands = _split_operands(comparison["operands"])
        if not operands:
            continue
        index = next((index for index, item in enumerate(instructions)
                      if item["address"] == comparison["address"]), None)
        if index is None:
            continue
        preceding = instructions[max(0, index - max_depth):index]
        chain: list[dict[str, Any]] = []
        operand_sources: list[dict[str, Any]] = []
        relevant_registers: set[str] = set()
        for operand in operands:
            register = _register_from_operand(operand)
            stack = _stack_location(operand)
            immediate = _parse_immediate(operand)
            operand_sources.append({
                "operand": operand[:240],
                "register": register,
                "stack_location": stack,
                "immediate": immediate,
                "kind": "immediate" if immediate is not None else
                        "register" if register else "memory" if stack else "unknown",
            })
            if register:
                relevant_registers.add(register)

        for earlier in reversed(preceding):
            earlier_operands = _split_operands(earlier["operands"])
            earlier_destination = (earlier_operands[-1] if earlier_operands
                                   else "")
            earlier_register = _register_from_operand(earlier_destination)
            earlier_stack = _stack_location(earlier_destination)
            referenced = any(register in earlier["operands"] for register in relevant_registers)
            if earlier_register in relevant_registers or earlier_stack or referenced:
                chain.append({
                    "address": earlier["address_hex"],
                    "mnemonic": earlier["mnemonic"],
                    "operands": earlier["operands"][:240],
                    "status": "observed_instruction",
                })
                if earlier_register:
                    source_register = (_register_from_operand(earlier_operands[0])
                                       if earlier_operands else None)
                    if source_register:
                        relevant_registers.add(source_register)
                for operand in earlier_operands:
                    register = _register_from_operand(operand)
                    if register:
                        relevant_registers.add(register)
            if len(chain) >= max_depth:
                break

        transforms = [
            {"address": item["address"], "operation": item["mnemonic"],
             "operands": item["operands"], "status": "observed_instruction"}
            for item in chain
            if item["mnemonic"] in {"xor", "xorl", "add", "addl", "sub", "subl",
                                    "and", "andl", "or", "orl", "imul", "imull",
                                    "shl", "shll", "shr", "shrl", "sar", "sarl",
                                    "rol", "roll", "ror", "rorl"}
        ]
        branch_rows = [edge for edge in branch_edges
                       if edge["from"] == comparison["address_hex"]
                       or int(edge["from"], 16) in range(comparison["address"] + 1,
                                                         comparison["address"] + 20)]
        input_dependent = bool(input_addresses) or any(
            register in {"rcx", "rdi", "rsi", "rdx", "eax", "rax"}
            for register in relevant_registers
        )
        unresolved = []
        if not chain:
            unresolved.append("no preceding instructions could be tied to compared operands")
        if not transforms:
            unresolved.append("no supported transformation instructions in dependency chain")
        slices.append({
            "comparison_address": comparison["address_hex"],
            "function": comparison["function"],
            "mnemonic": comparison["mnemonic"],
            "compared_operands": operand_sources,
            "dependency_chain": list(reversed(chain))[:max_depth],
            "transformations": transforms,
            "input_dependent": input_dependent,
            "input_origin_evidence": input_hypotheses[:16],
            "influenced_branches": branch_rows[:16],
            "resolved_depth": len(chain),
            "unresolved": unresolved,
            "status": "partial_slice" if unresolved else "bounded_slice",
        })
    return slices


def _detect_constant_merge_conflicts(instructions: list[dict[str, Any]],
                                     branch_edges: list[dict[str, Any]],
                                     max_conflicts: int = 256) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    address_index = {item["address"]: index for index, item in enumerate(instructions)}
    for edge in branch_edges:
        if not edge["conditional"]:
            continue
        source = int(edge["from"], 16)
        target = int(edge["to"], 16)
        source_index = address_index.get(source)
        target_index = address_index.get(target)
        if source_index is None:
            continue
        fallthrough_index = source_index + 1

        def assigned_values(start: int) -> dict[str, set[int]]:
            values: dict[str, set[int]] = {}
            for row in instructions[start:min(len(instructions), start + 16)]:
                if row["mnemonic"].startswith("j") or row["mnemonic"] in {"ret", "retq"}:
                    break
                operands = _split_operands(row["operands"])
                if len(operands) >= 2 and row["mnemonic"] in {
                        "mov", "movl", "movq", "movw", "movb",
                        "movzbl", "movzwl", "movsbl", "movswl"}:
                    immediate = _parse_immediate(operands[0])
                    register = _register_from_operand(operands[1])
                    stack = _stack_location(operands[1])
                    location = register or stack
                    if immediate is not None and location:
                        values.setdefault(location, set()).add(immediate)
            return values

        fallthrough = assigned_values(fallthrough_index)
        target_values = assigned_values(target_index) if target_index is not None else {}
        for register in fallthrough.keys() & target_values.keys():
            if fallthrough[register] != target_values[register]:
                conflicts.append({
                    "branch_from": edge["from"], "branch_target": edge["to"],
                    "register": register,
                    "fallthrough_values": sorted(fallthrough[register])[:16],
                    "target_values": sorted(target_values[register])[:16],
                    "status": "conflicting_known_values",
                })
                if len(conflicts) >= max_conflicts:
                    return conflicts
    return conflicts

def _disassembly_transformation_reconstruction(
        instructions: list[dict[str, Any]]) -> dict[str, Any]:
    families: dict[str, list[dict[str, Any]]] = {}
    family_names = {
        "xor": "xor", "pxor": "xor", "add": "addition", "adc": "addition",
        "sub": "subtraction", "sbb": "subtraction", "rol": "rotate_left",
        "ror": "rotate_right", "shl": "shift_left", "sal": "shift_left",
        "shr": "shift_right", "sar": "arithmetic_shift_right",
        "imul": "multiplication", "mul": "multiplication", "and": "bitwise_and",
        "or": "bitwise_or", "not": "bitwise_not", "movzx": "lookup_or_extension",
        "movsx": "lookup_or_sign_extension", "movzbl": "lookup_or_extension",
        "movzwl": "lookup_or_extension", "movsbl": "lookup_or_sign_extension",
        "movswl": "lookup_or_sign_extension",
    }
    for instruction in instructions:
        family = family_names.get(instruction["mnemonic"])
        if family:
            families.setdefault(family, []).append({
                "address": instruction["address_hex"],
                "function": instruction["function"],
                "operands": instruction["operands"],
            })
    sequences: list[dict[str, Any]] = []
    by_function: dict[str, list[dict[str, Any]]] = {}
    for instruction in instructions:
        by_function.setdefault(instruction["function"], []).append(instruction)
    for function, rows in by_function.items():
        sequence = []
        for instruction in rows:
            family = family_names.get(instruction["mnemonic"])
            if family:
                sequence.append({"family": family, "address": instruction["address_hex"],
                                 "operands": instruction["operands"]})
                if len(sequence) >= 32:
                    break
        if len(sequence) >= 2:
            sequences.append({"function": function, "sequence": sequence,
                              "certainty": "partial",
                              "reason": "Repeated or adjacent static instruction evidence only"})
    return {
        "families": {name: rows[:256] for name, rows in families.items()},
        "ordered_hypothesized_sequences": sequences[:128],
        "lookup_table_evidence": [
            {"address": instruction["address_hex"], "function": instruction["function"],
             "operands": instruction["operands"]}
            for instruction in instructions
            if instruction["mnemonic"] in {"movzx", "movsx", "movzbl", "movzwl",
                                           "movsbl", "movswl"}
            and re.search(r"(?:\b\w+\+\w+\b|\[[^\]]*\+[^]]*\]|\([^)]*[,)]*%[^)]*\))",
                          instruction["operands"])
        ][:128],
        "uncertainty": "A complete algorithm is not claimed without supported data-flow and memory modeling",
    }


def _disassembly_candidates(output: str, instructions: list[dict[str, Any]],
                            candidate_verifier_sha256: str | None) -> list[dict[str, Any]]:
    rodata = _parse_rodata_bytes(output)
    if not rodata:
        return []
    mnemonic_values = _parse_immediate_values(
        instructions, {"xor", "pxor", "add", "adc", "sub", "sbb",
                       "rol", "ror", "shl", "shr", "sar"})
    candidates: dict[str, dict[str, Any]] = {}

    def collect(data: bytes, offset: int, transformation: str,
                parameters: dict[str, int]) -> None:
        for match in FLAG_BYTES.finditer(data):
            value = match.group().decode("ascii", "replace")
            verification_status = "unverified"
            if candidate_verifier_sha256 and re.fullmatch(r"[0-9a-fA-F]{64}",
                                                          candidate_verifier_sha256):
                if hashlib.sha256(value.encode("utf-8")).hexdigest() == candidate_verifier_sha256.lower():
                    verification_status = "challenge-verified"
            candidates.setdefault(value, {
                "value": value, "source_file": "disassembly",
                "confidence": .72,
                "analysis_method": "disassembly_constant_transformation_recovery",
                "transformation": transformation,
                "parameters": parameters,
                "offset": offset + match.start(),
                "verification_status": verification_status,
            })

    for block in rodata:
        data = block["bytes"]
        for key in mnemonic_values["xor"] | mnemonic_values["pxor"]:
            collect(bytes(value ^ key for value in data), block["offset"],
                    "single_byte_xor", {"key": key})
        xor_keys = mnemonic_values["xor"] | mnemonic_values["pxor"]
        add_keys = (mnemonic_values["add"] | mnemonic_values["adc"]
                    | mnemonic_values["sub"] | mnemonic_values["sbb"])
        if xor_keys and add_keys:
            for xor_key in xor_keys:
                for add_key in add_keys:
                    collect(bytes(((value - add_key) & 0xff) ^ xor_key for value in data),
                            block["offset"], "xor_then_add",
                            {"xor_key": xor_key, "add_key": add_key,
                             "inverse_order": "subtract_add_then_xor"})
                    collect(bytes(((value ^ xor_key) - add_key) & 0xff for value in data),
                            block["offset"], "add_then_xor",
                            {"xor_key": xor_key, "add_key": add_key,
                             "inverse_order": "xor_then_subtract"})
        for key in mnemonic_values["add"] | mnemonic_values["adc"]:
            collect(bytes((value - key) & 0xff for value in data), block["offset"],
                    "byte_subtraction", {"key": key})
            collect(bytes((value + key) & 0xff for value in data), block["offset"],
                    "byte_addition", {"key": key})
        for key in mnemonic_values["sub"] | mnemonic_values["sbb"]:
            collect(bytes((value + key) & 0xff for value in data), block["offset"],
                    "byte_subtraction", {"key": key})
            collect(bytes((value - key) & 0xff for value in data), block["offset"],
                    "byte_addition", {"key": key})
        for amount in range(1, 8):
            collect(bytes(((value >> amount) | (value << (8 - amount))) & 0xff for value in data),
                    block["offset"], "rotate_left", {"bits": amount})
            collect(bytes(((value << amount) | (value >> (8 - amount))) & 0xff for value in data),
                    block["offset"], "rotate_right", {"bits": amount})
    return list(candidates.values())[:512]


def analyze_readelf_symbols(output: str, source_name: str) -> dict[str, Any]:
    """Parse readelf symbol and entry-point text without loading the target."""
    symbols: list[dict[str, Any]] = []
    imports: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    entry_match = re.search(r"Entry point address:\s*(0x[0-9a-fA-F]+|\d+)",
                            output)
    for line in output.splitlines()[:20000]:
        match = re.match(
            r"^\s*\d+:\s*([0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$",
            line,
        )
        if not match:
            continue
        address = int(match.group(1), 16)
        size = int(match.group(2))
        symbol_type, binding, visibility, section = (
            match.group(3), match.group(4), match.group(5), match.group(6)
        )
        name = match.group(7).strip()[:160]
        if not name:
            continue
        item = {"address": f"{address:x}", "size": size, "type": symbol_type,
                "binding": binding, "visibility": visibility, "section": section,
                "name": name, "kind": "symbol_backed"}
        symbols.append(item)
        if section == "UND":
            imports.append(item)
        elif binding in {"GLOBAL", "WEAK"}:
            exports.append(item)
    return {
        "success": True, "status": "analyzed", "engine": "reverse_engineering",
        "entry_point": entry_match.group(1) if entry_match else None,
        "symbols": symbols[:8192], "imports": imports[:4096], "exports": exports[:4096],
        "symbol_count": len(symbols), "import_count": len(imports), "export_count": len(exports),
        "source_file": source_name, "static_only": True,
        "complete_symbol_inventory": len(symbols) < 8192,
    }


def analyze_disassembly_output(output: str, source_name: str,
                               candidate_verifier_sha256: str | None = None) -> dict[str, Any]:
    """Build bounded function and CFG evidence from x86/x86-64 objdump output."""
    functions: list[dict[str, Any]] = []
    instructions: list[dict[str, Any]] = []
    call_edges: list[dict[str, Any]] = []
    current_function = ""
    function_start: int | None = None

    for line in output.splitlines()[:20000]:
        symbol = re.match(r"^\s*([0-9a-fA-F]+)\s+<([^>]+)>:\s*$", line)
        if symbol:
            if function_start is not None and instructions:
                for item in reversed(functions):
                    if item["address"] == function_start:
                        item["instruction_count"] = sum(
                            instruction["function"] == item["name"] for instruction in instructions
                        )
                        break
            current_function = symbol.group(2)[:160]
            function_start = int(symbol.group(1), 16)
            if len(functions) < 1000:
                functions.append({
                    "address": function_start, "name": current_function,
                    "kind": "symbol_backed", "size": None, "instruction_count": 0,
                })
            continue

        instruction = re.match(
            r"^\s*([0-9a-fA-F]+):\s+(?:(?:[0-9a-fA-F]{2,4})\s+)+([A-Za-z][A-Za-z0-9.]*)\s*(.*?)\s*$",
            line,
        )
        if not instruction:
            continue
        address = int(instruction.group(1), 16)
        mnemonic = instruction.group(2).lower()
        operands = instruction.group(3)[:240]
        item = {"function": current_function or "unnamed_region", "address": address,
                "address_hex": f"{address:x}", "mnemonic": mnemonic, "operands": operands}
        instructions.append(item)
        if mnemonic in {"call", "callq", "bl", "blr"}:
            target = re.search(r"<([^>]+)>", operands)
            if target and len(call_edges) < 2000:
                call_edges.append({"caller": current_function or "unnamed_region",
                                   "callee": target.group(1)[:160],
                                   "address": f"{address:x}", "kind": "direct_symbol"})

    # Conservative symbol boundaries and unnamed entries reached by direct calls/branches.
    for index, function in enumerate(functions):
        later = functions[index + 1]["address"] if index + 1 < len(functions) else None
        contained = [instruction["address"] for instruction in instructions
                     if instruction["function"] == function["name"]]
        function["instruction_count"] = len(contained)
        if later is not None and later > function["address"]:
            function["size"] = later - function["address"]

    direct_targets: set[int] = set()
    conditional_mnemonics = {"je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
                             "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno",
                             "jp", "jnp", "jc", "jnc", "loop", "loope", "loopne"}
    branch_edges: list[dict[str, Any]] = []
    for instruction in instructions:
        mnemonic = instruction["mnemonic"]
        if mnemonic.startswith("j") or mnemonic in {"b", "br", "blt", "bgt", "ble", "bge",
                                                     "beq", "bne", "cbz", "cbnz", "tbz", "tbnz"}:
            target_match = re.match(r"(?:0x)?([0-9a-fA-F]+)\b", instruction["operands"].strip())
            if target_match:
                target = int(target_match.group(1), 16)
                direct_targets.add(target)
                branch_edges.append({"from": instruction["address_hex"], "to": f"{target:x}",
                                     "conditional": mnemonic in conditional_mnemonics,
                                     "mnemonic": mnemonic})

    block_starts: set[int] = set()
    for function in functions:
        block_starts.add(function["address"])
    block_starts.update(direct_targets)
    for index, instruction in enumerate(instructions):
        if (instruction["mnemonic"].startswith("j") or instruction["mnemonic"] in conditional_mnemonics
                or instruction["mnemonic"] in {"ret", "retq"}):
            next_address = instructions[index + 1]["address"] if index + 1 < len(instructions) else None
            if next_address is not None:
                block_starts.add(next_address)

    basic_blocks: list[dict[str, Any]] = []
    grouped: dict[int, list[dict[str, Any]]] = {}
    for instruction in instructions:
        nearest = max((start for start in block_starts if start <= instruction["address"]), default=None)
        if nearest is not None:
            grouped.setdefault(nearest, []).append(instruction)
    for start in sorted(grouped):
        rows = grouped[start]
        successors: list[str] = []
        if rows:
            last = rows[-1]
            for edge in branch_edges:
                if edge["from"] == last["address_hex"]:
                    successors.append(edge["to"])
            if (not successors and not last["mnemonic"].startswith("j")
                    and last["mnemonic"] not in {"ret", "retq"}
                    and len(rows) < 10000):
                successors.append(f"{rows[-1]['address'] + 1:x}")
        basic_blocks.append({"address": f"{start:x}",
                             "instruction_count": len(rows),
                             "successors": successors[:16],
                             "complete": False})

    call_edges = call_edges[:2000]
    transformation_mnemonics = {"xor", "pxor", "add", "sub", "adc", "sbb", "rol", "ror",
                                "shl", "shr", "sal", "sar", "imul", "mul", "and", "or", "not",
                                "bswap", "movzx", "movsx", "movzbl", "movzwl",
                                "movsbl", "movswl"}
    transformations = []
    for instruction in instructions:
        mnemonic = instruction["mnemonic"]
        if mnemonic in transformation_mnemonics:
            transformations.append({
                "function": instruction["function"], "address": instruction["address_hex"],
                "mnemonic": mnemonic, "operands": instruction["operands"],
            })
            if len(transformations) >= 256:
                break

    comparison_ops = [instruction for instruction in instructions
                      if instruction["mnemonic"] in {"cmp", "cmpl", "cmpb", "cmpw",
                                                       "test", "testl", "testb", "testw",
                                                       "cmps", "scas",
                                                       "comisd", "comiss", "ucomisd", "ucomiss"}]
    names = [item["name"] for item in functions]
    validation_names = [name for name in names
                        if re.search(r"(?i)(flag|check|valid|verify|password|auth|serial|license)", name)]
    success_failure_refs = [
        instruction for instruction in instructions
        if re.search(r"(?i)(success|correct|password|flag|incorrect|wrong|failure|failed|invalid)",
                     instruction["operands"])
    ]
    ranked_hypotheses: list[dict[str, Any]] = []
    for function in functions:
        name = function["name"]
        function_instructions = [instruction for instruction in instructions
                                 if instruction["function"] == name]
        comparisons = [instruction for instruction in function_instructions
                       if instruction["mnemonic"] in {"cmp", "cmpl", "cmpb", "cmpw",
                                                      "test", "testl", "testb", "testw",
                                                      "cmps", "scas"}]
        transforms = [instruction for instruction in function_instructions
                      if instruction["mnemonic"] in transformation_mnemonics]
        calls = [edge for edge in call_edges if edge["caller"] == name]
        score = 0
        reasons = []
        if re.search(r"(?i)(flag|check|valid|verify|password|auth|serial|license)", name):
            score += 35
            reasons.append("validation-related symbol name")
        if comparisons:
            score += 25 + min(15, len(comparisons) * 5)
            reasons.append("comparison instructions")
        if transforms:
            score += 15 + min(15, len(transforms) * 3)
            reasons.append("repeated transformation instructions")
        if calls:
            score += 10
            reasons.append("direct function calls")
        if any(re.search(r"(?i)(strcmp|strncmp|memcmp|memcmp|strlen|read|scanf|gets)",
                          edge["callee"]) for edge in calls):
            score += 25
            reasons.append("input or comparison library call")
        if score:
            ranked_hypotheses.append({
                "function": name, "address": f"{function['address']:x}",
                "score": min(100, score), "kind": "validation_hypothesis",
                "evidence": reasons,
                "comparison_addresses": [item["address_hex"] for item in comparisons[:64]],
                "transformation_addresses": [item["address_hex"] for item in transforms[:64]],
                "direct_calls": [edge["callee"] for edge in calls[:64]],
                "uncertainty": "Heuristic ranking; indirect calls and stripped code may invalidate the hypothesis",
            })
    ranked_hypotheses.sort(key=lambda item: (-item["score"], int(item["address"], 16), item["function"]))

    inferred_functions = [
        {"address": f"{target:x}", "name": f"unnamed_block_{target:x}",
         "kind": "heuristic_region", "size": None,
         "instruction_count": sum(instruction["address"] == target for instruction in instructions)}
        for target in sorted(direct_targets)[:512]
        if not any(function["address"] == target for function in functions)
    ]

    reconstruction = _disassembly_transformation_reconstruction(instructions)
    candidates = _disassembly_candidates(output, instructions,
                                         candidate_verifier_sha256)
    constant_tracking = _track_register_and_memory(instructions)
    merge_conflicts = _detect_constant_merge_conflicts(instructions, branch_edges)
    input_origins = _input_origin_hypotheses(instructions, call_edges)
    backward_slices = _backward_slices(instructions, branch_edges, input_origins)
    data_flow = {
        "status": "bounded_linear_and_slice_analysis",
        "register_tracking": {
            "registers": constant_tracking["registers"],
            "assignments": constant_tracking["assignments"][:4096],
            "overwritten_locations": constant_tracking["overwritten_locations"][:4096],
            "unresolved_operations": constant_tracking["unresolved_operations"][:4096],
            "unknown_state": constant_tracking["unknown_state"],
            "instruction_count": constant_tracking["instruction_count"],
        },
        "stack_tracking": {
            "memory_locations": constant_tracking["memory"],
            "status": "bounded_stack_and_memory_tracking",
        },
        "constant_propagation": {
            "known_register_values": {
                name: value["value"] for name, value in constant_tracking["registers"].items()
                if value["known"]
            },
            "merge_conflicts": merge_conflicts,
            "status": "conservative",
        },
        "input_origins": input_origins,
        "backward_slices": backward_slices,
        "limits": {
            "max_instructions": 20000,
            "max_slice_depth": 32,
            "max_basic_blocks": 2048,
            "unsupported": ["full alias analysis", "heap modeling",
                            "indirect branch resolution", "floating-point data flow"],
        },
    }
    reconstruction["evidence_backed_status"] = (
        "supported" if (backward_slices and any(slice_row["transformations"]
                                                for slice_row in backward_slices))
        else "partial"
    )
    reconstruction["data_flow"] = data_flow
    evidence = {
        "architecture": _detect_disassembly_architecture(output),
        "function_count": len(functions), "functions": functions[:256],
        "symbol_backed_functions": functions[:256],
        "heuristically_inferred_functions": inferred_functions,
        "heuristic_call_edges": call_edges[:512], "complete_call_graph": False,
        "control_flow": {
            "basic_blocks": basic_blocks[:2048], "branch_edges": branch_edges[:2048],
            "loop_candidates": _detect_loop_candidates(branch_edges, basic_blocks),
            "complete": False,
            "limitations": ["Indirect branches are not resolved",
                            "Blocks are bounded to recognized x86/x86-64 and direct branches",
                            "Stripped binaries may have incomplete symbol boundaries"],
        },
        "validation_function_candidates": validation_names[:128],
        "ranked_validation_hypotheses": ranked_hypotheses[:128],
        "comparison_instruction_count": len(comparison_ops),
        "comparison_instructions": comparison_ops[:128],
        "success_failure_references": [
            {"address": item["address_hex"], "operands": item["operands"]}
            for item in success_failure_refs[:128]
        ],
        "transformation_instructions": transformations,
        "recognized_transformation_families": sorted({item["mnemonic"] for item in transformations}),
        "transformation_reconstruction": reconstruction,
        "instruction_count": len(instructions),
        "static_only": True,
        "candidate_count": len(candidates),
        "data_flow": data_flow,
    }
    relevant = bool(functions or transformations or comparison_ops or candidates)
    if not relevant:
        return {"success": True, "status": "analyzed", "findings": [],
                "function_inventory": functions + inferred_functions,
                "control_flow": evidence["control_flow"],
                "validation_hypotheses": ranked_hypotheses,
                "transformation_reconstruction": reconstruction,
                "candidate_flags": candidates,
                "architecture": evidence["architecture"],
                "data_flow": data_flow,
                "input_origin_hypotheses": input_origins,
                "backward_slices": backward_slices,
                "constant_propagation": data_flow["constant_propagation"],
                "capabilities": {"function_discovery": bool(functions), "call_graph": False,
                                 "control_flow": True, "decompilation": False},
                "verification_status": "unverified"}
    finding = make_finding(
        "Reconstructed bounded static functions, control-flow hints, and validation evidence",
        evidence, source_name, "static_disassembly_control_flow_reconstruction", .78,
        "Review ranked validation routines and independently verify reconstructed candidates",
    ).to_dict()
    return {"success": True, "status": "analyzed", "findings": [finding],
            "function_inventory": functions + inferred_functions,
            "control_flow": evidence["control_flow"],
            "validation_hypotheses": ranked_hypotheses,
            "transformation_reconstruction": reconstruction,
            "candidate_flags": candidates,
            "data_flow": data_flow,
            "input_origin_hypotheses": input_origins,
            "backward_slices": backward_slices,
            "constant_propagation": data_flow["constant_propagation"],
            "capabilities": {"function_discovery": bool(functions), "call_graph": bool(call_edges),
                             "control_flow": True, "validation_routine_ranking": True,
                             "decompilation": False},
            "verification_status": "unverified"}


def _strings(data: bytes, minimum: int=4) -> list[str]:
    out=[]
    for pattern in (rb"[\x20-\x7e]{"+str(minimum).encode()+rb",}", rb"(?:[\x20-\x7e]\x00){"+str(minimum).encode()+rb",}"):
        for m in re.finditer(pattern,data):
            raw=m.group(); text=(raw if pattern.startswith(b"[") else raw[::2]).decode("ascii","replace")
            out.append(text[:512])
            if len(out)>=1000: return out
    return list(dict.fromkeys(out))

def _elf(d: bytes) -> dict[str, Any] | None:
    if len(d)<20:return None
    cls,endian=d[4],d[5]
    if cls not in (1,2) or endian not in (1,2):return None
    e="<" if endian==1 else ">"; bits=32 if cls==1 else 64
    try:
        machine=struct.unpack_from(e+"H",d,18)[0]
        entry=struct.unpack_from(e+("I" if cls==1 else "Q"),d,24)[0]
        phoff=struct.unpack_from(e+("I" if cls==1 else "Q"),d,28 if cls==1 else 32)[0]
        shoff=struct.unpack_from(e+("I" if cls==1 else "Q"),d,32 if cls==1 else 40)[0]
        shentsize,shnum,shstr=struct.unpack_from(e+"HHH",d,46 if cls==1 else 58)
        phentsize,phnum=struct.unpack_from(e+"HH",d,42 if cls==1 else 54)
        program_headers=[];has_stack=None;relro=False
        phfmt=e+("IIIIIIII" if cls==1 else "IIQQQQQQ");minph=struct.calcsize(phfmt)
        if phoff and phentsize>=minph and phnum<=8192 and phoff+phentsize*phnum<=len(d):
            for i in range(phnum):
                h=struct.unpack_from(phfmt,d,phoff+i*phentsize)
                typ=h[0];flags=h[6] if cls==1 else h[1]
                if typ==0x6474e551:has_stack=not bool(flags&1)
                if typ==0x6474e552:relro=True
                program_headers.append({"type":typ,"flags":hex(flags)})
        sections=[];symbols=[]
        if shoff and shentsize>=(40 if cls==1 else 64) and shnum<=8192 and shoff+shentsize*shnum<=len(d):
            fmt=e+("IIIIIIIIII" if cls==1 else "IIQQQQIIQQ")
            raw=[struct.unpack_from(fmt,d,shoff+i*shentsize) for i in range(shnum)]
            names=b""
            if shstr<len(raw):
                h=raw[shstr]; start,size=h[4],h[5]
                if start+size<=len(d):names=d[start:start+size]
            for idx,h in enumerate(raw):
                nidx,typ,flags,addr,offset,size,link,info_idx,align,entsize=h
                secname=_cstr(names,nidx)
                sections.append({"index":idx,"name":secname,"type":typ,"flags":hex(flags),"address":addr,"offset":offset,"size":size,"link":link})
                if typ not in (2,11) or not entsize or offset+size>len(d) or link>=len(raw):continue
                st=raw[link]; strtab=d[st[4]:st[4]+st[5]] if st[4]+st[5]<=len(d) else b""
                symfmt=e+("IIIBBH" if cls==1 else "IBBHQQ"); symstep=max(entsize,struct.calcsize(symfmt))
                for spos in range(offset,min(offset+size,len(d)),symstep):
                    if spos+struct.calcsize(symfmt)>len(d):break
                    ent=struct.unpack_from(symfmt,d,spos); nameidx=ent[0]
                    nm=_cstr(strtab,nameidx)
                    if nm and len(symbols)<5000:symbols.append({"name":nm,"table":"dynamic" if typ==11 else "static","section_index":ent[5] if cls==1 else ent[3]})
        elf_type=struct.unpack_from(e+"H",d,16)[0]
        return {"format":"ELF","bits":bits,"endianness":"little" if endian==1 else "big","type":elf_type,"architecture":{3:"x86",40:"ARM",62:"x86-64",183:"AArch64",243:"RISC-V"}.get(machine,"unknown"),"entry_point":entry,"program_headers_offset":phoff if phoff<len(d) else None,"section_headers_offset":shoff if shoff<len(d) else None,"sections":sections,"symbols":symbols,"program_headers":program_headers,"mitigations":{"pie_candidate":elf_type==3,"nx_stack":has_stack,"gnu_relro":relro,"stack_canary_string_present":b"__stack_chk_fail" in d},"file_size":len(d)}
    except struct.error:return None

def _pe(d: bytes) -> dict[str, Any] | None:
    if len(d)<0x40:return None
    try:
        off=struct.unpack_from("<I",d,0x3c)[0]
        if off+24>len(d) or d[off:off+4]!=b"PE\0\0":return None
        machine,nsec,_,_,_,optsz,chars=struct.unpack_from("<HHIIIHH",d,off+4)
        opt=off+24
        if opt+optsz>len(d) or optsz<2:return None
        magic=struct.unpack_from("<H",d,opt)[0]
        entry=struct.unpack_from("<I",d,opt+16)[0] if optsz>=20 else None
        imagebase=struct.unpack_from("<Q" if magic==0x20b else "<I",d,opt+(24 if magic==0x20b else 28))[0] if magic in (0x10b,0x20b) and optsz >= (32 if magic==0x20b else 32) else None
        sections=[]; pos=opt+optsz
        for i in range(min(nsec,96)):
            if pos+40>len(d):break
            s=d[pos:pos+40]; sections.append({"name":s[:8].split(b"\0")[0].decode("ascii","replace"),"virtual_size":struct.unpack_from("<I",s,8)[0],"raw_size":struct.unpack_from("<I",s,16)[0],"characteristics":hex(struct.unpack_from("<I",s,36)[0])});pos+=40
        dirs=opt+(112 if magic==0x20b else 96); dir_count=struct.unpack_from("<I",d,opt+(108 if magic==0x20b else 92))[0] if optsz>=(112 if magic==0x20b else 96) else 0
        dllchars=struct.unpack_from("<H",d,opt+70)[0] if optsz>=72 else 0
        sec_rows=[]; pos=opt+optsz
        for i in range(min(nsec,96)):
            if pos+40>len(d):break
            s=d[pos:pos+40]; sec_rows.append((struct.unpack_from("<I",s,12)[0],struct.unpack_from("<I",s,8)[0],struct.unpack_from("<I",s,20)[0],struct.unpack_from("<I",s,16)[0]));pos+=40
        def rva_offset(rva):
            for va,vsize,rawptr,rawsize in sec_rows:
                if va<=rva<va+max(vsize,rawsize):
                    off=rawptr+(rva-va)
                    return off if off<len(d) else None
            return rva if rva<len(d) else None
        def cstr_at(rva):
            off=rva_offset(rva)
            if off is None:return ""
            end=d.find(b"\0",off,min(len(d),off+4096))
            return d[off:end if end>=0 else min(len(d),off+4096)].decode("ascii","replace")
        imports=[];exports=[];directory_info=[]
        def directory(i):
            if i>=dir_count or dirs+(i+1)*8>opt+optsz:return (0,0)
            return struct.unpack_from("<II",d,dirs+i*8)
        exp_rva,exp_size=directory(0)
        if exp_rva and exp_size:
            eo=rva_offset(exp_rva)
            if eo is not None and eo+40<=len(d):
                _,_,_,_,name_rva,base,nfunc,nname,funcs,names,ords=struct.unpack_from("<IIHHIIIIIII",d,eo)
                no,oo=rva_offset(names),rva_offset(ords)
                if no is not None and oo is not None:
                    for i in range(min(nname,4096)):
                        if no+i*4+4>len(d) or oo+i*2+2>len(d):break
                        nr=struct.unpack_from("<I",d,no+i*4)[0]; ordinal=struct.unpack_from("<H",d,oo+i*2)[0]
                        exports.append({"name":cstr_at(nr),"ordinal":base+ordinal})
        imp_rva,imp_size=directory(1)
        io_rva=rva_offset(imp_rva) if imp_rva else None
        if io_rva is not None:
            width=8 if magic==0x20b else 4
            for i in range(min(256,imp_size//20+1)):
                at=io_rva+i*20
                if at+20>len(d):break
                oft,time,chain,name_rva,ft=struct.unpack_from("<IIIII",d,at)
                if not any((oft,time,chain,name_rva,ft)):break
                dll=cstr_at(name_rva); thunk=rva_offset(oft or ft); symbols=[]
                if thunk is not None:
                    for j in range(2048):
                        to=thunk+j*width
                        if to+width>len(d):break
                        val=int.from_bytes(d[to:to+width],"little")
                        if not val:break
                        ordinal_mask=1<<(width*8-1)
                        symbols.append({"ordinal":val&0xffff} if val&ordinal_mask else {"name":cstr_at(val+2) if rva_offset(val) is not None else ""})
                imports.append({"library":dll,"symbols":symbols})
        clr_rva,clr_size=directory(14);managed=bool(clr_rva and clr_size)
        return {"format":"DOTNET" if managed else "PE","machine":machine,"architecture":{0x14c:"x86",0x8664:"x86-64",0x1c0:"ARM",0xaa64:"ARM64"}.get(machine,"unknown"),"optional_header":"PE32+" if magic==0x20b else "PE32" if magic==0x10b else "unknown","entry_point_rva":entry,"image_base":imagebase,"section_count":nsec,"sections":sections,"imports":imports,"exports":exports,"managed_runtime":{"clr_directory_rva":clr_rva,"clr_directory_size":clr_size,"inspection":"CLR header presence only; metadata and IL are not decompiled"} if managed else None,"dll_characteristics":hex(dllchars) if optsz>=72 else None,"mitigations":{"high_entropy_va":bool(dllchars&0x20),"aslr_dynamic_base":bool(dllchars&0x40),"dep_nx_compat":bool(dllchars&0x100),"control_flow_guard":bool(dllchars&0x4000),"relocations_stripped":bool(chars&0x0001)},"file_characteristics":hex(chars)}
    except struct.error:return None


def _cstr(table:bytes,offset:int)->str:
    if offset<0 or offset>=len(table):return ""
    end=table.find(b"\0",offset)
    return table[offset:end if end>=0 else len(table)].decode("utf-8","replace")[:512]


def _apk(data:bytes)->dict[str,Any]:
    result={"format":"APK","manifest_present":False,"manifest_xml":"unsupported_binary_xml","native_libraries":[],"dex_files":[],"entries":[]}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos=z.infolist()[:5000]; result["entries_count"]=len(z.infolist())
            for info in infos:
                name=info.filename
                if name=="AndroidManifest.xml":
                    result["manifest_present"]=True
                    if info.file_size<=2*1024*1024:
                        raw=z.read(info)
                        if raw.lstrip().startswith(b"<"):result["manifest_xml"]=raw.decode("utf-8","replace")[:200000]
                elif name.startswith("lib/") and name.endswith(".so"):result["native_libraries"].append(name)
                elif re.fullmatch(r"classes\d*\.dex",name):result["dex_files"].append(name)
                if len(result["entries"])<300:result["entries"].append(name)
    except (zipfile.BadZipFile,RuntimeError,OSError):result["format"]="malformed APK candidate"
    return result


def _unity_metadata(data:bytes,name:str)->dict[str,Any]|None:
    if len(data)>=8 and data[:4] in (b"\xaf\x1b\xb1\xfa",b"\xfa\xb1\x1b\xaf"):
        version=int.from_bytes(data[4:8],"little")
        return {"format":"Unity IL2CPP global-metadata candidate","metadata_version":version,"size":len(data),"name":name,"parsing":"header-only; method/field tables and Unity assets are not decoded"}
    return None
