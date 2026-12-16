"""Non-executing challenge checker discovery and approval lifecycle."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_CHECKER_NAME = re.compile(r"(?i)(?:^|[_.-])(check|checker|verify|validator)(?:[_.-]|$)")
MAX_CHECKER_INSPECTION_BYTES = 1024 * 1024


@dataclass
class CheckerRecord:
    relative_path: str
    sha256: str
    status: str = "discovered"
    discovered: bool = True
    inspected: bool = False
    approved_for_execution: bool = False
    executed_in_approved_isolation: bool = False
    result_verified: bool = False
    reason: str = "Challenge-provided code is untrusted and is never run during discovery."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def discover_checkers(workspace: Path, relative_files: list[str]) -> list[dict[str, Any]]:
    found = []
    root = workspace.resolve(strict=True)
    for relative in relative_files:
        path = (root / Path(*relative.replace("\\", "/").split("/"))).resolve(strict=True)
        if root not in path.parents or not path.is_file():
            continue
        if _CHECKER_NAME.search(path.stem) and path.suffix.lower() in {".py", ".ps1", ".bat", ".cmd", ".exe", ".js"}:
            digest = _hash_file(path)
            found.append(CheckerRecord(relative, digest).to_dict())
    return found


def inspect_checker(workspace: Path, relative: str) -> dict[str, Any]:
    """Bounded text/metadata inspection only; never imports or executes a checker."""
    path = _contained_file(workspace, relative)
    if path.stat().st_size > MAX_CHECKER_INSPECTION_BYTES:
        return {"success": False, "status": "unsupported", "error": "Checker source exceeds the static inspection size limit"}
    data = path.read_bytes()
    record = CheckerRecord(relative, hashlib.sha256(data).hexdigest(), status="inspected", inspected=True,
        reason="Static bytes/hash inspection completed; checker code was not executed or approved.")
    return {"success": True, **record.to_dict(), "size": len(data),
            "text_like": b"\x00" not in data, "line_count": data.count(b"\n") + 1}


def approve_checker_for_execution(record: dict[str, Any], capabilities: dict[str, Any]) -> dict[str, Any]:
    """Current policy intentionally blocks approval until a real OS sandbox exists."""
    result = dict(record)
    can_run = bool(capabilities.get("untrusted_code_execution"))
    if not can_run:
        result.update(status="blocked", approved_for_execution=False, executed_in_approved_isolation=False,
                      result_verified=False,
                      reason="No approved Windows isolation boundary exists for untrusted challenge code.")
    else:
        result.update(status="approved_for_execution", approved_for_execution=True,
                      executed_in_approved_isolation=False, result_verified=False)
    return result


def _contained_file(workspace: Path, relative: str) -> Path:
    normalized = relative.replace("\\", "/")
    if not normalized or normalized.startswith("/") or ":" in normalized or any(p in {"", ".", ".."} for p in normalized.split("/")):
        raise ValueError("checker path must be normalized and relative")
    root = workspace.resolve(strict=True)
    lexical = root / Path(*normalized.split("/"))
    source = lexical.resolve(strict=True)
    if root not in source.parents or lexical.is_symlink() or not source.is_file():
        raise ValueError("checker must be a regular file inside the session workspace")
    return source


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
