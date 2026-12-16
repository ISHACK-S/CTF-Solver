"""Bounded session and artifact storage rooted in the Windows user profile."""

from __future__ import annotations

import base64
import hmac
import os
import shutil
import tempfile
import threading
import time
import uuid
import json
from pathlib import Path


class SessionStore:
    def __init__(self, root: str | Path | None = None, quota_bytes: int = 512 * 1024 * 1024, expiry_seconds: int = 24 * 3600, max_upload_bytes: int = 32 * 1024 * 1024):
        base = Path(root) if root else Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "CTF-Solver" / "sessions"
        self.root = base.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.quota_bytes = quota_bytes
        self.expiry_seconds = expiry_seconds
        self.max_upload_bytes = max_upload_bytes
        self._sessions: dict[str, dict[str, object]] = {}
        self._lock = threading.RLock()
        self._recover_sessions()

    def create(self, owner: str) -> dict[str, str]:
        if not owner or len(owner) > 128:
            raise ValueError("owner must be 1 to 128 characters")
        session_id = str(uuid.uuid4())
        workspace = (self.root / session_id).resolve()
        workspace.mkdir()
        with self._lock:
            self._sessions[session_id] = {"owner": owner, "workspace": workspace, "created": time.time(), "context": {}}
            self._persist_locked(session_id)
        return {"session_id": session_id}

    def list_for_owner(self, owner: str) -> list[dict[str, object]]:
        with self._lock:
            ids = list(self._sessions)
        result = []
        for session_id in ids:
            record = self.get(session_id, owner)
            if record:
                result.append({"session_id": session_id, "created_at": float(record["created"])})
        return result

    def get(self, session_id: str, owner: str) -> dict[str, object] | None:
        with self._lock:
            record = self._sessions.get(session_id)
            if not record or record["owner"] != owner:
                return None
            if time.time() - float(record["created"]) > self.expiry_seconds:
                self._delete_locked(session_id)
                return None
            return record

    def workspace_for(self, session_id: str, owner: str) -> Path:
        record = self.get(session_id, owner)
        if not record:
            raise KeyError("session not found")
        return Path(record["workspace"])

    def save(self, session_id: str, owner: str, filename: str, encoded_content: str) -> dict[str, object]:
        record = self.get(session_id, owner)
        if not record:
            raise KeyError("session not found")
        try:
            content = base64.b64decode(encoded_content, validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError("content must be valid base64") from error
        if len(content) > self.max_upload_bytes:
            raise OverflowError("individual upload size limit exceeded")
        workspace = Path(record["workspace"])
        path = self._safe_path(workspace, filename)
        if len(content) > self.quota_bytes or self._directory_size(workspace) + len(content) > self.quota_bytes:
            raise ValueError("session storage quota exceeded")
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".uploading")
        temporary.write_bytes(content)
        temporary.replace(path)
        with self._lock:
            self._persist_locked(session_id)
        return {"filename": filename, "size": len(content)}

    def load(self, session_id: str, owner: str, filename: str) -> dict[str, object]:
        record = self.get(session_id, owner)
        if not record:
            raise KeyError("session not found")
        path = self._safe_path(Path(record["workspace"]), filename)
        content = path.read_bytes()
        return {"filename": filename, "size": len(content), "content": base64.b64encode(content).decode("ascii")}

    def delete(self, session_id: str, owner: str) -> bool:
        with self._lock:
            record = self._sessions.get(session_id)
            if not record or record["owner"] != owner:
                return False
            self._delete_locked(session_id)
            return True

    def list_artifacts(self, session_id: str, owner: str) -> list[dict[str, object]]:
        record = self.get(session_id, owner)
        if not record:
            raise KeyError("session not found")
        workspace = Path(record["workspace"])
        return [{"filename": item.relative_to(workspace).as_posix(), "size": item.stat().st_size}
                for item in workspace.rglob("*") if item.is_file() and not item.is_symlink() and item.name != ".session.json"]

    def delete_artifact(self, session_id: str, owner: str, filename: str) -> bool:
        record = self.get(session_id, owner)
        if not record:
            raise KeyError("session not found")
        path = self._safe_path(Path(record["workspace"]), filename)
        if not path.is_file():
            return False
        path.unlink()
        return True

    def update_context(self, session_id: str, owner: str, key: str, value: object) -> bool:
        record = self.get(session_id, owner)
        if not record:
            return False
        if not isinstance(key, str) or not key or len(key) > 128:
            raise ValueError("key must be 1 to 128 characters")
        record["context"][key] = value
        with self._lock:
            self._persist_locked(session_id)
        return True

    def cleanup_expired(self) -> int:
        now = time.time()
        with self._lock:
            expired = [sid for sid, item in self._sessions.items() if now - float(item["created"]) > self.expiry_seconds]
            for sid in expired:
                self._delete_locked(sid)
            return len(expired)

    def _delete_locked(self, session_id: str) -> None:
        record = self._sessions.pop(session_id, None)
        if record:
            shutil.rmtree(record["workspace"], ignore_errors=True)

    def _persist_locked(self, session_id: str) -> None:
        record = self._sessions[session_id]
        metadata = {"owner": record["owner"], "created": record["created"], "context": record["context"]}
        (Path(record["workspace"]) / ".session.json").write_text(json.dumps(metadata), encoding="utf-8")

    def _recover_sessions(self) -> None:
        now = time.time()
        with self._lock:
            for workspace in self.root.iterdir():
                if not workspace.is_dir():
                    continue
                try:
                    session_id = str(uuid.UUID(workspace.name))
                    metadata = json.loads((workspace / ".session.json").read_text(encoding="utf-8"))
                    created = float(metadata["created"])
                    owner = metadata["owner"]
                    if not isinstance(owner, str) or now - created > self.expiry_seconds:
                        shutil.rmtree(workspace, ignore_errors=True)
                        continue
                    self._sessions[session_id] = {"owner": owner, "workspace": workspace.resolve(), "created": created, "context": metadata.get("context", {})}
                except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
                    # Remove only UUID-named directories under this managed root.
                    try:
                        uuid.UUID(workspace.name)
                    except ValueError:
                        continue
                    shutil.rmtree(workspace, ignore_errors=True)
                    continue

    @staticmethod
    def _safe_path(workspace: Path, filename: str) -> Path:
        if not isinstance(filename, str) or not filename or Path(filename).is_absolute():
            raise ValueError("filename must be a relative path")
        # Reject Windows drive, UNC, device paths and both slash conventions.
        normalized = filename.replace("\\", "/")
        if normalized.startswith("/") or ":" in normalized or any(part in {"", ".", ".."} for part in normalized.split("/")):
            raise ValueError("filename must be a normalized relative path")
        candidate = (workspace / Path(*normalized.split("/"))).resolve()
        if os.path.commonpath((str(workspace.resolve()).casefold(), str(candidate).casefold())) != str(workspace.resolve()).casefold():
            raise ValueError("path escapes session workspace")
        parent = candidate.parent
        while parent != workspace and parent != parent.parent:
            if parent.is_symlink():
                raise ValueError("symbolic links are not allowed in artifact paths")
            parent = parent.parent
        return candidate

    @staticmethod
    def _directory_size(directory: Path) -> int:
        return sum(path.stat().st_size for path in directory.rglob("*") if path.is_file())
        if len(content) > self.max_upload_bytes:
            raise OverflowError("individual upload size limit exceeded")
