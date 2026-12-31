"""Bounded session and artifact storage rooted in the Windows user profile."""

from __future__ import annotations

import base64
import copy
from contextlib import contextmanager
import hmac
import os
import shutil
import tempfile
import threading
import time
import uuid
import json
from pathlib import Path


_MISSING = object()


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
        self._condition = threading.Condition(self._lock)
        self._active_operations: dict[str, int] = {}
        self._deleting: set[str] = set()
        self._thread_operations = threading.local()
        self._recover_sessions()

    def create(self, owner: str) -> dict[str, str]:
        if not owner or len(owner) > 128:
            raise ValueError("owner must be 1 to 128 characters")
        with self._lock:
            session_id = str(uuid.uuid4())
            workspace = (self.root / session_id).resolve()
            workspace.mkdir()
            try:
                self._sessions[session_id] = {
                    "owner": owner, "workspace": workspace, "created": time.time(), "context": {}
                }
                self._persist_locked(session_id)
            except BaseException:
                self._sessions.pop(session_id, None)
                shutil.rmtree(workspace, ignore_errors=True)
                raise
            return {"session_id": session_id}

    def list_for_owner(self, owner: str) -> list[dict[str, object]]:
        now = time.time()
        with self._lock:
            result = []
            for session_id, record in list(self._sessions.items()):
                if now - float(record["created"]) > self.expiry_seconds:
                    if self._active_operations.get(session_id):
                        continue
                    self._delete_locked(session_id)
                elif record["owner"] == owner:
                    result.append({"session_id": session_id, "created_at": float(record["created"])})
            return result

    def active_session_ids(self, owner: str) -> set[str]:
        """Return unexpired owner sessions and expired sessions with active operations."""
        now = time.time()
        with self._lock:
            return {
                session_id
                for session_id, record in self._sessions.items()
                if record["owner"] == owner
                and (
                    now - float(record["created"]) <= self.expiry_seconds
                    or self._active_operations.get(session_id, 0) > 0
                    or session_id in self._deleting
                )
            }

    def active_operation_session_ids(self) -> set[str]:
        with self._lock:
            return {
                session_id
                for session_id, count in self._active_operations.items()
                if count > 0
            }

    def get(self, session_id: str, owner: str) -> dict[str, object] | None:
        with self._lock:
            record = self._get_locked(session_id, owner)
            return self._snapshot(record) if record else None

    @contextmanager
    def operation(self, session_id: str, owner: str):
        """Keep a session alive while a service operation uses its workspace."""
        with self._condition:
            record = self._get_locked(session_id, owner)
            if not record:
                raise KeyError("session not found")
            self._active_operations[session_id] = self._active_operations.get(session_id, 0) + 1
            thread_sessions = getattr(self._thread_operations, "sessions", {})
            thread_sessions[session_id] = thread_sessions.get(session_id, 0) + 1
            self._thread_operations.sessions = thread_sessions
            snapshot = self._snapshot(record)
        try:
            yield snapshot
        finally:
            with self._condition:
                thread_sessions = self._thread_operations.sessions
                thread_sessions[session_id] -= 1
                if thread_sessions[session_id] == 0:
                    del thread_sessions[session_id]
                active = self._active_operations[session_id] - 1
                if active:
                    self._active_operations[session_id] = active
                else:
                    del self._active_operations[session_id]
                    record = self._sessions.get(session_id)
                    if (record and session_id not in self._deleting
                            and time.time() - float(record["created"]) > self.expiry_seconds):
                        self._delete_locked(session_id)
                self._condition.notify_all()

    def workspace_for(self, session_id: str, owner: str) -> Path:
        with self._lock:
            record = self._get_locked(session_id, owner)
            if not record:
                raise KeyError("session not found")
            return Path(record["workspace"])

    def save(self, session_id: str, owner: str, filename: str, encoded_content: str) -> dict[str, object]:
        try:
            content = base64.b64decode(encoded_content, validate=True)
        except (ValueError, TypeError) as error:
            raise ValueError("content must be valid base64") from error
        if len(content) > self.max_upload_bytes:
            raise OverflowError("individual upload size limit exceeded")
        with self._lock:
            record = self._get_locked(session_id, owner)
            if not record:
                raise KeyError("session not found")
            workspace = Path(record["workspace"])
            path = self._safe_path(workspace, filename)
            current_size = self._directory_size(workspace)
            replaced_size = path.stat().st_size if path.is_file() else 0
            if current_size - replaced_size + len(content) > self.quota_bytes:
                raise ValueError("session storage quota exceeded")
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(prefix=".upload-", dir=path.parent, delete=False) as staged:
                    temporary = Path(staged.name)
                    staged.write(content)
                    staged.flush()
                os.replace(temporary, path)
                temporary = None
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            return {"filename": filename, "size": len(content)}

    def load(self, session_id: str, owner: str, filename: str) -> dict[str, object]:
        with self._lock:
            record = self._get_locked(session_id, owner)
            if not record:
                raise KeyError("session not found")
            path = self._safe_path(Path(record["workspace"]), filename)
            content = path.read_bytes()
            return {"filename": filename, "size": len(content), "content": base64.b64encode(content).decode("ascii")}

    def delete(self, session_id: str, owner: str) -> bool:
        with self._condition:
            record = self._sessions.get(session_id)
            if not record or record["owner"] != owner:
                return False
            self._deleting.add(session_id)
            self._condition.notify_all()
            try:
                while self._active_operations.get(session_id, 0):
                    self._condition.wait()
                record = self._sessions.get(session_id)
                if not record or record["owner"] != owner:
                    return False
                self._delete_locked(session_id)
                return True
            finally:
                self._deleting.discard(session_id)
                self._condition.notify_all()

    def list_artifacts(self, session_id: str, owner: str) -> list[dict[str, object]]:
        with self._lock:
            record = self._get_locked(session_id, owner)
            if not record:
                raise KeyError("session not found")
            workspace = Path(record["workspace"])
            return [{"filename": item.relative_to(workspace).as_posix(), "size": item.stat().st_size}
                    for item in workspace.rglob("*") if item.is_file() and not item.is_symlink() and item.name != ".session.json"]

    def delete_artifact(self, session_id: str, owner: str, filename: str) -> bool:
        with self._lock:
            record = self._get_locked(session_id, owner)
            if not record:
                raise KeyError("session not found")
            path = self._safe_path(Path(record["workspace"]), filename)
            if not path.is_file():
                return False
            path.unlink()
            return True

    def update_context(self, session_id: str, owner: str, key: str, value: object) -> bool:
        with self._lock:
            record = self._get_locked(session_id, owner)
            if not record:
                return False
            if not isinstance(key, str) or not key or len(key) > 128:
                raise ValueError("key must be 1 to 128 characters")
            previous = record["context"].get(key, _MISSING)
            record["context"][key] = copy.deepcopy(value)
            try:
                self._persist_locked(session_id)
            except BaseException:
                if previous is _MISSING:
                    record["context"].pop(key, None)
                else:
                    record["context"][key] = previous
                raise
            return True

    def cleanup_expired(self) -> int:
        now = time.time()
        with self._condition:
            expired = [sid for sid, item in self._sessions.items()
                       if now - float(item["created"]) > self.expiry_seconds
                       and not self._active_operations.get(sid)]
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
        metadata_path = Path(record["workspace"]) / ".session.json"
        temporary = metadata_path.with_name(f".session-{uuid.uuid4().hex}.tmp")
        try:
            temporary.write_text(json.dumps(metadata), encoding="utf-8")
            os.replace(temporary, metadata_path)
        finally:
            temporary.unlink(missing_ok=True)

    def _get_locked(self, session_id: str, owner: str) -> dict[str, object] | None:
        record = self._sessions.get(session_id)
        if not record or record["owner"] != owner:
            return None
        if session_id in self._deleting and not self._thread_has_operation(session_id):
            return None
        if (time.time() - float(record["created"]) > self.expiry_seconds
                and not self._thread_has_operation(session_id)):
            if self._active_operations.get(session_id):
                return None
            self._delete_locked(session_id)
            return None
        return record

    def _thread_has_operation(self, session_id: str) -> bool:
        return bool(getattr(self._thread_operations, "sessions", {}).get(session_id))

    @staticmethod
    def _snapshot(record: dict[str, object]) -> dict[str, object]:
        return {**record, "context": copy.deepcopy(record["context"])}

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
