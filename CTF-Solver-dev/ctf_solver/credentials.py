"""Windows DPAPI-protected local service credential storage."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from pathlib import Path


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def protect_secret(secret: bytes) -> bytes:
    if os.name != "nt":
        raise OSError("DPAPI credential protection is available only on Windows")
    source, source_buffer = _blob(secret)
    output = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(source), "CTF Solver service token", None, None, None, 0x1, ctypes.byref(output)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(output.pbData)


def unprotect_secret(protected: bytes) -> bytes:
    if os.name != "nt":
        raise OSError("DPAPI credential protection is available only on Windows")
    source, source_buffer = _blob(protected)
    output = DATA_BLOB()
    description = wintypes.LPWSTR()
    if not ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(source), ctypes.byref(description), None, None, None, 0, ctypes.byref(output)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(output.pbData)
        if description:
            ctypes.windll.kernel32.LocalFree(description)


def _blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buffer = ctypes.create_string_buffer(data)
    return DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte))), buffer


def load_or_create_token(path: str | Path) -> str:
    token_path = Path(path)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        protected = token_path.read_bytes()
        if protected.startswith(b"DPAPI1"):
            return unprotect_secret(protected[6:]).decode("ascii")
        # Migrate the previous plaintext token format immediately.
        if len(protected) >= 40:
            old_token = protected.decode("ascii").strip()
            save_token(token_path, old_token)
            return old_token
    except (OSError, UnicodeDecodeError):
        pass
    import secrets
    token = secrets.token_urlsafe(48)
    save_token(token_path, token)
    return token


def save_token(path: str | Path, token: str) -> None:
    token_path = Path(path)
    payload = b"DPAPI1" + protect_secret(token.encode("ascii"))
    temporary = token_path.with_suffix(token_path.suffix + ".new")
    temporary.write_bytes(payload)
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    os.replace(temporary, token_path)
