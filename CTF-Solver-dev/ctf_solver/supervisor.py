"""Windows Job Object process supervision for approved external utilities.

This limits process lifetime, process count, per-process memory and captured
output. It is not an AppContainer, filesystem sandbox, or network firewall.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence


@dataclass(frozen=True)
class SupervisorLimits:
    timeout_seconds: float = 120
    memory_limit_bytes: int = 512 * 1024 * 1024
    process_limit: int = 8
    output_limit_bytes: int = 1_000_000
    output_file_limit: int = 64
    output_disk_limit_bytes: int = 64 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.timeout_seconds <= 0 or self.memory_limit_bytes <= 0 or self.process_limit < 1:
            raise ValueError("process limits must be positive")
        if self.output_limit_bytes < 0 or self.output_file_limit < 0 or self.output_disk_limit_bytes < 0:
            raise ValueError("output limits cannot be negative")


class ProcessSupervisor:
    """Launch explicit argv processes and enforce limits where the OS supports it."""

    def __init__(self, temp_root: str | Path | None = None):
        default = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "CTF-Solver" / "operations"
        self.temp_root = Path(temp_root or default).resolve()
        self.temp_root.mkdir(parents=True, exist_ok=True)
        self.capabilities = {
            "platform": "windows" if os.name == "nt" else os.name,
            "job_objects": os.name == "nt",
            "hard_timeout": os.name == "nt",
            "process_tree_termination": os.name == "nt",
            "memory_limit": os.name == "nt",
            "process_count_limit": os.name == "nt",
            "network_isolation": False,
            "filesystem_sandbox": False,
        }

    def run(self, argv: Sequence[str], *, executable: str, cwd: Path,
            environment: Mapping[str, str], limits: SupervisorLimits,
            cancellation_event: threading.Event | None = None,
            monitor_root: Path | None = None,
            excluded_roots: Sequence[Path] = ()) -> dict[str, object]:
        if os.name != "nt":
            return {"success": False, "status": "isolation_unsupported",
                    "error": "Windows Job Objects are required; no cooperative fallback is reported as equivalent"}
        if cancellation_event and cancellation_event.is_set():
            return {"success": False, "status": "cancelled", "stdout": "", "stderr": "", "duration_seconds": 0.0}

        try:
            job = _WindowsJob(limits)
        except OSError as error:
            return {"success": False, "status": "isolation_unavailable", "error": str(error)}

        creationflags = 0x00000004 | 0x00000200 | 0x08000000  # CREATE_SUSPENDED | NEW_PROCESS_GROUP | NO_WINDOW
        process: subprocess.Popen[bytes] | None = None
        stdout = bytearray(); stderr = bytearray()
        output_lock = threading.Lock()
        output_exceeded = threading.Event()
        readers: list[threading.Thread] = []
        start = time.monotonic()
        stop_reason: str | None = None
        workspace_limit = threading.Event()
        try:
            process = subprocess.Popen(
                list(argv), executable=executable, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
                close_fds=True, cwd=str(cwd), env=dict(environment),
                creationflags=creationflags,
            )
            try:
                job.assign_and_resume(process)
            except OSError as error:
                process.kill(); process.wait(timeout=3)
                return {"success": False, "status": "isolation_unavailable", "error": str(error),
                        "duration_seconds": round(time.monotonic() - start, 4)}

            def reader(pipe, destination: bytearray) -> None:
                try:
                    while True:
                        chunk = pipe.read1(8192) if hasattr(pipe, "read1") else pipe.read(8192)
                        if not chunk:
                            break
                        with output_lock:
                            remaining = max(0, limits.output_limit_bytes - len(stdout) - len(stderr))
                            if remaining:
                                destination.extend(chunk[:remaining])
                            if len(chunk) > remaining:
                                output_exceeded.set()
                finally:
                    pipe.close()

            assert process.stdout is not None and process.stderr is not None
            readers = [
                threading.Thread(target=reader, args=(process.stdout, stdout), daemon=True, name="ctf-stdout-reader"),
                threading.Thread(target=reader, args=(process.stderr, stderr), daemon=True, name="ctf-stderr-reader"),
            ]
            for thread in readers: thread.start()
            last_scan = 0.0
            while process.poll() is None:
                if cancellation_event and cancellation_event.is_set():
                    stop_reason = "cancelled"; break
                if output_exceeded.is_set():
                    stop_reason = "output_limit_exceeded"; break
                now = time.monotonic()
                if now - start >= limits.timeout_seconds:
                    stop_reason = "timeout"; break
                if monitor_root is not None and now - last_scan >= .1:
                    if _output_tree_exceeded(monitor_root, limits.output_file_limit, limits.output_disk_limit_bytes, excluded_roots):
                        stop_reason = "output_workspace_limit_exceeded"; break
                    last_scan = now
                time.sleep(.02)

            if stop_reason:
                job.terminate()
            return_code = process.wait(timeout=max(3, min(10, limits.timeout_seconds)))
            # A utility that exits while leaving helpers behind does not get to
            # orphan them. Kill any remaining members before releasing the job.
            descendants_terminated = job.active_processes() > 0
            if descendants_terminated:
                job.terminate()
            for thread in readers: thread.join(timeout=2)
            duration = round(time.monotonic() - start, 4)
            # A short-lived process may exit before the monitor loop observes
            # the reader thread's overflow signal. Treat that race as a limit hit.
            if not stop_reason and output_exceeded.is_set():
                stop_reason = "output_limit_exceeded"
            if stop_reason:
                return {"success": False, "status": stop_reason, "return_code": return_code,
                        "stdout": _decode(stdout), "stderr": _decode(stderr),
                        "output_truncated": output_exceeded.is_set(), "duration_seconds": duration,
                        "resource_limits_enforced": True, "descendants_terminated": True}
            stderr_text = _decode(stderr)
            quota_markers = ("not enough quota", "memory limit", "resource limit", "commitment limit")
            resource_limited = return_code != 0 and any(marker in stderr_text.lower() for marker in quota_markers)
            status = "completed" if return_code == 0 else ("resource_limit_exceeded" if resource_limited else "failed")
            return {"success": return_code == 0, "status": status,
                    "return_code": return_code, "stdout": _decode(stdout), "stderr": _decode(stderr),
                    "output_truncated": output_exceeded.is_set(), "duration_seconds": duration,
                    "resource_limits_enforced": True, "descendants_terminated": descendants_terminated}
        except OSError as error:
            if process and process.poll() is None:
                job.terminate()
                process.wait(timeout=3)
            return {"success": False, "status": "launch_error", "error": str(error),
                    "duration_seconds": round(time.monotonic() - start, 4)}
        except subprocess.TimeoutExpired:
            job.terminate()
            if process:
                process.kill()
                process.wait()
            return {"success": False, "status": "process_cleanup_timeout", "stdout": _decode(stdout),
                    "stderr": _decode(stderr), "duration_seconds": round(time.monotonic() - start, 4)}
        finally:
            for thread in readers:
                if thread.is_alive(): thread.join(timeout=1)
            job.close()


def _decode(value: bytes | bytearray) -> str:
    return bytes(value).decode("utf-8", errors="replace")


def _output_tree_exceeded(root: Path, max_files: int, max_bytes: int, excluded_roots: Sequence[Path] = ()) -> bool:
    count = total = 0
    try:
        for directory, dirs, files in os.walk(root, followlinks=False):
            base = Path(directory)
            for name in list(dirs):
                item = base / name
                if any(item.resolve() == excluded.resolve() for excluded in excluded_roots):
                    dirs.remove(name)
                    continue
                if item.is_symlink() or _is_reparse(item):
                    return True
            for name in files:
                item = base / name
                if any(excluded.resolve() in item.resolve().parents for excluded in excluded_roots):
                    continue
                if item.is_symlink() or _is_reparse(item):
                    return True
                count += 1; total += item.stat().st_size
                if count > max_files or total > max_bytes:
                    return True
    except OSError:
        return True
    return False


def _is_reparse(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return True
    return bool(attributes & 0x400)


class _WindowsJob:
    """Small ctypes wrapper; creation/assignment failure is a hard error."""
    def __init__(self, limits: SupervisorLimits):
        if os.name != "nt":
            raise OSError("Windows Job Objects are unavailable")
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        self.kernel.CreateJobObjectW.restype = ctypes.c_void_p
        self.kernel.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
        self.kernel.SetInformationJobObject.restype = ctypes.c_int
        self.kernel.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.kernel.AssignProcessToJobObject.restype = ctypes.c_int
        self.kernel.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        self.kernel.TerminateJobObject.restype = ctypes.c_int
        self.kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        self.kernel.CloseHandle.restype = ctypes.c_int
        self.kernel.QueryInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        self.kernel.QueryInformationJobObject.restype = ctypes.c_int
        self.kernel.CreateToolhelp32Snapshot.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
        self.kernel.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        self.kernel.Thread32First.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.kernel.Thread32First.restype = ctypes.c_int
        self.kernel.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.kernel.Thread32Next.restype = ctypes.c_int
        self.kernel.OpenThread.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        self.kernel.OpenThread.restype = ctypes.c_void_p
        self.kernel.ResumeThread.argtypes = [ctypes.c_void_p]
        self.kernel.ResumeThread.restype = ctypes.c_ulong
        self.handle = self.kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise _winerror("CreateJobObjectW")
        self.limits = limits
        info = _ExtendedLimitInformation()
        info.BasicLimitInformation.PerProcessUserTimeLimit = int(limits.timeout_seconds * 10_000_000)
        info.BasicLimitInformation.LimitFlags = 0x0002 | 0x0008 | 0x0100 | 0x2000
        info.BasicLimitInformation.ActiveProcessLimit = limits.process_limit
        info.ProcessMemoryLimit = limits.memory_limit_bytes
        size = ctypes.sizeof(info)
        if not self.kernel.SetInformationJobObject(self.handle, 9, ctypes.byref(info), size):
            error = _winerror("SetInformationJobObject")
            self.close()
            raise error

    def assign_and_resume(self, process: subprocess.Popen[bytes]) -> None:
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise _winerror("AssignProcessToJobObject")
        thread = _find_primary_thread(self.kernel, process.pid)
        if not thread:
            raise _winerror("OpenThread(primary)")
        try:
            if self.kernel.ResumeThread(thread) == 0xFFFFFFFF:
                raise _winerror("ResumeThread")
        finally:
            self.kernel.CloseHandle(thread)

    def terminate(self) -> None:
        if self.handle:
            self.kernel.TerminateJobObject(self.handle, 0xC000013A)

    def active_processes(self) -> int:
        if not self.handle: return 0
        info = _BasicAccountingInformation()
        returned = self.kernel.QueryInformationJobObject(self.handle, 1, ctypes.byref(info), ctypes.sizeof(info), None)
        return int(info.ActiveProcesses) if returned else 0

    def close(self) -> None:
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", ctypes.c_ulong), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_ulong),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_ulong), ("SchedulingClass", ctypes.c_ulong)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BasicLimitInformation), ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class _BasicAccountingInformation(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_longlong), ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong), ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", ctypes.c_ulong), ("TotalProcesses", ctypes.c_ulong),
                ("ActiveProcesses", ctypes.c_ulong), ("TotalTerminatedProcesses", ctypes.c_ulong)]


class _ThreadEntry32(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_ulong), ("cntUsage", ctypes.c_ulong), ("th32ThreadID", ctypes.c_ulong),
                ("th32OwnerProcessID", ctypes.c_ulong), ("tpBasePri", ctypes.c_long),
                ("tpDeltaPri", ctypes.c_long), ("dwFlags", ctypes.c_ulong)]


def _find_primary_thread(kernel, process_id: int):
    snapshot = kernel.CreateToolhelp32Snapshot(0x00000004, 0)
    if snapshot == ctypes.c_void_p(-1).value:
        raise _winerror("CreateToolhelp32Snapshot")
    entry = _ThreadEntry32(); entry.dwSize = ctypes.sizeof(entry)
    try:
        ok = kernel.Thread32First(snapshot, ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID == process_id:
                thread = kernel.OpenThread(0x0002 | 0x0040, False, entry.th32ThreadID)
                if thread: return thread
            ok = kernel.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return None


def _winerror(api: str) -> OSError:
    return OSError(ctypes.get_last_error(), f"{api} failed: {ctypes.FormatError(ctypes.get_last_error()).strip()}")
