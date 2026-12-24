"""Registered external-tool execution with staged artifacts and OS supervision."""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence
import threading

from .analysis.active_web import ScopeError, TargetScope
from .supervisor import ProcessSupervisor, SupervisorLimits


EXECUTION_CLASSIFICATIONS = {"internal", "external-tool", "untrusted"}
NETWORK_REQUIREMENTS = {"offline", "target-scoped"}


@dataclass(frozen=True)
class ToolCapability:
    name: str
    executable: str | None
    supported: bool
    operations: tuple[str, ...]
    reason: str = ""


@dataclass(frozen=True)
class Operation:
    name: str
    tool: str
    build_arguments: Callable[[Mapping[str, object]], Sequence[str]]
    timeout_seconds: int = 120
    validate: Callable[[Mapping[str, object]], None] | None = None
    classification: str = "external-tool"
    input_parameter: str | None = None
    argument_policy: str = "registered argument builder"
    memory_limit_bytes: int = 512 * 1024 * 1024
    process_limit: int = 8
    output_limit_bytes: int = 1_000_000
    output_file_limit: int = 64
    output_disk_limit_bytes: int = 64 * 1024 * 1024
    workspace_required: bool = True
    network_requirement: str = "offline"
    requires_network_isolation: bool = False
    requires_filesystem_sandbox: bool = False
    hard_limits_required: bool = True
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.name or not self.tool or not callable(self.build_arguments):
            raise ValueError("operation name, tool, and argument builder are required")
        if self.classification not in EXECUTION_CLASSIFICATIONS:
            raise ValueError("invalid operation execution classification")
        if self.network_requirement not in NETWORK_REQUIREMENTS:
            raise ValueError("network requirement must be offline or target-scoped")
        if self.timeout_seconds <= 0 or self.memory_limit_bytes <= 0 or self.process_limit < 1:
            raise ValueError("operation timeout, memory, and process limits must be positive")
        if self.output_limit_bytes < 0 or self.output_file_limit < 0 or self.output_disk_limit_bytes < 0:
            raise ValueError("operation output limits cannot be negative")
        if self.classification == "untrusted" and self.enabled:
            raise ValueError("untrusted operations must be disabled by default")
        if self.classification == "internal" and self.enabled:
            raise ValueError("internal operations are dispatched in-process, not by the process engine")
        if self.argument_policy != "registered argument builder":
            raise ValueError("custom/free-form argument policies are not accepted")


class ExecutionEngine:
    """Runs only registered utilities; untrusted challenge code is always blocked."""

    def __init__(self, capabilities: Mapping[str, ToolCapability], operations: Mapping[str, Operation],
                 supervisor: ProcessSupervisor | None = None):
        self.capabilities = dict(capabilities)
        self.operations = dict(operations)
        self.supervisor = supervisor or ProcessSupervisor()

    def run(self, operation_name: str, parameters: Mapping[str, object], *,
            workspace_root: str | Path | None = None,
            authorization_scope: TargetScope | None = None,
            cancellation_event: threading.Event | None = None,
            timeout_seconds: float | None = None,
            output_limit_bytes: int | None = None) -> dict[str, object]:
        operation = self.operations.get(operation_name)
        if operation is None:
            return {"success": False, "status": "unsupported", "error": f"Unknown operation: {operation_name}"}
        if operation.classification == "untrusted":
            return {"success": False, "status": "blocked_untrusted", "operation": operation_name,
                    "error": "Challenge-provided executables, scripts, and checkers are disabled"}
        if operation.classification != "external-tool":
            return {"success": False, "status": "invalid_operation", "error": "Only external-tool operations may use the process supervisor"}
        safe_parameters = dict(parameters)
        if operation.name == "nmap.scan":
            if not isinstance(authorization_scope, TargetScope):
                return {"success": False, "status": "scope_blocked",
                        "error": "Nmap execution requires an authenticated session with an explicit target scope"}
            try:
                targets, ports = authorization_scope.authorize_nmap_target(
                    parameters.get("target"), parameters.get("ports", ""),
                    parameters.get("scan_type", "-sV"))
            except ScopeError as error:
                return {"success": False, "status": "scope_blocked", "error": str(error)}
            safe_parameters["ports"] = ports
            safe_parameters["_authorized_targets"] = targets
        capability = self.capabilities.get(operation.tool)
        if capability is None or not capability.supported or not capability.executable:
            reason = capability.reason if capability else "Tool is not registered"
            return {"success": False, "status": "unsupported", "tool": operation.tool, "error": reason}
        requirements = self._requirements_status(operation)
        if requirements:
            return {"success": False, "status": "isolation_unsupported", "tool": operation.tool,
                    "error": requirements, "supervisor_capabilities": self.supervisor.capabilities}
        if "working_directory" in parameters or "cwd" in parameters or "env" in parameters:
            return {"success": False, "status": "invalid_request", "error": "Caller-supplied cwd and environment are not accepted"}

        executable_path = Path(capability.executable)
        try:
            executable_path = executable_path.resolve(strict=True)
            if not executable_path.is_file() or not executable_path.is_absolute():
                raise ValueError("registered executable must be an existing absolute file path")
            if os.name == "nt" and executable_path.suffix.lower() in {".bat", ".cmd"}:
                raise ValueError("batch scripts are unsupported because they require a command interpreter")
            if operation.validate:
                operation.validate(safe_parameters)
        except (OSError, KeyError, TypeError, ValueError) as error:
            return {"success": False, "status": "invalid_request", "error": str(error)}

        try:
            with tempfile.TemporaryDirectory(prefix="ctf-op-", dir=self.supervisor.temp_root) as temporary:
                operation_root = Path(temporary).resolve(strict=True)
                input_dir = operation_root / "input"
                output_dir = operation_root / "output"
                work_dir = operation_root / "work"
                temp_dir = operation_root / "temp"
                for directory in (input_dir, output_dir, work_dir, temp_dir):
                    directory.mkdir()
                if operation.input_parameter:
                    if workspace_root is None:
                        return {"success": False, "status": "workspace_required", "error": "This operation requires an owning session workspace"}
                    staged = _stage_input(parameters.get(operation.input_parameter), Path(workspace_root), input_dir)
                    safe_parameters[operation.input_parameter] = str(staged)
                arguments = [os.fspath(argument) for argument in operation.build_arguments(safe_parameters)]
                if any("\x00" in argument for argument in arguments):
                    return {"success": False, "status": "invalid_request", "error": "NUL is not permitted in process arguments"}
                argv = [str(executable_path), *arguments]
                environment = _minimal_environment(executable_path, temp_dir, output_dir)
                limits = SupervisorLimits(
                    timeout_seconds=min(operation.timeout_seconds, timeout_seconds) if timeout_seconds is not None else operation.timeout_seconds,
                    memory_limit_bytes=operation.memory_limit_bytes,
                    process_limit=operation.process_limit,
                    output_limit_bytes=min(operation.output_limit_bytes, output_limit_bytes) if output_limit_bytes is not None else operation.output_limit_bytes,
                    output_file_limit=operation.output_file_limit,
                    output_disk_limit_bytes=operation.output_disk_limit_bytes,
                )
                result = self.supervisor.run(argv, executable=str(executable_path), cwd=work_dir,
                    environment=environment, limits=limits, cancellation_event=cancellation_event,
                    monitor_root=operation_root, excluded_roots=(input_dir,))
                tree_exceeded = _output_exceeded(operation_root, input_dir, operation.output_file_limit, operation.output_disk_limit_bytes)
                if tree_exceeded and result.get("success"):
                    return {"success": False, "status": "output_workspace_limit_exceeded", "tool": operation.tool,
                            "error": "Operation workspace exceeded its file or byte limit"}
                return {**result, "tool": operation.tool, "operation": operation.name,
                        "classification": operation.classification,
                        "resource_limits": {"timeout_seconds": limits.timeout_seconds,
                            "memory_limit_bytes": limits.memory_limit_bytes, "process_limit": limits.process_limit,
                            "output_limit_bytes": limits.output_limit_bytes,
                            "output_file_limit": limits.output_file_limit,
                            "output_disk_limit_bytes": limits.output_disk_limit_bytes},
                        "enforcement": {"job_objects": self.supervisor.capabilities["job_objects"],
                            "hard_timeout": self.supervisor.capabilities["hard_timeout"],
                            "memory_limit": self.supervisor.capabilities["memory_limit"],
                            "process_count_limit": self.supervisor.capabilities["process_count_limit"],
                            "filesystem_sandbox": False, "network_isolation": False,
                            "network_requirement": operation.network_requirement}}
        except (OSError, ValueError, TypeError) as error:
            return {"success": False, "status": "workspace_error", "tool": operation.tool, "error": str(error)}

    def _requirements_status(self, operation: Operation) -> str | None:
        caps = self.supervisor.capabilities
        if operation.hard_limits_required and not (caps["hard_timeout"] and caps["process_tree_termination"] and caps["memory_limit"] and caps["process_count_limit"]):
            return "Required hard process limits are unavailable; the operation was not started"
        if operation.requires_network_isolation and not caps["network_isolation"]:
            return "Required network isolation is unavailable on this service configuration"
        if operation.requires_filesystem_sandbox and not caps["filesystem_sandbox"]:
            return "Required OS filesystem sandbox is unavailable on this service configuration"
        return None


def _stage_input(value: object, workspace_root: Path, input_directory: Path) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError("input artifact path is required")
    root = workspace_root.resolve(strict=True)
    original = Path(value)
    if not original.is_absolute():
        original = root / original
    lexical = original
    cursor = lexical
    while cursor != root and root in cursor.parents:
        if cursor.is_symlink() or _is_reparse(cursor):
            raise ValueError("symbolic links and reparse points are not accepted as artifacts")
        cursor = cursor.parent
    source = lexical.resolve(strict=True)
    if source == root or root not in source.parents or not source.is_file():
        raise ValueError("artifact path must be an existing regular file inside its session workspace")
    staged = input_directory / source.name
    shutil.copyfile(source, staged)
    staged.chmod(stat.S_IREAD)
    return staged.resolve(strict=True)


def _is_reparse(path: Path) -> bool:
    try:
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return True
    return bool(attributes & 0x400)


def _minimal_environment(executable: Path, temp_directory: Path, output_directory: Path) -> dict[str, str]:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    system32 = str(Path(system_root) / "System32")
    allowed_path = os.pathsep.join(dict.fromkeys((str(executable.parent), system32)))
    env = {"PATH": allowed_path, "SYSTEMROOT": system_root, "WINDIR": system_root,
           "TEMP": str(temp_directory), "TMP": str(temp_directory), "CTF_OUTPUT_DIR": str(output_directory),
           "PYTHONNOUSERSITE": "1", "PYTHONIOENCODING": "utf-8"}
    if os.name == "nt":
        env["PATHEXT"] = ".COM;.EXE;.BAT;.CMD"
    return env


def _output_exceeded(root: Path, excluded: Path, max_files: int, max_bytes: int) -> bool:
    count = total = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = [name for name in dirs if (base / name).resolve() != excluded.resolve()]
        for name in dirs + files:
            entry = base / name
            if entry.is_symlink() or _is_reparse(entry):
                return True
        for name in files:
            entry = base / name
            if excluded.resolve() in entry.resolve().parents:
                continue
            count += 1
            try: total += entry.stat().st_size
            except OSError: return True
            if count > max_files or total > max_bytes:
                return True
    return False
