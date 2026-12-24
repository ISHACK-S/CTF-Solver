"""Discover Windows tools and publish only explicitly supported operations."""

from __future__ import annotations

import shutil
import os
import re
import ipaddress
from pathlib import Path
from typing import Mapping

from .execution import ExecutionEngine, Operation, ToolCapability


def discover_engine(path: str | None = None) -> ExecutionEngine:
    """Build a conservative Windows capability registry from PATH."""
    tool_names = {
        "nmap": ("nmap",),
        "ncat": ("ncat", "ncat.exe"),
        "radare2": ("radare2", "r2"),
        "ropgadget": ("ROPgadget", "ropgadget"),
        "exiftool": ("exiftool", "exiftool.exe"),
        "tshark": ("tshark", "tshark.exe"),
        "capinfos": ("capinfos", "capinfos.exe"),
        "z3": ("z3", "z3.exe"),
        "jadx": ("jadx", "jadx.bat", "jadx.exe"),
        "apktool": ("apktool", "apktool.bat"),
        "binwalk": ("binwalk", "binwalk.exe"),
        "foremost": ("foremost", "foremost.exe"),
        "sage": ("sage", "sage.exe"),
        "strace": ("strace",),
        "ltrace": ("ltrace",),
        "gobuster": ("gobuster", "gobuster.exe"),
        "dirb": ("dirb",),
        "nikto": ("nikto", "nikto.pl"),
        "sqlmap": ("sqlmap", "sqlmap.py"),
        "metasploit": ("msfconsole", "msfconsole.bat"),
        "hydra": ("hydra", "hydra.exe"),
        "john": ("john", "john.exe"),
        "wpscan": ("wpscan",),
        "enum4linux": ("enum4linux",),
        "checksec": ("checksec", "checksec.exe"),
        "objdump": ("objdump", "objdump.exe"),
        "readelf": ("readelf", "readelf.exe"),
        "strings": ("strings", "strings.exe"),
        "7zip": ("7z", "7z.exe", "7zz", "7zz.exe"),
        "ghidra": ("analyzeHeadless", "analyzeHeadless.bat", "ghidraRun", "ghidraRun.bat"),
        "hashcat": ("hashcat", "hashcat.exe"),
        "rsactftool": ("RsaCtfTool", "RsaCtfTool.exe"),
        "openssl": ("openssl", "openssl.exe"),
        "volatility3": ("vol", "vol.exe"),
        "steghide": ("steghide",),
        "tesseract": ("tesseract", "tesseract.exe"),
        "yara": ("yara", "yara.exe"),
    }
    capabilities: dict[str, ToolCapability] = {}
    for name, candidates in tool_names.items():
        executable = next((shutil.which(candidate, path=path) for candidate in candidates if shutil.which(candidate, path=path)), None)
        linux_only = name in {"strace", "ltrace", "dirb", "enum4linux", "steghide", "foremost", "sage"}
        batch_wrapper = executable is not None and Path(executable).suffix.lower() in {".bat", ".cmd"} and _is_windows()
        supported = executable is not None and not (linux_only and _is_windows()) and not batch_wrapper
        reason = "" if supported else ("Linux-only operation is not enabled in the Windows engine" if linux_only and _is_windows() else "Batch wrappers are disabled because they require a command interpreter" if batch_wrapper else "Executable not found on PATH")
        capabilities[name] = ToolCapability(name, executable, supported, (), reason)
    bash_executable = _find_bash(path)
    capabilities["bash"] = ToolCapability(
        "bash", bash_executable, bool(bash_executable), (),
        "" if bash_executable else "Compatible Git Bash or MSYS2 Bash executable not found",
    )

    operations: dict[str, Operation] = {
        "nmap.scan": Operation("nmap.scan", "nmap", _nmap_arguments, timeout_seconds=120, validate=_validate_nmap,
            memory_limit_bytes=1024 * 1024 * 1024, process_limit=16, output_limit_bytes=2 * 1024 * 1024,
            network_requirement="target-scoped"),
        "exiftool.inspect": Operation("exiftool.inspect", "exiftool", _exiftool_arguments,
            timeout_seconds=30, validate=lambda p: _validate_path(p["path"]), input_parameter="path", output_limit_bytes=2 * 1024 * 1024),
        "tshark.version": Operation("tshark.version", "tshark", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=65536),
        "tshark.capture.fields": Operation("tshark.capture.fields", "tshark", _tshark_field_arguments,
            timeout_seconds=90, validate=lambda p: _validate_path(p["path"]), input_parameter="path", output_limit_bytes=4 * 1024 * 1024),
        "tshark.tcp.follow": Operation("tshark.tcp.follow", "tshark", _tshark_follow_arguments,
            timeout_seconds=45, validate=_validate_tshark_stream, input_parameter="path", output_limit_bytes=1024 * 1024),
        "capinfos.version": Operation("capinfos.version", "capinfos", lambda _p: ["-v"], timeout_seconds=10, output_limit_bytes=8192),
        "capinfos.summary": Operation("capinfos.summary", "capinfos", _capinfos_arguments,
            timeout_seconds=30, validate=lambda p: _validate_path(p["path"]), input_parameter="path", output_limit_bytes=65536),
        "z3.version": Operation("z3.version", "z3", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=65536),
        "jadx.version": Operation("jadx.version", "jadx", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=65536),
        "apktool.version": Operation("apktool.version", "apktool", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=65536),
        "radare2.version": Operation("radare2.version", "radare2", lambda _p: ["-v"], timeout_seconds=10, output_limit_bytes=65536),
        "ropgadget.version": Operation("ropgadget.version", "ropgadget", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=65536),
        "objdump.version": Operation("objdump.version", "objdump", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=65536),
        "objdump.disassemble": Operation("objdump.disassemble", "objdump", _objdump_arguments,
            timeout_seconds=20, validate=lambda p: _validate_path(p["path"]), input_parameter="path",
            output_limit_bytes=256 * 1024, output_disk_limit_bytes=4 * 1024 * 1024),
        "bash.version": Operation("bash.version", "bash", lambda _p: ["--version"],
            timeout_seconds=10, output_limit_bytes=8192),
        "bash.static_recon": Operation("bash.static_recon", "bash",
            lambda p: _bash_static_recon_arguments(p, capabilities),
            timeout_seconds=30, validate=lambda p: _validate_path(p["path"]),
            input_parameter="path", output_limit_bytes=512 * 1024, process_limit=4),
        "readelf.inspect": Operation("readelf.inspect", "readelf", _readelf_arguments,
            timeout_seconds=20, validate=lambda p: _validate_path(p["path"]), input_parameter="path",
            output_limit_bytes=512 * 1024),
        "strings.extract": Operation("strings.extract", "strings", _strings_arguments,
            timeout_seconds=15, validate=lambda p: _validate_path(p["path"]), input_parameter="path",
            output_limit_bytes=256 * 1024),
        "openssl.version": Operation("openssl.version", "openssl", lambda _p: ["version"], timeout_seconds=10, output_limit_bytes=4096),
        "nmap.version": Operation("nmap.version", "nmap", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=8192),
        "ncat.version": Operation("ncat.version", "ncat", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=8192),
        "readelf.version": Operation("readelf.version", "readelf", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=4096),
        "strings.version": Operation("strings.version", "strings", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=4096),
        "exiftool.version": Operation("exiftool.version", "exiftool", lambda _p: ["-ver"], timeout_seconds=10, output_limit_bytes=4096),
        "7zip.version": Operation("7zip.version", "7zip", lambda _p: ["-h"], timeout_seconds=10, output_limit_bytes=4096),
        "ghidra.version": Operation("ghidra.version", "ghidra", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=4096),
        "yara.version": Operation("yara.version", "yara", lambda _p: ["--version"], timeout_seconds=10, output_limit_bytes=4096),
        "7zip.list": Operation("7zip.list", "7zip", _7zip_list_arguments,
            timeout_seconds=20, validate=lambda p: _validate_path(p["path"]), input_parameter="path",
            output_limit_bytes=256 * 1024),
        "7zip.test": Operation("7zip.test", "7zip", _7zip_test_arguments,
            timeout_seconds=60, validate=lambda p: _validate_path(p["path"]), input_parameter="path",
            output_limit_bytes=256 * 1024, memory_limit_bytes=1024 * 1024 * 1024, process_limit=4),
    }
    for tool, operation_names in _operations_by_tool(operations).items():
        current = capabilities[tool]
        capabilities[tool] = ToolCapability(current.name, current.executable, current.supported, operation_names, current.reason)
    return ExecutionEngine(capabilities, operations)


def _nmap_arguments(parameters: Mapping[str, object]) -> list[str]:
    targets = parameters.get("_authorized_targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Nmap targets must be authorized before command construction")
    ipv6 = ipaddress.ip_address(str(targets[0])).version == 6
    scan_type = parameters.get("scan_type", "-sV")
    if not isinstance(scan_type, str) or scan_type not in {"-sV", "-sT", "-sU", "-sS", "-sn"}:
        raise ValueError("unsupported scan_type")
    args = (["-6"] if ipv6 else []) + ["-Pn", "-n", scan_type]
    ports = str(parameters.get("ports", ""))
    if ports:
        args.extend(["-p", ports])
    args.extend(str(target) for target in targets)
    return args


def _objdump_arguments(parameters: Mapping[str, object]) -> list[str]:
    path = _validate_path(parameters["path"])
    return ["-d", "-s", "-w",
            "--start-address=0", "--stop-address=65536", str(path)]


def _readelf_arguments(parameters: Mapping[str, object]) -> list[str]:
    return ["-h", "-S", "-s", "-r", "-d", str(_validate_path(parameters["path"]))]


def _strings_arguments(parameters: Mapping[str, object]) -> list[str]:
    return ["-a", "-n", "4", "-t", "x", str(_validate_path(parameters["path"]))]


def _bash_static_recon_arguments(parameters: Mapping[str, object],
                                 capabilities: Mapping[str, ToolCapability]) -> list[str]:
    path = _validate_path(parameters["path"])
    readelf = capabilities.get("readelf")
    strings = capabilities.get("strings")
    if not readelf or not readelf.supported or not readelf.executable:
        raise ValueError("the Bash static workflow requires a discovered GNU readelf")
    if not strings or not strings.supported or not strings.executable:
        raise ValueError("the Bash static workflow requires discovered GNU strings")
    script = (
        "printf '%s\\n' '[readelf]'; "
        "\"$1\" -h -S -s -r -d -- \"$3\"; readelf_status=$?; "
        "printf '%s\\n' '[strings]'; "
        "\"$2\" -a -n 4 -t x -- \"$3\"; strings_status=$?; "
        "[ \"$readelf_status\" -eq 0 ] && [ \"$strings_status\" -eq 0 ]"
    )
    return ["--noprofile", "--norc", "-c", script, "ctf-static-recon",
            _msys_path(readelf.executable), _msys_path(strings.executable), _msys_path(path)]


def _msys_path(value: str | Path) -> str:
    windows_path = Path(value).resolve(strict=True).as_posix()
    if len(windows_path) >= 3 and windows_path[1:3] == ":/":
        return f"/{windows_path[0].lower()}{windows_path[2:]}"
    return windows_path


def _7zip_list_arguments(parameters: Mapping[str, object]) -> list[str]:
    return ["l", "-slt", str(_validate_path(parameters["path"]))]


def _7zip_test_arguments(parameters: Mapping[str, object]) -> list[str]:
    return ["t", str(_validate_path(parameters["path"]))]


def _exiftool_arguments(parameters: Mapping[str, object]) -> list[str]:
    return ["-json", "-G", "-a", "-u", "-s", "-n", str(_validate_path(parameters["path"]))]


_TSHARK_FIELDS = (
    "frame.number", "frame.time_epoch", "frame.protocols", "eth.src", "eth.dst",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
    "tcp.stream", "tcp.seq_raw", "tcp.len", "tcp.analysis.flags", "tcp.analysis.lost_segment",
    "tcp.analysis.retransmission", "tcp.analysis.out_of_order", "tcp.analysis.duplicate_ack",
    "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.reset", "udp.srcport", "udp.dstport",
    "dns.qry.name", "dns.flags.response", "dns.a", "dns.aaaa", "http.request.method",
    "http.host", "http.request.uri", "http.response.code", "http.authorization", "http.cookie",
    "tls.handshake.extensions_server_name",
    "usb.device_address", "usb.endpoint_address", "usb.transfer_type", "usb.capdata", "usbhid.data", "usbhid.report_id",
)


def _tshark_field_arguments(parameters: Mapping[str, object]) -> list[str]:
    path = _validate_path(parameters["path"])
    return ["-r", str(path), "-n", "-T", "fields", "-E", "header=y", "-E", "separator=|",
            "-E", "quote=d", "-E", "occurrence=a", "-E", "aggregator=,",
            *[arg for field in _TSHARK_FIELDS for arg in ("-e", field)]]


def _tshark_follow_arguments(parameters: Mapping[str, object]) -> list[str]:
    path = _validate_path(parameters["path"])
    stream_id = parameters["stream_id"]
    if type(stream_id) is not int or not 0 <= stream_id <= 100000:
        raise ValueError("stream_id must be an integer between 0 and 100000")
    return ["-r", str(path), "-n", "-q", "-z", f"follow,tcp,ascii,{stream_id}"]


def _validate_tshark_stream(parameters: Mapping[str, object]) -> None:
    _validate_path(parameters["path"])
    stream_id = parameters.get("stream_id")
    if type(stream_id) is not int or not 0 <= stream_id <= 100000:
        raise ValueError("stream_id must be an integer between 0 and 100000")


def _capinfos_arguments(parameters: Mapping[str, object]) -> list[str]:
    return ["-m", "-c", "-a", "-e", "-u", "-x", str(_validate_path(parameters["path"]))]


def _validate_nmap(parameters: Mapping[str, object]) -> None:
    target = parameters.get("target")
    if not isinstance(target, str) or not target or len(target) > 253 or any(char.isspace() for char in target) or target.startswith("-"):
        raise ValueError("target must be a hostname or IP without whitespace or option prefixes")
    ports = parameters.get("ports", "")
    if not isinstance(ports, str) or len(ports) > 1024 or (ports and not re.fullmatch(r"[0-9,-]+", ports)):
        raise ValueError("ports may contain only digits, commas, and hyphens")


def _validate_path(value: object) -> Path:
    path = Path(str(value)).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError("path must refer to an existing file")
    return path


def _operations_by_tool(operations: Mapping[str, Operation]) -> dict[str, tuple[str, ...]]:
    result: dict[str, list[str]] = {}
    for name, operation in operations.items():
        result.setdefault(operation.tool, []).append(name)
    return {tool: tuple(names) for tool, names in result.items()}


def _is_windows() -> bool:
    import os
    return os.name == "nt"


def _find_bash(path: str | None) -> str | None:
    import os

    candidates = []
    from_path = shutil.which("bash", path=path)
    if from_path:
        candidates.append(Path(from_path))
    if _is_windows():
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidates.extend((
            Path(program_files) / "Git" / "bin" / "bash.exe",
            Path(program_files) / "Git" / "usr" / "bin" / "bash.exe",
            Path(os.environ.get("SystemDrive", "C:") + r"\msys64\usr\bin\bash.exe"),
            Path(os.environ.get("SystemDrive", "C:") + r"\tools\msys64\usr\bin\bash.exe"),
        ))
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_file():
            continue
        if _is_windows() and resolved.parent.name.casefold() == "system32":
            continue
        return str(resolved)
    return None
