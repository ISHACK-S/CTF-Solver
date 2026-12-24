"""Auditable, no-install inventory of local CTF analysis utilities."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from .registry import discover_engine


VERSION_OPERATIONS = {
    "objdump": "objdump.version", "readelf": "readelf.version", "strings": "strings.version",
    "bash": "bash.version",
    "exiftool": "exiftool.version", "tshark": "tshark.version", "capinfos": "capinfos.version", "7zip": "7zip.version",
    "jadx": "jadx.version", "apktool": "apktool.version", "ghidra": "ghidra.version",
    "yara": "yara.version", "z3": "z3.version", "openssl": "openssl.version", "nmap": "nmap.version",
}
SPECIALIST_INTEGRATIONS = {
    "objdump": ["reverse_engineering.disassemble"],
    "readelf": ["reverse_engineering.native_tools"],
    "strings": ["reverse_engineering.native_tools"],
    "bash": ["reverse_engineering.bash_recon"],
    "tshark": ["forensics.file"], "capinfos": ["forensics.file"], "exiftool": ["forensics.file"], "7zip": ["forensics.file"], "jadx": [], "apktool": [], "ghidra": [], "yara": [],
    "z3": ["crypto.z3.status", "crypto.z3.solve_xor_crib"],
    "openssl": [], "nmap": [],
}
MCP_INTEGRATIONS = {"nmap": ["nmap_scan"], "objdump": ["disassemble_ctf_artifact"],
                    "readelf": ["analyze_binary_with_native_tools"], "strings": ["analyze_binary_with_native_tools"],
                    "bash": ["run_bash_static_recon"],
                    "tshark": ["analyze_forensic_artifact"], "capinfos": ["analyze_forensic_artifact"],
                    "exiftool": ["analyze_forensic_artifact"], "7zip": ["analyze_forensic_artifact"],
                    "z3": ["get_crypto_capabilities", "solve_crypto_xor_crib"]}


def audit_toolchain() -> dict[str, Any]:
    """Discover tools, query versions and run bounded benign binutils smoke checks."""
    engine = discover_engine()
    executions: dict[str, dict[str, Any]] = {}
    for tool, operation in VERSION_OPERATIONS.items():
        if operation in engine.operations:
            result = engine.run(operation, {})
            executions[operation] = _compact(result)

    functional: dict[str, dict[str, Any]] = {}
    if os.name == "nt":
        with tempfile.TemporaryDirectory(prefix="ctf-tool-audit-") as temp:
            root = Path(temp)
            elf = root / "harmless_fixture.elf"
            elf.write_bytes(_minimal_elf() + b"\nSYNTHETIC_TOOLCHAIN_MARKER_15\n")
            marker = root / "strings_fixture.txt"
            marker.write_text("SYNTHETIC_TOOLCHAIN_MARKER_15\n", encoding="ascii")
            for tool, operation, artifact in (
                ("readelf", "readelf.inspect", elf),
                ("strings", "strings.extract", marker),
                ("objdump", "objdump.disassemble", elf),
                ("bash", "bash.static_recon", elf),
            ):
                capability = engine.capabilities.get(tool)
                if not capability or not capability.supported:
                    functional[tool] = {"status": "unsupported", "reason": capability.reason if capability else "not registered"}
                    continue
                result = engine.run(operation, {"path": str(artifact)}, workspace_root=root)
                output = str(result.get("stdout", ""))
                verified = bool(result.get("success"))
                if tool == "readelf":
                    verified = verified and "ELF Header" in output
                elif tool == "strings":
                    verified = verified and "SYNTHETIC_TOOLCHAIN_MARKER_15" in output
                elif tool == "objdump":
                    verified = verified and "file format" in output.lower()
                elif tool == "bash":
                    verified = (verified and "[readelf]" in output and "[strings]" in output
                                and "SYNTHETIC_TOOLCHAIN_MARKER_15" in output)
                functional[tool] = {"status": "passed" if verified else result.get("status", "failed"),
                                    "test": operation, "evidence_excerpt": output[:500] if verified else "",
                                    "return_code": result.get("return_code")}
            _write_synthetic_pcap(root / "capture.pcap")
            with (root / "metadata.png").open("wb") as image:
                image.write(_minimal_png())
            import zipfile
            with zipfile.ZipFile(root / "archive.zip", "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("synthetic-tool-audit.txt", "fixture only")
            for tool, operation, artifact, marker in (
                ("tshark", "tshark.capture.fields", root / "capture.pcap", None),
                ("exiftool", "exiftool.inspect", root / "metadata.png", None),
                ("7zip", "7zip.list", root / "archive.zip", "synthetic-tool-audit.txt"),
                ("7zip", "7zip.test", root / "archive.zip", None),
                ("capinfos", "capinfos.summary", root / "capture.pcap", None),
            ):
                capability = engine.capabilities.get(tool)
                if not capability or not capability.supported:
                    functional.setdefault(tool, {"status": "unsupported", "reason": capability.reason if capability else "not registered", "tests": []})
                    continue
                result = engine.run(operation, {"path": str(artifact)}, workspace_root=root)
                output = str(result.get("stdout", ""))
                verified = bool(result.get("success")) and (marker is None or marker in output)
                if verified and tool == "tshark":
                    from .analysis.forensics_tools import parse_tshark_fields
                    verified = "packet_count" in parse_tshark_fields(output)
                elif verified and tool == "exiftool":
                    from .analysis.forensics_tools import parse_exiftool_json
                    verified = parse_exiftool_json(output)[0] is not None
                elif verified and tool == "7zip" and operation == "7zip.list":
                    from .analysis.forensics_tools import parse_7zip_listing
                    verified = any(item["path"] == marker for item in parse_7zip_listing(output))
                elif verified and tool == "7zip" and operation == "7zip.test":
                    verified = "Everything is Ok" in output
                elif verified and tool == "capinfos":
                    from .analysis.forensics_tools import parse_capinfos
                    verified = bool(parse_capinfos(output))
                row = functional.setdefault(tool, {"status": "passed", "tests": []})
                row["tests"].append({"test": operation, "status": "passed" if verified else result.get("status", "failed"),
                                     "evidence_excerpt": output[:500] if verified else "",
                                     "return_code": result.get("return_code")})
                if not verified:
                    row["status"] = "failed"
                elif row["status"] != "failed":
                    row["status"] = "passed"
    else:
        functional = {tool: {"status": "not_tested", "reason": "Windows supervisor smoke test is host-specific"}
                      for tool in ("readelf", "strings", "objdump")}

    rows = {}
    for name, capability in engine.capabilities.items():
        version_op = VERSION_OPERATIONS.get(name)
        version_result = executions.get(version_op, {}) if version_op else {}
        tool_functional = functional.get(name, {})
        rows[name] = {
            "registered": bool(capability.operations),
            "executable_discovered": bool(capability.executable),
            "executable": capability.executable,
            "supported_on_host": capability.supported,
            "reason": capability.reason,
            "registered_operations": list(capability.operations),
            "version_operation": version_op if version_op in engine.operations else None,
            "version_status": version_result.get("status", "not_queried"),
            "version_excerpt": version_result.get("stdout", "")[:300],
            "functional_test_status": tool_functional.get("status", "not_tested"),
            "functional_test": tool_functional.get("test"),
            "functional_tests": tool_functional.get("tests", ([{"test": tool_functional.get("test"), "status": tool_functional.get("status")}] if tool_functional.get("test") else [])),
            "specialist_integrations": SPECIALIST_INTEGRATIONS.get(name, []),
            "mcp_integrations": MCP_INTEGRATIONS.get(name, []),
            "integrated": bool(SPECIALIST_INTEGRATIONS.get(name)),
        }

    python_modules = {"z3-solver": importlib.util.find_spec("z3") is not None}
    return {"schema_version": 1, "generated_unix": int(time.time()), "platform": __import__("platform").platform(),
            "python": __import__("sys").version, "windows_supervisor": engine.supervisor.capabilities,
            "python_modules": python_modules, "tools": rows,
            "notes": ["Executable discovery does not imply that a capability is functional.",
                      "Functional smoke tests ran only for tools listed with a test above; other binaries are not presumed functional.",
                      "All executable probes in this report used the Phase 14 supervisor.",
                      "No network scans or challenge programs were run."]}


def write_toolchain_report(directory: str | Path) -> tuple[Path, Path, dict[str, Any]]:
    report = audit_toolchain()
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    stem = f"Toolchain-{time.strftime('%Y%m%d-%H%M%S')}"
    json_path, markdown_path = root / f"{stem}.json", root / f"{stem}.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    lines = ["# Windows CTF toolchain audit", "", f"Generated: {report['generated_unix']}", "",
             "Executable presence and version output are separate from functional smoke-test evidence.", "",
             "| Tool | Registered | Found | Version queried | Smoke test | Specialist integration | MCP integration |", "|---|---:|---:|---|---|---|---|"]
    for name, item in sorted(report["tools"].items()):
        lines.append(f"| {name} | {item['registered']} | {item['executable_discovered']} | {item['version_status']} | {item['functional_test_status']} | {', '.join(item['specialist_integrations']) or 'None'} | {', '.join(item['mcp_integrations']) or 'None'} |")
    lines += ["", "## Limits", ""] + [f"- {note}" for note in report["notes"]]
    markdown_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, markdown_path, report


def _compact(result: dict[str, Any]) -> dict[str, Any]:
    return {"status": result.get("status", "unknown"), "success": result.get("success", False),
            "stdout": str(result.get("stdout", ""))[:4096], "stderr": str(result.get("stderr", ""))[:1000],
            "return_code": result.get("return_code")}


def _minimal_elf() -> bytes:
    data = bytearray(64)
    data[:16] = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    data[16:18] = (2).to_bytes(2, "little")
    data[18:20] = (62).to_bytes(2, "little")
    data[20:24] = (1).to_bytes(4, "little")
    data[52:54] = (64).to_bytes(2, "little")
    data[54:56] = (56).to_bytes(2, "little")
    data[58:60] = (64).to_bytes(2, "little")
    return bytes(data)


def _write_synthetic_pcap(path: Path) -> None:
    path.write_bytes(bytes.fromhex("d4c3b2a1") + (2).to_bytes(2, "little") + (4).to_bytes(2, "little") +
                     bytes(8) + (65535).to_bytes(4, "little") + (1).to_bytes(4, "little"))


def _minimal_png() -> bytes:
    import struct
    import zlib
    def chunk(kind: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", 1, 1, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + chunk(b"IEND", b"")
