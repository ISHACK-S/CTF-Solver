# Phase 15 — Specialist engines and native tools

## Scope delivered

This increment adds two MCP operations: `analyze_binary_with_native_tools` and `identify_and_verify_hash`. GNU `strings` and `readelf` are exposed as typed operations under `reverse_engineering.native_tools`; they run only through the Windows Phase 14 supervisor. The investigation planner adds this step only for ELF/PE-like artifacts when at least one corresponding executable is discovered. It records operation outcomes and retains output in structured findings with source name and artifact SHA-256. `objdump` remains available through the separate bounded disassembly operation.

Crypto now has bounded common-hash family classification and candidate verification. Digest length is explicitly ambiguous. Candidate verification means the supplied text hashes to the supplied digest; the challenge candidate remains unverified.

Forensics now identifies data appended after a JPEG EOI marker and reports ZIP encryption flags without attempting password cracking. TCP output was relabeled as best-effort sequence-ordered payload streams, with explicit gaps for sequence wrap, gap recovery and retransmission semantics.

## Toolchain audit

The machine-specific inventory, version probes, and harmless functional smoke tests are in [the generated JSON report](Reports/Toolchain-20261215-142827.json) and [Markdown summary](Reports/Toolchain-20261215-142827.md). The audit distinguishes registry entries, discovered executables, version probes, functionality tests, specialist integration, and MCP integration. Every external executable probe uses the Windows supervisor. No network scans were run.

Verified on this Windows host:

| Tool | Executable found | Version probe | Functional smoke test | Integration |
|---|---:|---|---|---|
| GNU `objdump` | Yes | Passed | Passed on a harmless synthetic ELF-shaped file | Reverse Engineering disassembly and MCP |
| GNU `readelf` | Yes | Passed | Passed on a harmless synthetic ELF fixture | Reverse Engineering native-tools operation and MCP |
| GNU `strings` | Yes | Passed | Extracted a synthetic marker from a fixture | Reverse Engineering native-tools operation and MCP |
| OpenSSL | Yes | Passed | No cryptanalysis integration test in this phase | None in the specialist engines |
| Nmap | Yes | Passed | No scan run; target activity was avoided | Existing typed `nmap_scan` MCP/service operation |

ExifTool, TShark, 7-Zip, JADX, apktool, Ghidra, YARA, the Z3 executable, radare2, and ROPgadget were not discovered on PATH. The standard-library Z3 module was also absent from the project virtual environment. Binwalk/foremost and other legacy names are recorded in the full report; registration does not assert availability. No tools or Python packages were installed in this increment.

## Existing engine capability boundaries

The baseline already contains bounded Python parsers for selected PNG/TIFF/JPEG, PCAP/PCAPNG and USBPcap HID material; static PE/ELF/APK inventory; basic Pwn indicators; offline Web source/JWT inspection; Misc signature/Unicode analysis; and Crypto encoding, classical cipher, XOR and selected RSA analysis. Those claims are covered by existing synthetic tests and are not equivalent to broad format support.

Unsupported or partial capabilities remain explicit: full vendor EXIF/MakerNote extraction; complete TCP stack/stream reconstruction; comprehensive HTTP/TLS or IPv6 parsing; Android binary XML, Java/native decompilation; full Unity IL2CPP parsing; ROP gadget discovery; QR/OCR/audio analysis; live web testing; and general challenge binary/checker execution. Missing tools remain unsupported; no fallback shell commands or Linux runtime were added.

## Regression provenance

The newly added marker, hash, and appended-JPEG tests are synthetic. The existing XOR Hero and other write-up-inspired tests remain source-transcribed/synthetic as identified in their fixture notes. No original L3m0n artifacts were available or tested in this phase, and no challenge solution was independently verified.

## Installation recommendation

Windows-native ExifTool and Wireshark/TShark would add the most immediate forensic coverage. 7-Zip is useful for archive inspection; JADX/apktool and Ghidra would be optional reverse-engineering adapters after their command-line interfaces are validated. The present audit did not install any of them. Before installation, confirm network/package-index access and choose a distribution source; keep each integration disabled until its version and fixture behavior are tested through the supervisor.
