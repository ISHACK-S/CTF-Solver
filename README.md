# CTF-Solver

**A Windows-first, local CTF investigation platform with an MCP interface.**

CTF-Solver accepts challenge artifacts, records provenance, and coordinates bounded specialist analysis. It is an experimental investigation assistant: results are evidence and hypotheses, not a promise of a solved challenge. Candidate flags remain unverified unless an independent checker or reproduction validates them.

The project targets Windows 11 and does not use Kali Linux, WSL2, or Docker as its foundation. The current native analysis path uses Python parsers and a loopback service. Optional executables are enabled only through typed operations and the process supervisor when present and supported.

## Contents

- [Overview and objectives](#overview-and-objectives)
- [Features and CTF categories](#features-and-ctf-categories)
- [Architecture](#architecture)
- [Autonomous investigations](#autonomous-investigations)
- [MCP integration](#mcp-integration)
- [Windows, browser, HTTP, and TCP](#windows-browser-http-and-tcp)
- [Artifact intake and analysis](#artifact-intake-and-analysis)
- [Security and authorization](#security-and-authorization)
- [Implementation status](#implementation-status)
- [Technology stack](#technology-stack)
- [Repository structure](#repository-structure)
- [Setup](#setup)
- [Run the service and connect an MCP client](#run-the-service-and-connect-an-mcp-client)
- [Example workflow](#example-workflow)
- [Tests](#tests)
- [Limitations and roadmap](#limitations-and-roadmap)
- [Contributing](#contributing)
- [License](#license)

## Overview and objectives

The project aims to make local CTF challenge investigation reproducible and evidence-led. Its objectives are to:

- Receive and safely inventory challenge archives.
- Keep challenge sessions and artifacts isolated.
- Coordinate useful analysis across Crypto, Forensics, Reverse Engineering, Pwn, Web, and Misc.
- Preserve the source file, method, and evidence behind every finding.
- Expose operations to AI clients through the Model Context Protocol (MCP).
- Run natively on Windows wherever practical, reporting unsupported tools honestly.

## Features and CTF categories

The six category engines are specialist MVPs with different coverage. Their presence does not mean every category is autonomous or production-ready.

| Category | Current focus | Important boundary |
| --- | --- | --- |
| Web | Offline HTML/JavaScript and response clues; scoped HTTP/TCP operations; browser-assisted local investigations | Active requests require explicit target authorization and scope. The investigator is bounded and not a general-purpose exploit agent. |
| Cryptography | Encodings, XOR and classical-cipher analysis, selected RSA weaknesses, bounded transform reasoning, optional Z3 operations | Heuristics can rank bad candidates; broad factoring and every cipher family are not implemented. |
| Forensics | File signatures, hashes, strings, selected image/document metadata and structures, archives, PCAP/PCAPNG, HTTP/DNS/FTP clues, USB HID | Native parsers are bounded MVPs, not replacements for the full Wireshark/ExifTool ecosystem. |
| Reverse Engineering | Static PE/ELF/APK clues, strings and symbols, architecture/section information, optional disassembly | No general decompiler or dynamic malware/binary execution. |
| Pwn | Static binary triage and selected protection indicators | Does not generate or execute exploits; mitigation coverage depends on the format and available parsers. |
| Misc | Text, encoding, signature, and selected structural clues | OCR, broad audio analysis, and many steganography decoders remain optional or unsupported. |

## Architecture

```mermaid
flowchart TD
    Agent[AI agent or MCP host] -->|stdio MCP| MCP[Typed MCP tools]
    MCP -->|authenticated loopback HTTP| Service[Windows local service]
    Service --> Sessions[Session and artifact store]
    Sessions --> Intake[Bounded archive intake]
    Intake --> Context[Challenge context and provenance]
    Context --> Planner[Investigation planner and budgets]
    Planner --> Crypto[Crypto specialist]
    Planner --> Forensics[Forensics specialist]
    Planner --> RE[Reverse Engineering specialist]
    Planner --> Pwn[Pwn specialist]
    Planner --> Web[Web specialist]
    Planner --> Misc[Misc specialist]
    Web --> Browser[Isolated browser and scoped HTTP/TCP]
    Forensics --> Handoff[Evidence-based specialist handoffs]
    Handoff --> Crypto
    Handoff --> RE
    Handoff --> Web
    Service --> Tools[Registered optional executable operations]
    Tools --> Supervisor[Windows process supervisor]
```

The local service owns authentication, sessions, artifact operations, and analysis dispatch. The MCP server is a typed client for that service. Parsers return structured findings; registered native tools run through explicit executable paths, argument arrays, and supervised process limits. The HTTP service binds only to loopback.

## Autonomous investigations

The `run_ctf_investigation` MCP tool starts from a session's challenge context and available evidence. Its planner ranks eligible operations, tracks hypotheses and execution history, respects operation budgets, and can pass selected evidence between specialists. It records completed actions, findings, rejected or unresolved hypotheses, and a report artifact.

This is bounded evidence-driven automation, not unrestricted shell access. It does not execute uploaded binaries, arbitrary challenge scripts, or challenge-provided checkers. A flag-shaped string is only a candidate. Where a synthetic fixture supplies an independent digest verifier, matching that digest confirms the fixture's expected value; it does not mean the original CTF challenge checker was run.

## MCP integration

The project uses the MCP Python SDK and exposes tool discovery and invocation through `src/my_server/mcp_server.py`. Local MCP hosts can launch it as a stdio child process. MCP-compatible hosts can use that transport; setup details depend on the host, so no particular third-party AI agent is assumed or certified.

Tool names include session and artifact operations, challenge intake, analysis and investigation, browser actions, and scoped HTTP/TCP calls. The historical Kali-oriented module/client naming has compatibility residue; it does not make Kali a runtime dependency. Unsupported operations return structured unsupported results rather than fabricated success.

## Windows, browser, HTTP, and TCP

- **Windows-first execution:** the Python service is native. Optional executables are discovered and invoked only through registered operations. Process supervision uses Windows Job Objects where available; it is not a full filesystem/network sandbox.
- **Browser:** the active Web implementation uses Playwright with isolated browser sessions and a Windows browser executable when available. Headless synthetic browser tests have previously passed. A headed desktop launch is a separate platform behavior and must be validated on the host before claiming it works.
- **HTTP:** requests are constrained by explicit target scope, bounded by request and response budgets, and recorded as evidence with provenance. Redaction is applied to sensitive values in ordinary evidence/log output.
- **TCP:** Python sockets are the primary scoped TCP backend. Ncat may be discovered as an executable, but it is not the interactive backend unless a persistent supervised integration is implemented and validated.
- **Optional tools:** Wireshark/TShark, ExifTool, GNU binutils, Nmap, and other tools are not implied by registration. Check current capabilities and per-operation results on the target machine.

## Artifact intake and analysis

Challenge ZIP intake retains the original archive and uses bounded extraction into a session workspace. Path containment, entry count, expanded size, individual file size, compression ratio, nesting, duplicate paths, and unsafe links are checked by intake code. The original is not rewritten. Parsers use signatures in addition to filenames, compute SHA-256 hashes, and preserve relative source names.

Forensics also inspects archive metadata and selected supported formats without automatically executing or opening embedded files. Some compressed formats are decompressed only under explicit byte and ratio limits for inspection. Archive listing/metadata analysis is distinct from safe recursive ZIP intake extraction. Cross-specialist handoffs carry evidence references and do not convert a parser clue into a verified answer.

## Security and authorization

- Bind the service to `127.0.0.1`; non-loopback binding is rejected.
- MCP-to-service requests use a locally generated bearer token. On Windows, the token is protected using the current user's DPAPI-backed storage. Never publish it.
- Caller-supplied user IDs are not authentication. Session identifiers alone do not grant access; ownership is checked for session and artifact operations.
- Artifact names are relative and contained within the owning session. Absolute paths and traversal are rejected.
- Active browser/HTTP/TCP operations require explicit authorization scope. Do not use them against targets without permission.
- External processes are selected from a typed registry, use explicit executable paths and argument arrays, and do not use `shell=True`. Challenge files are not automatically executed.
- Resource limits reduce exposure to malformed inputs but do not make every parser risk-free. This single-user local application is not a hardened multi-user or remote service.

## Implementation status

“Implemented” means a code path exists; “synthetically tested” means it passed the listed constructed regression. Neither implies coverage of every real challenge. Original CTF artifact validation is explicitly distinguished from synthetic fixtures.

| Area | Implemented | Tested evidence | Status and limits |
| --- | --- | --- | --- |
| Sessions, auth, and artifacts | UUID sessions, DPAPI token storage on Windows, authenticated HTTP/MCP operations, contained artifact paths and quotas | HTTP/MCP integration and security tests from earlier phases | Local single-user service; not a remote multi-user design. |
| Intake | ZIP intake with bounded safe extraction and reconnaissance | Synthetic archive/security tests | Intake accepts ZIP; other archive formats are analyzed as metadata or bounded streams, not universally extracted. |
| Crypto | Multiple bounded classical, XOR, encoding, and selected RSA analyses; cross-engine evidence handoff | Phase 19: six synthetic challenges passed through the actual MCP investigation path; all six candidates matched independently generated SHA-256 verifiers | Phase 19 baseline was 128 tests, zero failures. Digest comparison is not execution of an original challenge checker. |
| Forensics | PNG/JPEG/TIFF metadata paths, GIF/BMP/PDF structure, archive inventory, PCAP/PCAPNG protocol and HID clues, hashes, and bounded candidate extraction | Phase 20 includes six generated synthetic challenge cases sent through the MCP `run_ctf_investigation` path; targeted MCP acceptance test passed. Unit cases cover added parser edge cases. The complete Windows suite passed: 133 tests, zero failures. | TCP reconstruction remains best-effort and protocol support is partial. |
| Cross-specialist investigation | Evidence-driven queue, reports, Forensics-to-Crypto handoffs, paired HID comparison | Synthetic MCP regression cases include HTTP/base64 and metadata/XOR handoffs | The planner is bounded and rule/heuristic-assisted; not all six engines independently plan arbitrary investigations. |
| Web/browser | Scoped HTTP/TCP and Playwright browser operations, synthetic investigation support | Earlier local synthetic browser and MCP integration tests | Headed browser behavior, browser/event coverage, and browser support vary by host configuration. |
| Reverse Engineering, Pwn, Misc | Static MVP modules and typed optional tool routes | Synthetic unit tests and selected host-tool checks from previous phases | Not production-grade, no general decompiler or exploit execution, and several integrations remain unsupported. |
| Optional forensic executables | Typed TShark/ExifTool/7-Zip adapters exist | Must be discovered and smoke-tested on each host | In the observed environment probe, TShark and ExifTool were not found on PATH; corresponding external adapters were unavailable. Built-in parsers remain the fallback. |

The project does not claim that all six category engines are autonomous or production-ready. A registered MCP tool or detected executable is not proof that the whole specialist workflow functions.

## Technology stack

- Python 3.12 or later (the development virtual environment has used Python 3.14).
- `mcp[cli]` and `requests` as declared project runtime dependencies.
- Python standard library for core artifact and forensic parsing.
- `uv_build` as the declared build backend. The present build metadata configures the `my_server` module under `src`; `ctf_solver` is a repository-root package, so checkout commands set `PYTHONPATH` for both roots. Packaging both modules for a distributable install remains work.
- Playwright is an optional `browser` extra. A browser binary is separately managed and not installed by the base dependency list.
- Windows DPAPI and Job Objects for applicable local security/supervision features.

No WSL2, Docker, Kali, or Linux shell is required for the current native Python analysis workflow.

## Repository structure

The active development checkout is `CTF-Solver-dev`:

```text
CTF-Solver-dev/
├── ctf_solver/
│   ├── analysis/          # Specialist engines, planner, browser and network analysis
│   ├── registry.py        # Typed executable operations and capability detection
│   ├── service.py         # Loopback HTTP API and session/artifact routes
│   ├── sessions.py        # Session ownership, persistence and artifact storage
│   ├── intake.py          # Bounded challenge ZIP intake
│   └── supervisor.py      # Supervised external process execution
├── src/my_server/         # MCP server/client and tool registrations
├── tests/                 # Unit, security, synthetic and MCP integration tests
├── Reports/               # Historical host/tool audit reports, when present
├── pyproject.toml         # Runtime dependency and build metadata
├── WINDOWS_ARCHITECTURE.md
├── CONTRIBUTING.md
└── LICENSE
```

Phase reports and capability notes are maintained in the development checkout. Treat their dates and test counts as historical unless a report explicitly says it is current.

## Setup

Use Windows 11, Python 3.12+, and PowerShell. Git is useful for source control but is not needed to run an existing checkout. Package installation requires access to the configured Python package index. The project does not install system-wide tools as part of Python setup.

From a PowerShell window at the checkout root:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install "mcp[cli]>=1.13.0,<2.0.0" "requests>=2.32.0"
# Only if browser functionality is required:
.\.venv\Scripts\python.exe -m pip install "playwright>=1.50,<2"
$env:PYTHONPATH = "$PWD\src;$PWD"
```

These commands reflect `pyproject.toml` and the optional browser dependency. They do not install optional forensic/reverse-engineering executables or a browser runtime. Use the project-local virtual environment interpreter for commands; activation is optional.

## Run the service and connect an MCP client

Start the execution service from the development checkout:

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
.\.venv\Scripts\python.exe -m ctf_solver.service --host 127.0.0.1 --port 5000
```

The service must remain running while MCP tools are used. Its unauthenticated `/health` route is a health probe; session and analysis routes require the protected local bearer token. The service rejects non-loopback binding. `CTF_EXECUTION_SERVICE_URL` can select a different service URL, but keep it on loopback.

For an MCP host supporting stdio, configure a child process with the checkout's interpreter, working directory, and source paths. Example fragment (replace the placeholders):

```json
{
  "mcpServers": {
    "ctf-solver": {
      "command": "<checkout>\\.venv\\Scripts\\python.exe",
      "args": ["-m", "my_server.mcp_server", "--transport", "stdio"],
      "env": {
        "PYTHONPATH": "<checkout>\\src;<checkout>"
      }
    }
  }
}
```

The MCP server defaults to `http://127.0.0.1:5000`. Discover tools from the running server rather than assuming every historical registration is supported. The MCP server's internal class still uses a legacy Kali-oriented name in places; it acts as a compatibility client to the Windows service and does not execute Kali commands in the supported native path.

## Example workflow

1. Start the local service and connect an MCP host over stdio.
2. Create an analysis session and retain its returned session identifier.
3. Submit an authorized challenge ZIP using `intake_challenge_archive`.
4. Review the intake result, signatures, file hashes, and reconnaissance.
5. Run `run_ctf_investigation` or a focused specialist tool within the session.
6. Inspect the trace, evidence provenance, hypotheses, and report artifact.
7. Independently validate any candidate against the challenge's intended checker or solution method. Do not treat flag syntax alone as verification.
8. Delete the session when its artifacts are no longer needed.

For Phase 19, six synthetic cryptography challenges were submitted through the actual MCP investigation path and all six candidate outputs matched independently generated SHA-256 verifiers. These were synthetic regressions; no original challenge checker was executed. In Phase 20, six generated forensic cases were added to the MCP regression path, including two Forensics-to-Crypto evidence handoffs. Only the results actually reported by the test run should be considered validated.

## Tests

Run the complete Windows suite from the checkout root. The Phase 20 run on the current Windows development host completed 133 tests with zero failures; that result covers this checkout and host, not every supported platform or real challenge:

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m compileall -q ctf_solver src tests
git diff --check
```

The suite includes parser, archive-security, session, service, MCP, browser, and synthetic investigation tests. Synthetic fixtures establish behavior on those inputs only. Headed browser behavior should be checked on the actual desktop independently of headless tests.

## Limitations and roadmap

- Full PCAP TCP reconstruction across sequence wraparound, retransmissions, fragmented traffic, and complex reordering is not equivalent to Wireshark; current native parsing remains best-effort. TLS decryption and certificate/handshake analysis are not implemented in the native parser.
- Built-in EXIF extraction covers selected fields. ExifTool is an optional adapter and was not available in the observed host probe. The PDF parser performs bounded metadata/marker inspection, not full object parsing or embedded-object extraction.
- Forensic parsers cover selected structures; they are not a complete image/steganography suite. LSB payload decoding, QR decoding, OCR, and broad audio analysis are unsupported in the current checkout.
- ZIP intake provides bounded nested-ZIP extraction. TAR and compressed formats receive bounded metadata inspection; gzip-wrapped TAR is inspected only after capped decompression. General TAR/BZIP2/XZ recursive extraction is not implemented. Duplicate archive paths are reported; identical-content deduplication is not.
- Parser inputs and decompression have byte/entry/packet limits, but pure-Python parser loops do not have a hard preemptive per-parser wall-clock cancellation mechanism. Investigation-level budgets do not make that a CPU sandbox.
- Optional executables need local discovery and functional testing. A version result does not establish specialist integration.
- The planner is bounded and uses evidence scoring and available operation policies; broad open-ended reasoning and complete exploit workflows are out of scope.
- The current build metadata does not package the repository-root `ctf_solver` module as part of an installed distribution.
- Phase 20 full-suite status must be read from the latest test run; historical counts are not a substitute.

Roadmap priorities are to improve parser robustness and differential fixtures, expand verified specialist handoffs, unify package metadata, and add original challenge regressions when redistributable artifacts and independent checkers are available.

## Contributing

Read [`CTF-Solver-dev/CONTRIBUTING.md`](CTF-Solver-dev/CONTRIBUTING.md) and [`CTF-Solver-dev/WINDOWS_ARCHITECTURE.md`](CTF-Solver-dev/WINDOWS_ARCHITECTURE.md) before changing the implementation. Preserve loopback-only access, typed operations, bounded parsing, scoped network behavior, evidence provenance, and honest unsupported reporting. Add synthetic tests for security-sensitive behavior and do not put challenge-specific answers in production code.

## License

The development repository contains an [MIT License](CTF-Solver-dev/LICENSE). Confirm that code and challenge fixtures are authorized for redistribution before contributing them.
