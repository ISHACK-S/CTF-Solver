# CTF-Solver

CTF-Solver is a Windows-first, local CTF investigation platform. It accepts challenge archives, isolates authenticated sessions, inventories artifacts, runs bounded specialist analysis, and exposes the workflow through MCP. It is an investigation assistant, not an unrestricted autonomous exploitation system.

Findings are evidence and hypotheses. Candidate flags are not claimed to be correct until independently verified by a caller-provided SHA-256 digest or a separate trusted validation workflow.

## Current capabilities

### Session and artifact management

- Authenticated loopback HTTP service with Windows DPAPI-protected bearer-token storage
- Isolated per-session workspaces and artifact downloads
- Session quotas, expiry, cleanup, cancellation, and concurrent lifecycle handling
- Bounded ZIP intake with traversal, duplicate, link, compression-ratio, depth, count, and size controls
- Persistent investigation traces, hypotheses, findings, candidates, and reports

### Analysis specialists

- **Crypto:** encodings, classical ciphers, repeating-key XOR, selected RSA attacks, PRNG analysis, bounded transformation chains, and optional Z3 support
- **Forensics:** signatures, strings, selected image/EXIF, PCAP/PCAPNG, HID, archive, and native-tool evidence
- **Reverse Engineering:** PE/ELF, APK/JAR/DEX/.NET/Unity metadata inventory, bounded GNU binutils analysis, control-flow hints, validation-routine ranking, register/memory tracking, backward slices, and transformation reconstruction
- **Pwn:** static source-pattern and PE/ELF mitigation triage
- **Web:** offline HTML, JavaScript, route, JWT, and live scoped browser/HTTP investigation
- **Misc:** signature, Unicode, polyglot, and byte-aligned text clues

The Reverse Engineering implementation is not a decompiler and does not execute challenge binaries. Data-flow reconstruction is bounded and heuristic. Indirect branches, aliasing, heap modeling, floating-point flow, and obfuscated binaries are not fully supported.

### MCP

The MCP server exposes typed tools for:

- Session creation, listing, context, and deletion
- Challenge archive intake and session artifact retrieval
- Investigation, crypto, forensics, web, misc, pwn, and reverse-engineering analysis
- Native `readelf`, `strings`, `objdump`, and fixed Bash static-recon workflows
- Browser, scoped HTTP, and TCP evidence operations

The preferred transport is MCP stdio. The HTTP service and MCP server communicate only over loopback in supported local use.

## Architecture

```text
MCP host
  -> MCP stdio/server tools
  -> authenticated loopback HTTP client
  -> session store and challenge intake
  -> multi-specialist investigation engine
  -> typed operation registry
  -> Windows process supervisor
  -> explicit external executable or internal Python analyzer
```

See [WINDOWS_ARCHITECTURE.md](WINDOWS_ARCHITECTURE.md) for operation contracts and implementation boundaries.

## Requirements

- Windows 11 is the primary supported platform.
- Python 3.12 or later.
- The project virtual environment at `.\.venv`.
- The declared runtime dependencies:
  - `mcp[cli]`
  - `requests`
- Optional Playwright support for browser/Web workflows.

No package installation is performed automatically by CTF-Solver.

## Setup

From PowerShell in the repository root:

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
.\.venv\Scripts\python.exe -m ctf_solver.service --host 127.0.0.1 --port 5000
```

The service creates or loads its local bearer token below `%LOCALAPPDATA%\CTF-Solver`. Do not print or publish the token.

Example MCP stdio configuration:

```json
{
  "mcpServers": {
    "ctf-solver": {
      "command": "C:\\path\\to\\CTF-Solver-dev\\.venv\\Scripts\\python.exe",
      "args": ["-m", "my_server.mcp_server", "--transport", "stdio"],
      "env": {
        "PYTHONPATH": "C:\\path\\to\\CTF-Solver-dev\\src;C:\\path\\to\\CTF-Solver-dev"
      }
    }
  }
}
```

Keep `PYTHONPATH` set to both `src` and the repository root for checkout-based use.

## Typical workflow

1. Create an analysis session.
2. Upload a ZIP archive through `intake_challenge_archive`.
3. Inventory or analyze the extracted artifacts.
4. Run a specialist or iterative investigation.
5. Review findings, hypotheses, operation provenance, and candidate lifecycle.
6. Independently verify candidate values.
7. Download reports or delete the session.

The archive and artifacts remain session-owned. Relative artifact paths are required for analysis operations.

## Windows tools

The tool registry discovers executables dynamically. Registered operations are passed explicit argument arrays with `shell=False`.

Current host-tested tools include:

- GNU `objdump`
- GNU `readelf`
- GNU `strings`
- Git Bash/MSYS2 for a fixed readelf/strings workflow
- GCC for synthetic fixture compilation in tests

Tool presence is not equivalent to successful specialist integration. Missing tools return structured unsupported or unavailable results.

## Execution supervisor

External tools run through Windows process supervision with:

- Explicit executable paths
- Argument arrays
- Bounded lifetime
- Process, memory, and output limits
- Temporary read-only staged inputs
- Windows Job Objects where supported
- Cancellation and descendant cleanup

The supervisor is not a complete filesystem or network sandbox. Python analyzers are bounded by input and cooperative deadlines, but are not process-isolated.

Challenge binaries and challenge-provided checkers are not executed.

## Security model

- Bind only to loopback.
- Require bearer authentication for protected service routes.
- Map sessions to the fixed authenticated local principal.
- Validate session-relative artifact paths and workspace containment.
- Validate active Web, HTTP, TCP, and Nmap targets against session scope.
- Reserve MCP stdout for protocol traffic and send diagnostics to stderr or file logging.
- Serialize session lifecycle, quota, and cleanup operations as needed.
- Enforce archive and storage quotas.

The service is designed for a single logged-in Windows user. It is not a hardened multi-tenant remote service.

## Supported CTF areas

| Area | Supported depth |
| --- | --- |
| Crypto | Heuristic and bounded transformation, cipher, and RSA analysis |
| Forensics | Static signatures and bounded parser inventory |
| Reverse Engineering | Static PE/ELF and data-flow reconstruction; no decompilation |
| Pwn | Static mitigation and source triage; no exploit execution |
| Web | Offline and explicitly scoped live HTTP/browser evidence; no unrestricted scanning |
| Misc | Basic signatures and text/encoding clues |

## Optional Kali and Docker remnants

The repository no longer provides Docker, Smithery, or Kali installation/deployment configuration. `kali_server.py` remains only as a compatibility entry point to the Windows service.

Historical MCP names may remain for compatibility, but unsupported Linux-only tools do not imply that they are installed or operational. The maintained Windows tool registry is authoritative.

## Testing

Run with the project interpreter:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m compileall -q ctf_solver src tests
git diff --check
```

Tests use synthetic fixtures and mocked external execution where practical. Passing a synthetic regression demonstrates fixture behavior, not real-world solution quality.

## Project structure

```text
ctf_solver/
  analysis/
    crypto/
  active_web.py
  live_web.py
  forensics.py
  investigation.py
  reverse_engineering.py
  registry.py
  service.py
  sessions.py
  supervisor.py
src/my_server/
tests/
WINDOWS_ARCHITECTURE.md
CONTRIBUTING.md
LICENSE
```

## Known limitations

- General decompilation and dynamic binary debugging are not implemented.
- CFG reconstruction is incomplete for indirect branches and stripped/obfuscated binaries.
- Constant propagation is bounded and conservative.
- Heap aliasing and complex floating-point data flow are unsupported.
- Offline parsers use heuristic scoring and may be ambiguous.
- Real-world CTF coverage is not equivalent to the synthetic regression suite.
- Nmap and other optional tools remain host-dependent and must pass scope enforcement.
- The project is a local Windows application, not a remotely hardened multi-user service.

## Development roadmap

Future work should prioritize better maintained parsers, stronger decompiler/data-flow integrations through the existing typed operation boundary, independent challenge verifier support, and packaging improvements. It should not add unrestricted shell execution or weaken session supervision.
