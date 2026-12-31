# CTF-Solver

CTF-Solver is a Windows-first, local CTF investigation platform. It accepts challenge archives, isolates authenticated sessions, inventories artifacts, runs bounded specialist analysis, and exposes the workflow through MCP and a versioned REST API. It is an investigation assistant, not an unrestricted autonomous exploitation system.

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

### REST API

The authenticated REST adapter is served by the existing local service and calls the same `CtfSolverApplication` used by the shared composition. It does not construct a second session store or specialist engine.

Start the service from the repository root:

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
.\.venv\Scripts\python.exe -m ctf_solver.service --host 127.0.0.1 --port 5000
```

The base URL is `http://127.0.0.1:5000/api/v1/`. Every route requires the existing `Authorization: Bearer <token>` header. The service remains loopback-only; a caller must run locally and receive the token through a trusted, same-user provisioning mechanism. The API does not provide a token-retrieval endpoint. Do not expose the service to a network or place the token in source control or logs.

| Method and path | Purpose |
| --- | --- |
| `GET /capabilities` | Discover application, analysis, registered-tool and supervisor capabilities |
| `POST /sessions`; `GET /sessions` | Create or list sessions |
| `GET /sessions/{session_id}`; `DELETE /sessions/{session_id}` | Retrieve or delete a session |
| `POST /sessions/{session_id}/intake` | Intake a base64-encoded challenge archive |
| `POST /sessions/{session_id}/inspection` | Inspect uploaded challenge artifacts |
| `POST /sessions/{session_id}/analysis` | Run a registered application analysis operation |
| `POST /sessions/{session_id}/investigations` | Queue an investigation; responds `202` with an investigation ID and status URL |
| `GET /sessions/{session_id}/investigations/{investigation_id}` | Poll the investigation |
| `POST /sessions/{session_id}/investigations/{investigation_id}/cancel` | Request cancellation |
| `POST /sessions/{session_id}/artifacts` | Upload an artifact using canonical base64 input |
| `GET /sessions/{session_id}/artifacts` | List artifacts |
| `GET` or `DELETE /sessions/{session_id}/artifacts/{relative_filename}` | Download bytes or delete an artifact |
| `GET /sessions/{session_id}/reports/{relative_filename}` | Download a session report as bytes |
| `POST /candidates/verify` | Verify a candidate against a caller-supplied SHA-256 digest |

JSON request bodies use the corresponding version-1 canonical contract fields and accept `contract_version: "1.0"` (the field is optional on input). For example:

```json
{
  "session_id": "SESSION_UUID",
  "filename": "challenge.zip",
  "content_base64": "UEsDB..."
}
```

For example, `POST /sessions` with `{}` returns `201 Created` and:

```json
{
  "session_id": "SESSION_UUID",
  "created_at": null,
  "success": true,
  "contract_version": "1.0"
}
```

Session-scoped bodies must identify the same session as the URL. Artifact names are normalized, session-relative paths; traversal, drive/UNC paths and link-parent escapes are rejected by the existing session store. Upload and storage quotas and the service's 48 MiB request-body limit still apply. Binary artifact/report responses use `application/octet-stream` and a safe `Content-Disposition` filename; list and upload responses remain JSON. Errors have a stable JSON shape: `contract_version`, `success: false`, `status`, and a redacted `error` message, with standard HTTP status codes. Investigation state and queued tasks are process-local and are not durable across a service restart. REST does not expose a direct executable/Nmap endpoint. Live `target_url` investigation requires the existing authorized web runtime; the application-core REST path has no such runtime and reports `scope_blocked` rather than performing an unscoped request.

An ordinary local HTTP client can use the API without MCP-specific libraries. The token below must be injected by a trusted local launcher; it is deliberately not fetched from the API:

```python
import os
import requests

base = "http://127.0.0.1:5000/api/v1"
headers = {"Authorization": f"Bearer {os.environ['CTF_SOLVER_TOKEN']}"}
session = requests.post(f"{base}/sessions", json={}, headers=headers).json()
capabilities = requests.get(f"{base}/capabilities", headers=headers).json()
```

An MCP adapter and REST adapter hosted with one `ApplicationComposition` share its application, session store, and lifecycle/runtime owners. The normal standalone MCP process continues to use the existing authenticated HTTP service; separate processes do not implicitly share Python objects.

### CLI

The CLI is available from a source checkout using the existing project interpreter; it adds no dependencies:

```powershell
Set-Location C:\path\to\CTF-Solver-dev
$env:PYTHONPATH = "$PWD\src;$PWD"
.\.venv\Scripts\python.exe -m ctf_solver.cli --help
```

The local mode creates an `ApplicationComposition` for the invocation and calls its `CtfSolverApplication` directly. Examples:

```powershell
.\.venv\Scripts\python.exe -m ctf_solver.cli sessions create
.\.venv\Scripts\python.exe -m ctf_solver.cli challenge intake SESSION_ID .\challenge.zip --json
.\.venv\Scripts\python.exe -m ctf_solver.cli artifacts list SESSION_ID
.\.venv\Scripts\python.exe -m ctf_solver.cli analysis run SESSION_ID crypto.text --parameters '{"text":"ciphertext"}' --json
.\.venv\Scripts\python.exe -m ctf_solver.cli investigations start SESSION_ID --engine crypto
.\.venv\Scripts\python.exe -m ctf_solver.cli investigations status SESSION_ID INVESTIGATION_UUID
.\.venv\Scripts\python.exe -m ctf_solver.cli verify candidate 'flag{example}' --sha256 SHA256_HEX
.\.venv\Scripts\python.exe -m ctf_solver.cli reports get SESSION_ID report.json --output .\report.json
```

Remote mode uses the existing `/api/v1/` REST adapter and bearer authentication; it does not create another local application or session store. Supply the token in `CTF_SOLVER_TOKEN` through a trusted launcher (or enter it at the hidden interactive prompt); tokens are never accepted as command-line arguments. A remote URL can be set with `--api-url` or `CTF_SOLVER_URL`:

```powershell
$env:CTF_SOLVER_TOKEN = '<securely injected token>'
.\.venv\Scripts\python.exe -m ctf_solver.cli --mode remote --api-url https://solver.example/api/v1 sessions list --json
```

The service remains loopback-only by default. Remote use requires a deliberately configured, authenticated network path such as a trusted tunnel or reverse proxy; do not bind the service to an untrusted interface. The CLI emits one JSON value on stdout with `--json`; human progress and errors go to stderr, while JSON-mode errors remain structured JSON on stdout. Exit codes are `0` success, `2` invalid command/input, `3` application/API failure, `4` remote connection/protocol failure, and `5` local file failure. Local investigation calls use the core's synchronous operation; remote investigation start returns the REST `202 Accepted` operation ID for subsequent status/cancel commands.

The current `pyproject.toml` configures `uv_build` to package only `src/my_server`, while the application core lives in the repository-root `ctf_solver` package. A `ctf-solver` installed console entry point would therefore target an unshipped package. The project configuration is intentionally left unchanged; use the checkout-based `python -m ctf_solver.cli` command until packaging is aligned without disrupting the existing MCP package.

## Architecture

```text
MCP host
  -> MCP adapter
  -> authenticated loopback HTTP client (standalone) or shared application injection (co-hosted)
REST agent
  -> authenticated /api/v1 REST adapter
  -> shared CtfSolverApplication and SessionStore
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
