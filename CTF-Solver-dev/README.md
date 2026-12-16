# CTF-Solver

**A Windows-first, local CTF challenge intake and analysis workspace with an MCP interface.**

CTF-Solver is an experimental analysis assistant, not a fully autonomous solver. It accepts challenge artifacts, records hashes and reconnaissance, and dispatches bounded static analysis to specialist engines. Its findings are leads: candidate flags remain **unverified** until checked independently against a challenge checker or reproduced solution.

The current analysis MVP uses Python standard-library parsers. It does not require Kali Linux, WSL2, Docker, or execution of uploaded challenge binaries. The service is designed for a single-user Windows machine and binds to loopback.

## Contents

- [What works today](#what-works-today)
- [Architecture](#architecture)
- [Requirements and setup](#requirements-and-setup)
- [Run the local service](#run-the-local-service)
- [Connect an MCP client](#connect-an-mcp-client)
- [Typical challenge workflow](#typical-challenge-workflow)
- [Iterative investigation](#iterative-investigation)
- [Capability and evidence matrix](#capability-and-evidence-matrix)
- [Security model and limits](#security-model-and-limits)
- [Tests](#tests)
- [Known limitations and roadmap](#known-limitations-and-roadmap)
- [Contributing](#contributing)
- [License](#license)

## What works today

- Create authenticated, isolated analysis sessions and persist challenge context.
- Upload a ZIP through MCP, retain the original archive, inspect it, and extract it under bounded limits.
- Inventory files using signatures, sizes, SHA-256 hashes, and bounded string extraction.
- Dispatch files to Crypto, Forensics, Reverse Engineering, Pwn, Web, and Misc analysis modules.
- Analyze selected encodings, XOR and classical ciphers, bounded RSA weaknesses, selected EXIF/PNG/PCAP/PCAPNG/HID data, static PE/ELF/APK structure, and offline web or text clues. Optional TShark, ExifTool, and 7-Zip forensic adapters are called through the Windows supervisor when their executables are available.
- Return structured findings with evidence, source, method, confidence, and a suggested next step.
- Use registered Windows executable operations only when their implementation and local executable are available. The current host-tested integrations include GNU `strings`, `readelf`, and `objdump` for bounded static binary analysis; Nmap and OpenSSL have successful version probes, while a version probe alone is not a specialist-engine integration. See the [Phase 15 toolchain audit](Reports/Toolchain-20261215-142827.md) for this machine's observed status.

The repository still registers some historical Kali tool names for compatibility. Those handlers do not provide working Windows implementations and return an unsupported response. Their registration is not evidence that the tool is available. Arbitrary shell-command execution is disabled. See [Phase 15 native tool audit](PHASE15_REAL_TOOLS.md) and [Phase 16 forensics integration](PHASE16_FORENSICS.md) for host-verified tools and forensic adapter limits.

## Architecture

```mermaid
flowchart TD
    Client[MCP client, preferably stdio] --> MCP[Typed MCP tool handlers]
    MCP -->|loopback HTTP + bearer token| Service[Windows service at 127.0.0.1]
    Service --> Sessions[Authenticated sessions and artifact store]
    Sessions --> Intake[Bounded ZIP intake and reconnaissance]
    Intake --> Context[Persistent challenge context]
    Context --> Orchestrator[Bounded dispatch and finding deduplication]
    Orchestrator --> Crypto[Crypto]
    Orchestrator --> Forensics[Forensics]
    Orchestrator --> RE[Reverse Engineering]
    Orchestrator --> Pwn[Pwn]
    Orchestrator --> Web[Offline Web]
    Orchestrator --> Misc[Misc]
    Service --> Ops[Typed optional executable operations]
    Ops --> Supervisor[Windows Job Object supervisor]
    Supervisor --> OpWorkspace[Temporary operation workspace]
```

The HTTP service owns session and analysis state. The MCP process is a local client: it sends typed requests to the authenticated service rather than executing arbitrary commands. Specialist engines use bounded Python analysis; external tools are separate, explicitly registered operations.

For operation details and parser boundaries, see [WINDOWS_ARCHITECTURE.md](WINDOWS_ARCHITECTURE.md). For artifact provenance and synthetic-regression evidence, see [PHASE12_REGRESSION.md](PHASE12_REGRESSION.md). The process supervisor's tested limits and security boundaries are documented in [Phase 14](PHASE14_EXECUTION_ISOLATION.md).

## Requirements and setup

- Windows 11 (the service uses Windows DPAPI to protect its local service token).
- Python **3.12 or later**. The current project environment was exercised with Python 3.14; other supported Python versions should be validated in your environment.
- Network access to the configured Python package index for initial dependency installation.
- Git is optional if you already have a source checkout.

The declared runtime dependencies are `mcp[cli]` and `requests`, as specified in `pyproject.toml`. Analysis modules primarily use the Python standard library. Z3 is an optional adapter and is not installed by the base setup. No dependency lock file is currently provided.

From a PowerShell terminal, in the repository root:

```powershell
Set-Location C:\path\to\CTF-Solver-dev

# Select a Python 3.12+ installation. The `py -3` launcher may be used if it
# selects an appropriate version on your machine.
python --version
python -m venv .venv
\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install "mcp[cli]>=1.13.0,<2.0.0" "requests>=2.32.0"

# Both source roots are needed when running from this checkout: the MCP package
# is in src\my_server, while ctf_solver is currently a repository-root package.
$env:PYTHONPATH = "$PWD\src;$PWD"
```

If PowerShell blocks virtual-environment activation, use the environment's interpreter directly instead of changing the machine execution policy:

```powershell
.\.venv\Scripts\python.exe -m pip install "mcp[cli]>=1.13.0,<2.0.0" "requests>=2.32.0"
$env:PYTHONPATH = "$PWD\src;$PWD"
```

Run commands from the repository root. The current build metadata configures `uv_build` for `my_server` under `src`; `ctf_solver` is a root-level package and is not included by that package configuration. Therefore this README uses `PYTHONPATH` rather than claiming that an editable install of the project packages both modules. This packaging boundary should be resolved before publishing a distributable package.

## Run the local service

Open a PowerShell window in the repository root and start the service:

```powershell
Set-Location C:\path\to\CTF-Solver-dev
$env:PYTHONPATH = "$PWD\src;$PWD"
.\.venv\Scripts\python.exe -m ctf_solver.service --host 127.0.0.1 --port 5000
```

The service rejects non-loopback bind addresses. Keep this process running while using the MCP server. Its minimal health probe is unauthenticated; session and analysis routes require the local bearer token.

Useful local checks from another PowerShell window:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/health
Invoke-RestMethod http://127.0.0.1:5000/api/capabilities
```

The capabilities endpoint is authenticated, so a request without the MCP client's bearer token is expected to be rejected. Do not copy or publish the token. The service creates or loads its token under the current user's `%LOCALAPPDATA%\CTF-Solver` directory and protects it with Windows DPAPI.

## Connect an MCP client

The recommended transport is **stdio**, which keeps the MCP server as a child process of the MCP host. Configure the MCP host with the Python interpreter and working-directory paths for your checkout. Example JSON fragment (replace the placeholder path):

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

Start the local HTTP service before asking the MCP host to invoke tools. The MCP client defaults to `http://127.0.0.1:5000`; `CTF_EXECUTION_SERVICE_URL` can select another local service URL if needed. Keep the service bound to loopback. Although streamable HTTP is supported by the MCP entry point, stdio is the preferred local integration.

Check the actual tools exposed by the running server through the MCP host's tool discovery. Useful supported tools include `server_health`, `create_analysis_session`, `intake_challenge_archive`, `analyze_ctf_challenge`, `analyze_forensic_artifact`, `analyze_crypto_challenge`, `analyze_reverse_engineering_artifact`, `analyze_binary_with_native_tools`, `analyze_pwn_artifact`, `analyze_web_artifact`, `analyze_misc_artifact`, `get_challenge_context`, `list_session_files`, `download_session_artifact`, and session deletion/listing tools. Some additional registered historical tools return structured `unsupported` results.

## Typical challenge workflow

Names and arguments below illustrate the intended sequence; invoke them through an MCP client that has discovered the server tools. Tool results, not this example, determine whether an operation succeeded.

1. Call `create_analysis_session` and retain the returned session ID.
2. Read the challenge ZIP as bytes in PowerShell and base64-encode it for the MCP argument:

   ```powershell
   $zipBytes = [IO.File]::ReadAllBytes((Resolve-Path .\challenge.zip))
   $contentBase64 = [Convert]::ToBase64String($zipBytes)
   ```

3. Call `intake_challenge_archive` with `session_id`, `filename` (for example `challenge.zip`), and `content_base64`. The original archive is retained as an artifact; extracted files and a reconnaissance report are stored within the session.
4. Call `analyze_ctf_challenge` with the session ID. Optionally pass relative `filenames` and an `engines` list such as `crypto`, `forensics`, `reverse_engineering`, `pwn`, `web`, and `misc`.
5. Review `get_challenge_context` for persisted findings and provenance. Use `list_session_files` and `download_session_artifact` to retrieve individual artifacts or reports.
6. Delete the session when its data is no longer needed.

All returned paths should be treated as session-relative names. Findings and flag-shaped strings are candidates, not validation.

### Iterative investigation

After intake, call `run_ctf_investigation` with a session ID. It ranks supported static operations from artifact type and content, records a trace and hypotheses, and can hand encoded-looking evidence from Web, Forensics, Reverse Engineering, or Misc to Crypto. Repeated operations are suppressed using artifact/input hashes. Optional `engines`, `filenames`, and conservative `budgets` can narrow the run; see [Phase 13 investigation notes](PHASE13_INVESTIGATION.md) for defaults and limits.

The investigator creates a report at a session-relative path such as `Reports/Investigation-<UUID>.json`; retrieve it with `download_session_artifact`. It does not execute binaries or challenge-provided checkers. Flag syntax is only format validation, and this version leaves verification `unverified`.

## Capability and evidence matrix

“Implemented” describes code in this checkout; “synthetically tested” describes tests against constructed fixtures. Neither means it solved an original CTF challenge. At the time of the Phase 12 report, original artifacts for the listed L3m0n challenges were absent from the workspace.

| Area | Implemented | Synthetic regression | Original challenge artifact | Key limits |
| --- | --- | --- | --- | --- |
| Crypto | Bounded encodings, single/repeating XOR, classical ciphers, selected RSA attacks and explicit transform chains | Yes, including source-transcribed fixtures | Not tested in Phase 12 | Heuristic language scoring; no general factoring; optional Z3 is unsupported unless installed and detected |
| Forensics | Selected EXIF/TIFF tags, PNG chunks, classic PCAP/PCAPNG parsing, best-effort IPv4/TCP payload ordering, HTTP clues, USBPcap HID reports, ZIP reconnaissance | Yes | Not tested in Phase 12 | Not full TCP reassembly; no TLS, IPv6, full HTTP implementation, complete EXIF vendor metadata, or descriptor-aware HID decoder |
| Reverse Engineering | Static PE/ELF headers, selected tables/symbols, APK inventory, native library listing, IL2CPP metadata header, optional bounded objdump disassembly | Yes | Not tested in Phase 12 | No decompiler, Android binary XML parser, full Unity analysis, or CFG/function recovery |
| Pwn | Static source-pattern and PE/ELF mitigation triage | Yes | Not tested in Phase 12 | No exploit generation/execution, runtime mitigation proof, heap analysis, or ROP discovery |
| Web | Offline HTML/JavaScript clues, routes/forms/cookies and JWT payload inspection; optional supplied-key HS256 check | Yes | Not tested in Phase 12 | No active target requests, authenticated web testing, or RS/ES JWT verification |
| Misc | Signature/polyglot clues, invisible Unicode and byte-aligned text | Yes | Not tested in Phase 12 | QR/barcode, OCR, audio/spectrogram and steganography extraction unsupported |
| Orchestration | One-pass classifier plus a priority-ranked iterative investigator with trace, hypothesis updates, and capped evidence-to-Crypto handoffs | Yes, including synthetic MCP-to-service investigation | Not tested against original artifacts | Rule-based plan; synchronous analyzers have cooperative deadline checks; challenge checkers are not run |
| Optional executable operations | Nmap and GNU objdump operations are registered when the local discovery/validation permits | The Phase 12 report records synthetic objdump integration; Nmap availability was detected | No challenge-level test | Tool presence does not imply broad tool coverage; consult live capabilities and operation results |

The detailed [Phase 12 report](PHASE12_REGRESSION.md) records artifact provenance, test evidence, and specific limitations. It reports 64 passing tests for that phase; run the test command below against the current checkout to establish its present result.

## Security model and limits

- Bind the service to `127.0.0.1`; non-loopback binding is rejected.
- The bearer token is generated locally and protected with current-user DPAPI on Windows. Do not log it, commit it, share it, or include it in a bug report.
- Authentication maps to a fixed local principal; a caller-supplied user ID is not authentication. A session UUID alone does not grant access.
- Session and artifact routes require authentication. Artifact paths are validated as relative paths contained within the owning session; absolute paths and traversal are rejected.
- Uploaded ZIPs are untrusted. Intake limits entries, nesting, expanded bytes, per-file size, compression ratio, duplicates and unsafe link/path entries. The exact constants are implemented in `ctf_solver/intake.py` and should be checked before changing expected limits.
- Challenge files are analyzed statically and are not intentionally executed. Optional executable operations use typed arguments and process boundaries; arbitrary shell execution is disabled.
- The service is a single-user local application, not a hardened multi-user or remote service. Do not expose it to a LAN or the public internet.
- Registered external tools use Windows Job Objects for process count, memory, CPU-time, lifetime and output limits. A Job Object is not a filesystem or network sandbox; output directory quotas are monitored by the application, and Python analysis deadlines remain cooperative. Uploaded binaries and challenge checkers are not executed. See [Phase 14](PHASE14_EXECUTION_ISOLATION.md).
- Analysis input and output bounds reduce exposure, but do not make arbitrary untrusted parser input risk-free.

## Tests

From the repository root, with dependencies installed and `PYTHONPATH` set as above:

```powershell
\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The suite covers security-sensitive path and archive behavior, session and authentication flows, analysis operations, synthetic file formats, and MCP-to-service integration. A passing synthetic regression confirms behavior for its fixture, not correctness on every real challenge or a verified flag.

## Known limitations and roadmap

- The current `pyproject.toml` build configuration packages `my_server` from `src` but does not package the root-level `ctf_solver` module. This is why checkout execution uses `PYTHONPATH`; consolidate packaging before producing an installable distribution.
- MCP tool registration retains many legacy names and descriptions from the Kali-oriented project. Unsupported handlers should be retired or clearly marked as unsupported in a future migration.
- Optional Z3 and external program integrations depend on separately installed and validated capabilities. This project does not install WSL2 or Docker and does not require them for its current Python analysis path.
- Specialist engines are bounded MVPs. Improve parsers with maintained libraries only after dependency review, Windows compatibility testing, and malicious-input tests.
- Real challenge regression coverage is limited by the absence of original challenge artifacts. Source-transcribed fixtures are identified as such in the regression report.
- Findings need richer cross-validation, more artifact formats, and challenge-checker integration before any candidate can be considered verified.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [WINDOWS_ARCHITECTURE.md](WINDOWS_ARCHITECTURE.md) before making changes. Preserve loopback-only access, bounded parsing, typed operations, evidence provenance, and honest supported/unsupported reporting. Add synthetic tests for new parsers and security-sensitive behavior; label transcribed challenge data and never put reference answers in production code.

## License

This project includes an [MIT License](LICENSE). Check that contributed code and challenge fixtures are yours to redistribute.
