# CTF-Solver Project Handover

**Audit date:** 2026-12-17

**Scope:** Read-only consolidation of the Windows-first `CTF-Solver-dev` checkout, except for creating this report. No packages, tools, or system settings were changed.

## Project overview

CTF-Solver is an experimental Windows-first CTF investigation platform. Its local service stores authenticated challenge sessions and artifacts, runs bounded Python analysis, and exposes typed tools through MCP. It is an investigation assistant, not a production autonomous solver: findings are leads, challenge-specific code is not executed, and candidate flags are not verified unless a distinct verifier accepts them.

The project is built to operate natively on Windows 11. WSL2, Docker, Kali Linux, and Linux-only dependencies are not foundations of the supported path. Optional tools are reported as unsupported when unavailable or not integrated.

## Current Git state

At the start of this handover:

- Branch: `master`, tracking `origin/master` with no reported ahead/behind commits.
- Latest commit: `5c737fbe5f62215632254225945c8b18f979aa8b` — `Analysis Engines + ReadMe Updation` (2026-12-17).
- Working tree: clean. No staged, modified, or untracked changes were present.
- `CTF-Solver-main`: no changes detected by Git path status.

This handover report is the only new working-tree file created by this task; implementation files were not changed. Recheck `git status --short --branch` before further edits.

## Architecture

```mermaid
flowchart TD
    Agent[Local MCP host / AI agent] -->|stdio MCP| MCP[FastMCP tool registrations]
    MCP -->|Bearer token over loopback HTTP| Service[Windows service at 127.0.0.1]
    Service --> Auth[DPAPI-backed local token and fixed local principal]
    Service --> Sessions[SessionStore: isolated workspaces and artifacts]
    Sessions --> Intake[Bounded ZIP intake and reconnaissance]
    Intake --> Context[ChallengeContext and evidence provenance]
    Context --> Planner[Iterative, budgeted investigation planner]
    Planner --> Crypto[Crypto specialist]
    Planner --> Forensics[Forensics specialist]
    Planner --> RE[Reverse Engineering specialist]
    Planner --> Pwn[Pwn specialist]
    Planner --> Web[Offline Web specialist]
    Planner --> Misc[Misc specialist]
    Planner --> Live[Scoped Playwright, HTTP and TCP capabilities]
    Service --> Registry[Typed executable capability registry]
    Registry --> Supervisor[Windows Job Object process supervisor]
```

### Component responsibilities

- **Execution service:** `ctf_solver/service.py` uses `ThreadingHTTPServer`, binds only to loopback, authenticates protected routes with a bearer token, and dispatches typed requests. `/health` is the minimal unauthenticated probe.
- **Execution registry and supervisor:** `ctf_solver/registry.py` discovers explicit executable paths and creates typed argument arrays. `ctf_solver/supervisor.py` launches with `shell=False` and uses Windows Job Objects for process, memory, time, and output limits. It does not provide a filesystem or network sandbox.
- **MCP:** `src/my_server/mcp_server.py` declares 105 MCP tool registrations. Supported tools call the authenticated local service. Many historical Kali/Linux tool names remain for compatibility and return unsupported results; registration is not proof of implementation. `KaliToolsClient` and its log strings are legacy naming. Its `execute_command` method rejects arbitrary shell commands.
- **Sessions and artifacts:** `ctf_solver/sessions.py` creates UUID sessions under the per-user application-data root, checks a fixed authenticated owner, persists context for restart recovery, enforces path containment and configured storage/upload bounds, and removes expired sessions. `ctf_solver/credentials.py` protects the service token with current-user DPAPI on Windows.
- **Challenge intake:** `ctf_solver/intake.py` preserves the original ZIP and performs recursive ZIP extraction with entry, size, ratio, duplicate-path, nesting, traversal, link/reparse metadata, and per-file limits. It computes signatures, hashes, strings, and category clues.
- **Investigation planner:** `ctf_solver/analysis/investigation.py` ranks typed operations, records hypotheses/trace/provenance, applies iteration and duration budgets, avoids repeated work, and performs selected evidence-to-Crypto handoffs. The live Web planner is in `ctf_solver/analysis/live_web.py`.
- **Browser, HTTP, and TCP:** `ctf_solver/analysis/active_web.py` holds per-session Playwright contexts, explicit target-scope checks, bounded raw-socket HTTP with redirect revalidation, and session-owned Python TCP sockets. Ncat is not the interactive backend.
- **Specialists:** `ctf_solver/analysis/registry.py` dispatches to `analysis/crypto/`, `analysis/forensics.py`, `analysis/reverse_engineering.py`, `analysis/pwn.py`, `analysis/web.py`, and `analysis/misc.py`. Optional forensic adapters are in `analysis/forensics_tools.py`.

## Specialist capability assessment

“Tested” here means automated tests or host smoke checks on the current checkout. Synthetic fixtures are not original CTF challenges. No specialist has been manually validated against the listed original L3m0n challenge artifacts during this audit.

| Specialist | Implemented | Automated/host tested | Manual verification | Partial or not implemented |
| --- | --- | --- | --- | --- |
| **Crypto** | Encodings, classical-cipher analysis, single/repeating XOR, selected RSA attacks, PRNG/LCG analysis, bounded transformation chains, optional Z3 adapter | Unit/regression tests; Phase 19 six synthetic challenges through MCP matched fixture SHA-256 verifiers | No original challenge checker or real challenge artifact verified here | Heuristic ranking; no general factoring or complete cipher coverage; Z3 is absent on this host; digest matching is not executing a checker |
| **Forensics** | Signatures, hashes, bounded strings, selected PNG/JPEG/TIFF metadata, GIF/BMP/PDF structure, embedded signatures, ZIP/TAR/compression inventory, PCAP/PCAPNG protocol clues, USB HID reconstruction and comparison | Unit tests; Phase 20 six synthetic cases through MCP; malformed/compression and DNS/TCP sequence cases; native optional-tool capability probe | No original artifact manually examined in this audit; TShark/ExifTool unavailable | Best-effort TCP; incomplete EXIF/PDF/network parsers; no TLS decryption, LSB extraction, QR/OCR/audio pipeline, or general TAR/BZIP2/XZ recursive extraction |
| **Reverse Engineering** | Static PE/ELF/APK metadata and strings; optional GNU binutils analysis/disassembly | Synthetic tests; `readelf`, `strings`, and `objdump` smoke checks passed on harmless fixtures using GNU Binutils 2.45 | Host executable smoke checks only; no real challenge binary review | No general decompiler, complete CFG, dynamic analysis, full Android binary XML, or complete Unity IL2CPP analysis; Ghidra/JADX/apktool unavailable |
| **Pwn** | Heuristic source-pattern and PE/ELF mitigation/header triage | Synthetic unit tests in the suite | No manual real-binary assessment in this audit | No exploit generation/execution, runtime mitigation proof, heap analysis, or ROP discovery; related optional tools absent |
| **Web** | Offline HTML/JavaScript/JWT triage; separate live planner coordinates browser and scoped HTTP evidence; scoped TCP available | Synthetic Web investigations through MCP, including two structurally different Phase 18 fixtures; browser interaction integration tests | The suite includes a headed Edge MCP path (`headless=False`) against a local synthetic fixture; no separate visual desktop confirmation recorded | Bounded heuristic planner, not a general exploit agent; Chrome executable not found; active target scope is caller-supplied, not independently proven |
| **Misc** | Signature/polyglot clues, invisible Unicode and byte-aligned binary text | Synthetic unit tests in the suite | No manual real challenge analysis in this audit | QR/barcode, OCR, broad audio/spectrogram, and general steganographic recovery are unsupported |

## Phase 1–20 achievements

This summary records project direction and implemented milestones, not a claim that every historical acceptance criterion is now complete.

| Phases | Consolidated achievement |
| --- | --- |
| **1–6** | Shifted the architecture from Kali execution toward Windows-native typed operations; migrated MCP handlers; added session ownership, artifact APIs, authentication, path containment, quotas, expiry, and service integration. |
| **7** | Added safe ZIP challenge intake, reconnaissance, session persistence/recovery work, and the first end-to-end MCP intake workflow. |
| **8–12** | Built specialist MVPs, expanded Crypto and Forensics, added synthetic/reference challenge regressions, improved classification and cross-engine evidence flow. Original challenge material was not assumed to exist. |
| **13** | Added the bounded autonomous investigation loop with hypotheses, operation trace, budgets, deduplication, and evidence handoffs. |
| **14** | Added the Windows Job Object process supervisor for explicitly registered utilities. |
| **15–16** | Added tested native executable integrations and expanded Windows forensic parsers/adapters. Availability remains host-dependent. |
| **17** | Added browser automation, scoped HTTP and Python TCP, browser/network evidence, and MCP integration. |
| **18** | Added evidence-driven live Web investigation planning; two synthetic MCP Web challenges passed independent fixture verification in its acceptance tests. |
| **19** | Added autonomous Crypto specialist planning/integration; six synthetic MCP investigations matched independently generated SHA-256 fixture verifiers. This was not execution of original challenge checkers. |
| **20** | Expanded Forensics and cross-specialist evidence-to-Crypto handoffs; six synthetic forensic challenge cases use the actual MCP investigation path. Added the project-level README. |

The current architecture notes and phase reports are historical evidence; where their status differs from this live probe or test run, the live probe/run in this report takes precedence.

## Security audit

### Controls observed

- **Local authentication:** protected service endpoints check a bearer token with `hmac.compare_digest`. Windows token bytes are DPAPI-protected at rest. Session routes use the fixed service principal rather than trusting caller-supplied user IDs. The service rejects non-loopback bind addresses.
- **Process execution:** source search found no `shell=True`, `os.system`, or shell-launch path in the supported Python implementation. The supervisor passes an executable path and argv with `shell=False`, closes inherited handles, caps output, and kills supervised process trees on supported Windows runs.
- **Web scope:** HTTP validates scheme/host/port and DNS addresses, pins the selected address for each hop, rechecks redirect destinations, limits redirects, strips Authorization/Cookie on cross-origin redirects, and blocks when a proxy is configured rather than silently bypassing it. Browser routes and WebSockets apply the session scope to requests. Exact host/port/protocol scope is used; private/reserved targets are blocked except explicitly allowed loopback.
- **TCP:** socket creation checks the session scope and uses the selected resolved address. Per-session connection count, send size, receive size, buffer, timeout, and idle expiry are bounded.
- **Browser isolation/evidence:** each session receives an isolated browser context; a maximum of four browser sessions is enforced. Popups are closed, target requests are intercepted, request/response IDs are correlated, cross-origin response bodies are skipped, same-origin text bodies have count/size/storage bounds, and evidence is stored in the owning session. Browser process cleanup occurs on close, cancellation, session deletion, and service shutdown.
- **Archives/artifacts:** ZIP intake rejects traversal, duplicate paths, encrypted entries, symlink/reparse metadata, excessive depth/entries/bytes/files/ratios, and cleans partial extraction. Artifact names are normalized relative paths and resolved beneath the session workspace.
- **Lifecycle/resource controls:** sessions expire after the configured age; periodic cleanup runs every five minutes; restart recovery removes expired/corrupt UUID workspaces; shutdown cancels investigations and closes TCP/browser sessions. Upload, session quota, request, browser, parser, and process bounds exist.
- **Secret handling:** HTTP headers and sensitive URL query values are redacted in ordinary network evidence. HTTP response bodies are bounded. Browser capture retains only selected same-origin text response bodies as private session artifacts; it does not put those entire bodies in the normal event log.

### Weaknesses and concerns; no fixes made

| Priority | Finding | Why it matters / location |
| --- | --- | --- |
| **High** | **Nmap is marked `target-scoped` but the service does not enforce a session `TargetScope` for `nmap.scan`.** `_validate_nmap` checks basic target/port syntax, and `nmap_scan` calls the generic operation endpoint without a session or scope. | An authenticated local MCP caller can direct Nmap at a host outside the declared Web/TCP scope. The operation is bearer-authenticated and argument-array based, so this is not unauthenticated command execution or shell injection, but it is a target-authorization bypass relative to the advertised policy. Disable the operation or bind it to a session scope/explicit authorization before autonomous use. See `ctf_solver/registry.py` (`nmap.scan`, `_validate_nmap`), `ctf_solver/service.py` (`/api/operations/run`), and `src/my_server/mcp_server.py` (`nmap_scan`). |
| **High** | **Target scope is an application-level declaration, not proof of asset authorization.** | The authenticated MCP caller can request hosts and set `active_testing`; the service constrains requests to that declaration but does not independently verify ownership/permission. Keep active operations opt-in and require an explicit user-approved scope in any future autonomous deployment. |
| **Medium** | **MCP logging is configured to `sys.stdout`.** | `src/my_server/mcp_server.py` uses `logging.StreamHandler(sys.stdout)`. With MCP stdio transport, startup/client log lines can contaminate the JSON-RPC channel. The current integration tests use in-memory MCP sessions; stdio transport startup was not validated in this handover. Send protocol-mode logs to stderr and test a real stdio host in a future fix. |
| **Medium** | **Session quota check and artifact write are not one locked transaction.** | `SessionStore.save()` computes directory size and then writes before taking the metadata lock. Concurrent uploads can each pass the quota check and exceed the configured total. Existing tests verify ordinary quota behavior, not concurrent quota races. |
| **Medium** | **Browser download size enforcement occurs after `download.save_as`.** | `_save_download()` writes the full browser download before checking the 32 MiB/session quota and deleting rejected output. A hostile in-scope server could consume temporary disk before rejection. Enforce a streaming/response cap before the file is fully staged. |
| **Medium** | **`ThreadingHTTPServer` has no explicit worker/concurrency cap or request-read deadline in this code.** | It is loopback-only, but a local process can open slow or numerous connections and consume service threads. Request bodies have size limits; that does not bound idle connection count. |
| **Medium** | **Pure-Python parsing is not forcibly preemptible.** | Investigation deadlines and cancellation are checked between operations and by some active/network code, but a synchronous parser call can continue until it returns. Input-size and decompression limits reduce exposure; they are not hard CPU-time isolation. `WINDOWS_ARCHITECTURE.md` acknowledges cooperative in-process deadlines. |
| **Low/conditional** | **Same-user trust boundary and filesystem races.** | DPAPI protects token confidentiality at rest for the current user; it does not isolate the service from other processes running as that same user. Path resolution and containment checks are present, but reparse-point checks are not uniformly atomic with later filesystem writes. Treat the service/workspace as trusted to the logged-in user, not as a multi-user security boundary. |
| **Low** | **Ordinary redaction is not a guarantee that all evidence is non-sensitive.** | Raw same-origin response bodies and cookie/storage inspection results can contain challenge credentials. They are returned to the authorized MCP caller or saved as private session artifacts. Avoid exporting reports/artifacts without review. |

## Dependency and external-tool inventory

No installation was performed during this audit.

### Project-local Python environment

| Package | Observed version/status |
| --- | --- |
| Python | 3.14.0 |
| `mcp` | 1.30.0 |
| `requests` | 2.34.2 |
| `playwright` | 1.66.0 |
| `pytest` | Not installed; tests use `unittest` |
| `z3-solver`, `angr`, `capstone`, `pwntools`, Pillow, PyCryptodome | Not installed |
| `uv-build` | Not installed in the project runtime environment; declared as the build backend requirement in `pyproject.toml` |

`pyproject.toml` declares `mcp[cli]>=1.13.0,<2.0.0` and `requests>=2.32.0`; Playwright is an optional `browser` extra (`>=1.50,<2`). The current checkout uses both `src` and the repository root on `PYTHONPATH` because `ctf_solver` is root-level while `my_server` is under `src`.

### Executables discovered/probed

| Tool | Observed result | Integration status |
| --- | --- | --- |
| MSYS2 GCC / G++ | 15.2.0; version command succeeded | Present, not registered as an analysis operation |
| MSYS2 GDB | 16.3; version command succeeded | Present, not connected to an automated debugger workflow |
| GNU Binutils `objdump`, `readelf`, `strings` | 2.45; harmless synthetic smoke tests passed through toolchain audit | Functional for bounded registered static-analysis operations; not a general decompiler |
| Nmap | 7.993; version probe succeeded | Scan operation registered; target-scope gap above; no target scan performed |
| Ncat | 7.993; version probe succeeded | Executable available; no persistent interactive integration; Python sockets remain primary |
| OpenSSL | 3.5.2; version probe succeeded | Version-only probe; no specialist integration claimed |
| Java | 21.0.10 LTS; version probe succeeded | Ghidra/JADX were not found, so no GUI/decompiler capability was validated |
| Microsoft Edge | Executable discovered; headed browser MCP test is part of suite | Synthetic interaction tested; no separate manual visual confirmation |
| Google Chrome | Executable not found | Unsupported on this host |
| TShark, capinfos, ExifTool, 7-Zip | Not found on PATH | Optional adapters unavailable; built-in parsers are the fallback |
| Ghidra, radare2, JADX, apktool, binwalk, foremost, ROPgadget | Not found on PATH (foremost also disabled as Linux-only) | Unsupported on this host |
| SageMath and several Kali/Linux utilities | Registry reports Linux-only/unsupported | Not available in the native Windows path; no WSL2/Docker installation |

Discovery or version output alone is not proof of a specialist integration. Only the GNU Binutils harmless smoke checks above exercised a tool operation. No Nmap scan or challenge binary execution was performed.

## Regression baseline

**Command run from the `CTF-Solver-dev` checkout:**

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
```

**Final sequential full-suite result:** 133 tests ran in **142.585 seconds** (measured wall time **148.894 seconds**); **133 passed, 0 failed, 0 skipped** (`OK`, exit code 0).

The complete suite includes MCP/service and synthetic browser/network cases. An earlier attempt that overlapped a second test process produced one failure in `test_autonomous_web_investigation_solves_two_different_challenges`, after only `browser.start` and with Web budget exhaustion. The test passed when isolated, and the subsequent serialized full-suite run passed all 133 tests. Treat this as timing/contention sensitivity to monitor, not as a waived test.

Additional checks on the same code state:

- `.venv\Scripts\python.exe -m compileall -q ctf_solver src tests` — passed, exit code 0.
- `git diff --check` — passed with no whitespace errors.
- Original repository path status — clean.

## Known limits

- All six engines are MVPs. The Web planner is the most integrated active-investigation path; Crypto and Forensics have the strongest synthetic specialist MCP regression coverage.
- Synthetic flags were verified by supplied/runtime-generated digest or local fixture verifier, not by executing an original CTF checker. No real original L3m0n artifact was validated in this audit.
- Forensics TCP reassembly is best-effort and lacks complete retransmission, wraparound, IPv6, TLS, and complex fragment handling. TShark/ExifTool are unavailable here.
- EXIF coverage is selected-tag built-in parsing; PDF is metadata/marker inspection rather than a complete parser. No LSB decoder, QR/OCR, broad audio analysis, or general steganography extraction is present.
- ZIP recursive extraction is bounded; TAR and compressed-file support is inventory/decompression-limited, not a general recursive extraction pipeline.
- Reverse Engineering is static analysis, not a general decompiler or CFG engine. Pwn is triage only. Misc does not implement QR/OCR/audio. Optional Z3, angr, Capstone, pwntools, Ghidra, JADX, and radare2 are unavailable.
- Challenge checkers and uploaded binaries are deliberately not executed. Process Job Objects are not a filesystem/network sandbox.
- MCP stdio logging and real stdio host behavior need a dedicated smoke test.
- The HTTP service is a single-user local application, not a hardened remote or multi-user service.

## Recommended next three phases

### Phase 21 — Close authorization and local-service gaps

1. Make Nmap require a valid session and enforce the session's explicit host/port/protocol scope; ensure autonomous code cannot silently widen it.
2. Move MCP logs off stdout for stdio mode and test initialization/tool discovery with a real stdio client.
3. Add service concurrency/read deadlines; make quota accounting atomic; limit browser downloads before full staging; test each race/boundary.
4. Add tests for scope bypass across every network-capable operation and for same-user filesystem/reparse race assumptions.

### Phase 22 — Unify specialist evidence planning

1. Define a shared evidence/artifact contract with provenance, hashes, sensitivity labels, and parent-child handoff edges.
2. Let the planner select the next operation based on evidence across all six specialists, with explicit cost, scope, cancellation, and duplicate-analysis budgets.
3. Add synthetic multi-stage MCP fixtures that require Forensics→Reverse Engineering, Web→Crypto, and Reverse Engineering→Crypto; independently verify each result.
4. Measure unresolved hypotheses and false-positive handoffs rather than adding disconnected tool registrations.

### Phase 23 — Validate specialist depth against authorized fixtures

1. Improve one high-value Forensics and one Reverse Engineering/Pwn path using maintained Windows-compatible parsers/adapters only after dependency review.
2. Validate host-available tools through supervised harmless fixtures and report operation-level capability, not executable presence.
3. Add redistributable original challenge artifacts/checkers only when their provenance and license permit; keep synthetic and original results distinct.
4. Add hard parser execution isolation or process boundaries for expensive untrusted parsing before claiming resource safety.

## Exact continuation instructions

1. Work only in `CTF-Solver-dev`; do not edit `CTF-Solver-main`.
2. Start by running `git status --short --branch` and preserve any new user changes.
3. Read this report, `WINDOWS_ARCHITECTURE.md`, `PHASE13_INVESTIGATION.md`, and `PHASE14_EXECUTION_ISOLATION.md` before implementation.
4. Do not install packages/tools or enable WSL2/Docker without explicit authorization. The current project environment and tool inventory are recorded above.
5. Address Phase 21 authorization and transport issues before adding autonomous network capabilities.
6. Keep active network tests on loopback synthetic fixtures. Never scan external targets without explicit authorization.
7. Run the complete suite with `.venv\Scripts\python.exe -m unittest discover -s tests -v`, then compile and run `git diff --check`. Report timing-sensitive test results rather than weakening tests.

