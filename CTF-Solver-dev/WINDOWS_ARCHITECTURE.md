# Windows-native CTF Solver architecture

```text
MCP client -> MCP adapter -> legacy authenticated HTTP service (standalone) -----+
REST agent -> authenticated /api/v1 REST adapter --------------------------------+
CLI remote -> REST client -> authenticated /api/v1 REST adapter -----------------+-> ApplicationComposition
CLI local -> CLI adapter --------------------------------------------------------+      -> CtfSolverApplication
                                                                                         -> one SessionStore / lifecycle
                                                                                         -> challenge intake / analysis
                                                                                         -> bounded specialist engines
                                                                                         -> Browser/TCP runtime owners
                                                                                         -> Windows Job Object supervisor
```

## Analysis contract

Analysis operations return JSON-compatible results with a success/status value, engine name when supported, structured findings, candidate flags, and a verification status. Each finding includes a description, evidence, source file, analysis method, confidence in [0, 1], and a suggested next step. Candidate output is evidence for investigation, never proof of a flag. The current engines set verification to `unverified`; an independent challenge checker or reproducible solution is required before any future implementation may mark a candidate verified.

The service persists challenge context per authenticated session. It includes challenge ID, original and extracted relative file paths, SHA-256 hashes, intake reconnaissance, selected engine names, operation history, findings, candidate flags, and verification status. It does not expose host workspace paths.

## MCP application-core adapter boundary

`setup_mcp_server(kali_client, application=...)` and `create_server(..., application=...)` accept an explicitly shared `CtfSolverApplication`. When provided, the session and artifact tools (create/get/list/delete session; upload/list/download/delete artifact) call that instance and translate canonical results to the existing MCP response fields. The legacy `user_id` input remains informational and never selects session ownership. The injected application is not constructed by MCP, so its `SessionStore` and owner policy remain explicit.

The existing standalone MCP startup does not inject an application: it remains an HTTP client of the separately hosted execution service. This preserves current startup and shared process-local service state rather than constructing a competing MCP-side store. A co-hosted deployment can pass the same application instance to MCP; the standalone HTTP service still owns its existing routes and runtime managers.

## Versioned REST adapter

`ctf_solver.rest_api.RestAPIAdapter` is the HTTP-independent transport adapter. Each `ApplicationComposition` creates one adapter around its existing `CtfSolverApplication`; `ExecutionRequestHandler` dispatches `/api/v1/` requests to it after the existing bearer-token check. It uses the service's existing loopback binding and maximum JSON request size. Legacy `/api/...` endpoints remain on their prior handlers and retain their prior response shapes. Co-hosted adapters must use the same composition/application; separately launched processes do not share in-memory state.

REST exposes these canonical operation families under `/api/v1/`:

| Route | Canonical operation |
| --- | --- |
| `GET /capabilities` | Application capability inventory, analysis operation registry/policies, registered tools and supervisor capabilities |
| `POST /sessions`, `GET /sessions`, `GET/DELETE /sessions/{id}` | Session create/list/get/delete |
| `POST /sessions/{id}/intake`, `POST /sessions/{id}/inspection` | Challenge intake and inspection |
| `POST /sessions/{id}/analysis` | Registered analysis execution |
| `POST /sessions/{id}/investigations` | Bounded asynchronous wrapper around canonical investigation start |
| `GET /sessions/{id}/investigations/{investigation_id}`; `POST .../{investigation_id}/cancel` | Investigation status and cancellation |
| `POST/GET /sessions/{id}/artifacts`; `GET/DELETE /sessions/{id}/artifacts/{relative_filename}` | Artifact upload/list/download/delete |
| `GET /sessions/{id}/reports/{relative_filename}` | Session-owned report download |
| `POST /candidates/verify` | Canonical candidate/digest verification |

JSON input fields follow the canonical contract dataclasses, including `contract_version` compatibility. Session IDs in request bodies must match their URL. Artifact inputs use canonical base64 content; downloads return bytes with `application/octet-stream`. JSON errors use `contract_version`, `success: false`, `status`, and a redacted `error`, with corresponding HTTP status codes. Capability data is read from the application inventory and authoritative analysis-operation registry rather than maintaining a separate analysis/tool list in the REST adapter.

Investigations are submitted to a composition-owned adapter worker pool (four workers, bounded active queue). `202 Accepted` includes an operation ID and status URL; polling/cancellation uses the same application state. Work and status are in-process and are not durable across service restart. Application/session deletion cancels queued adapter work and signals running investigation cancellation before session leases drain. Composition shutdown cancels work and shuts down the worker pool before closing Browser/TCP resources. REST does not publish direct executable or Nmap invocation. A live `target_url` investigation requires the existing authorized web runtime; the canonical application call used here has no web runtime and reports `scope_blocked` rather than performing an unscoped request.

The REST API reuses the service's bearer token and fixed `"local"` principal. It is intentionally limited to the local logged-in user and loopback; the token is not retrievable from an API endpoint. A caller running as an external AI agent must receive it through a trusted local launcher. This adapter does not provide multi-tenant identity, remote hosting, or arbitrary shell access. Analysis inputs continue through the registered application operations; registered executable availability in discovery does not mean direct executable invocation is exposed by REST. REST adds no direct Nmap, process, filesystem, or network-scope bypass.

## CLI application adapter

`ctf_solver.cli` is the command-line adapter. Local mode receives or creates one `ApplicationComposition`, then invokes its `CtfSolverApplication` with canonical request contracts; it does not instantiate a second `SessionStore` or duplicate analysis/session rules. Remote mode translates the same command contracts to the versioned REST endpoints and uses the existing bearer-authenticated service. The CLI module depends on the application contracts and transports, while the application core remains independent of CLI, REST, HTTP, and MCP.

Local investigations call the synchronous core operation and return its final result before the command exits. Remote investigations use the REST adapter's bounded asynchronous queue and return an operation ID for later `status` and `cancel` commands. JSON mode emits a single structured document on stdout; progress and human diagnostics use stderr. Exit codes distinguish usage/input errors, application/API failures, remote connectivity/protocol errors, and local file errors.

From a checkout, use `python -m ctf_solver.cli` with the repository root on `PYTHONPATH`. The current `uv_build` configuration packages only `src/my_server`, not the root-level `ctf_solver` package, so no installed `ctf-solver` script is declared: adding one would create a console launcher whose target is missing from the wheel. Packaging needs a coordinated source-layout change before an installed command can be advertised. Separate CLI processes do not share live Python objects with the service; local session persistence is provided by the configured store, while remote mode talks to the service's actual in-process composition.

`ctf_solver.composition.ApplicationComposition` is the explicit service composition root. It owns or accepts one `SessionStore`, constructs/reuses one application and execution engine, and accepts the Browser, TCP, and network-limiter runtimes. `ExecutionRequestHandler.configure_composition` binds those same instances to the existing HTTP routes; `get_composition` wraps the handler's existing class-level instances when the normal service entry point starts. In composed service mode, HTTP session and artifact routes delegate to the application and translate responses without changing endpoint paths or fields; other legacy routes continue to use the same composed store/runtime. Application deletion cancels investigation/browser work before waiting on the session's operation leases, then closes browser/TCP state and clears rate-limit state after deletion. Expiry reconciliation preserves expired sessions with active leases, protects active TCP operations from idle cleanup, and cleans runtime state for actual orphans. Shutdown signals active investigation/browser cancellation, stops cleanup, and closes TCP/browser resources. Cleanup errors are surfaced to the caller or logged by the cleanup worker rather than reported as success.

Specialist and runtime MCP tools have not migrated in this phase. Crypto, Forensics, Reverse Engineering, Pwn, offline Web, and Misc analysis tools currently dispatch through `KaliToolsClient.run_analysis` to the authenticated analysis route. Nmap and registered external-tool operations use `run_operation` and the existing service/supervisor path. Browser and TCP tools use `scoped_web_call` and service-owned browser/TCP managers. Future migrations must preserve those supervisor, target-scope, session-ownership, runtime-lease, and cancellation boundaries; the current application facade does not replace the live Browser/TCP runtime or its cancellation ownership.

## Implemented analysis operations

| Operation | Current behavior | Important limits |
| --- | --- | --- |
| `crypto.pipeline` / `crypto.text` | Bounded transformation search, Base64/Base32/hex/binary/URL/ROT13/Atbash detection, single-byte XOR ranking, Caesar/affine/Vigenere/substitution analysis, generic flag syntax candidates | 256 KiB input, depth ≤4, nodes ≤96; heuristic scores are evidence only; substitution word constraints use a compact lexicon and falls back to simulated annealing |
| `crypto.classical` | Automatic Caesar/affine ranking, Vigenere IOC/key estimation and column recovery, monoalphabetic substitution with word-pattern constraints and deterministic n-gram optimization | English/Latin text models; short, non-English, or unusual plaintexts can be ambiguous |
| `crypto.classical.apply` / `crypto.transform_chain` | Explicitly parameterized Caesar, affine, Vigenere, Atbash, Polybius 6×6, null-every-N, reverse, add/subtract, XOR and hex-XOR steps over caller-selected alphabets | Steps are allow-listed and bounded; parameters must come from challenge evidence; results remain unverified |
| `crypto.xor.repeating` | Normalized Hamming key-length ranking, transposed columns, single-byte column scoring, repeating-key recovery; binary recovery with explicit key length and known plaintext | Ciphertext ≤256 KiB; candidate key length ≤64; byte plaintext without a crib is information-theoretically underconstrained |
| `crypto.transform_search.reverse_add_xor` | Bounded search over byte XOR and additive offsets followed by reversal | Byte arrays 8..128 bytes, at most 65,536 key/offset combinations |
| `crypto.rsa` | Shared-prime GCD with verified decryptions, common-modulus recovery with assumption checks, Wiener recovery, Håstad CRT/exact-root attack, exact low-exponent root checks and parameter profiles | ≤64 records, ≤8,192-bit modulus/ciphertext values, ≤32-bit public exponent; no general-purpose factoring; decryptions re-encrypt before being returned |
| `crypto.z3.status` / `crypto.z3.solve_xor_crib` | Optional capability probe and bounded 8-bit XOR crib constraints | Z3 is not installed; operations return `unsupported` until available; no package installed |
| `forensics.file` | Signature identification, SHA-256, bounded PNG chunk CRC inventory, TIFF/EXIF IFD tags, classic PCAP TCP payload reconstruction, HTTP text/body extraction, PCAPNG section/interface/enhanced-packet parsing, USBPcap HID report extraction | Limited IPv4/Ethernet and narrow USBPcap layout; no IPv6/fragment/TLS/full HTTP parsing or descriptor-aware HID decoder; EXIF MakerNotes/vendor extensions are not parsed |
| `forensics.hid.compare` | Compare paired supported USBPcap keyboard reports at matching positions and expose candidate byte differences | Does not align recordings by timestamp, parse descriptors, or verify a candidate message |
| `analysis.orchestrate` | Bounded file inventory, SHA-256, multi-label heuristic classification, selected specialist dispatch, finding deduplication, unverified candidates | At most 256 files/256 MiB aggregate/32 MiB each; classification is heuristic and only analyzes recognized artifact types |
| `analysis.investigate` | Priority-ranked iterative analysis; operation deduplication, evidence provenance, hypothesis updates, capped specialist-to-Crypto handoffs, candidate lifecycle, optional validated objdump, and a session-relative JSON report | ≤32 iterations, ≤4 operations per artifact by default; in-process Python analyzers have cooperative deadlines; objdump uses the Windows process supervisor; challenge checkers remain disabled |
| `reverse_engineering.native_tools` | GNU `strings` for bounded printable-string extraction and GNU `readelf` for ELF metadata, through registered supervisor operations | Selected by investigation only for ELF/PE artifacts when a relevant tool is discovered; unavailable tools are reported unsupported |
| `reverse_engineering.file` | Static ELF/PE headers, bounded ELF section/symbol and PE import/export tables, strings, APK ZIP inventory/native library list, IL2CPP metadata signature/version | Android binary XML, full IL2CPP metadata/assets, decompilation, CFG, and method recovery are unavailable |
| `reverse_engineering.disassemble` | Validated GNU objdump through explicit argument arrays; limited to 64 KiB and 20 seconds | Produces bounded function/control-flow/data-flow evidence, register and stack tracking, input-origin hypotheses, backward slices, and transformation candidates; no decompilation or complete CFG recovery |
| `pwn.file` | Low-confidence source pattern triage and PE/ELF mitigation header indicators | Header bits are not runtime proof; no ROP discovery, exploit generation/execution, heap model, or debugger integration |
| `web.file` | Offline HTML forms/routes/cookie strings, selected source heuristics, JWT payload decoding and optional supplied-key HS256 verification | No active HTTP, auth/session testing, scanning, or RS/ES signature verification |
| `misc.file` | Common signature/polyglot indicators, invisible Unicode, byte-aligned binary text | No QR/barcode, audio, OCR, steganography extraction, or general file parser |

## Crypto module layout

```text
ctf_solver/analysis/crypto/
  encoding.py        strict decoders and bounded transformation graph
  scoring.py         English unigram, byte-frequency, common-word and compact quadgram features
  xor.py             single-byte and repeating-key XOR analysis
  classical.py       Caesar, affine, Vigenere and monoalphabetic substitution
  rsa.py             assumption-checked bounded RSA attacks
  transformations.py allow-listed explicit chains and bounded inverse-chain search
  z3_adapter.py      lazy optional Z3 capability and crib solver
  pipeline.py        coordinator, candidate ranking, provenance and flag syntax extraction
  __init__.py        compatibility API for previous crypto imports
```

The MCP keeps `analyze_crypto_text` and `analyze_rsa_parameters` and adds a general `analyze_crypto_challenge`, specific classical/repeating-XOR calls, an explicit chain tool, a bounded reverse/add/XOR search, and Z3 capability/crib calls. `run_ctf_investigation` invokes `analysis.investigate` through the authenticated local service. `get_challenge_context` retrieves persisted findings and evidence. The pipeline retains intermediate transform paths, SHA-256 values, scores, candidate parameters, and verification state. It never marks a flag verified from syntax or a statistical score.

## Cryptographic assumptions and verification

RSA values are validated against record count, size, exponent and ciphertext bounds. Shared factors are only used for decryption when both factors pass a probable-prime check. Common-modulus recovery requires equal moduli, coprime exponents, invertible ciphertexts as needed, and successful re-encryption under both records. Wiener recovery validates the recovered factorization and re-encryption. Håstad recovery requires enough pairwise-coprime moduli sharing the same small exponent, an exact integer root, and successful modular verification against every selected ciphertext. A small public exponent alone is reported as a condition, not a vulnerability; direct recovery is reported only for an exact unpadded integer root.

The current monoalphabetic solver first uses a bounded common-word pattern constraint search, then a deterministic simulated-annealing fallback scored with a compact embedded quadgram/unigram model. It is useful on many English CTF texts but is not a substitute for a large language corpus and can fail on short or atypical text. Repeating-XOR byte mode requires a crib and explicit key length because ciphertext-only binary plaintext has no universal language score.

## Source-transcribed CTF regression fixtures

The local copies of the original XOR Hero, Snake Charmer, and The Vantage Signal challenge archives were not found. Fixtures under `tests/fixtures/` are explicitly source-transcribed from public write-ups and are not represented as original challenge files. The XOR Hero regression tests generic encoding and key ranking without hardcoding the reference key/plaintext in production. Snake Charmer tests a bounded reverse/add/XOR search against its source-transcribed byte array. The Vantage Signal fixture validates the individual generalized classical transformations with test-only reference parameters; it does not claim that the engine inferred the write-up's full flavor-text chain automatically.

The local Python environment was inspected and does not currently provide `z3`, Pillow, Scapy, PyShark, or ExifRead. No packages were installed for Phase 8 or this expansion. `crypto.z3.status` and `crypto.z3.solve_xor_crib` are registered but report `unsupported` when Z3 is unavailable. The installed native utility discovery is maintained separately from analysis capability: finding `objdump.exe` does not mean disassembly has been connected to the analysis workflow.

## Specialist engine status

| Engine | Status | Next implementation boundary |
| --- | --- | --- |
| Crypto | MVP functional | Add tested substitution solving and optional Z3 constraints |
| Forensics | MVP functional | Add maintained EXIF/image/packet parsers behind bounded APIs and fixture tests |
| Reverse Engineering | Static MVP | ELF/PE sections/symbols/imports/exports, APK inventory, Unity metadata header, and bounded objdump; no decompilation/CFG/full metadata |
| Pwn | Static triage MVP | Source hints and PE/ELF mitigation header indicators; no exploit/ROP/runtime validation |
| Web | Offline source MVP | HTML/routes/cookie clues and optional HS256 verification with supplied key; active testing unavailable |
| Misc | Text/signature MVP | Polyglot clues, invisible Unicode, byte-aligned binary text; QR/audio/OCR/stego unavailable |

Unknown and unimplemented operations return `success: false`, `status: unsupported`, and empty findings. The registry in `ctf_solver/analysis/registry.py` is the authoritative analysis-operation list. Findings remain leads and unverified. The investigator selects typed operations, optionally runs validated objdump via the supervisor, deduplicates by operation and SHA-256, records evidence/history, and permits capped evidence-to-Crypto handoffs. In-process Python parsers cannot be forcibly preempted; their deadline is cooperative.

## Windows platform boundary

The analysis engines use Python standard-library APIs and do not require Linux, WSL2, Docker, or third-party Python packages. Optional GNU objdump is called only through a validated executable path and argument array. ZIP intake is isolated under authenticated session workspaces and enforces traversal, link/reparse metadata, duplicate-path, entry count, expanded size, individual file, compression ratio, and nesting limits. File-analysis input is resolved beneath the session workspace and limited to 128 MiB. The service binds only to loopback and requires its local bearer token except for the minimal health probe.

Future integrations should be registered as typed operations that discover and validate an explicit Windows executable path, pass an argument array with `shell=False`, enforce time/output limits, and return unsupported when the executable or tested operation is unavailable. Linux-only tools should remain optional adapters; WSL2/Docker are neither installed nor required by these MVP engines.

## Local service security

The service binds only to loopback and rejects non-loopback bind arguments. Every endpoint except the health probe requires a high-entropy bearer token stored below `%LOCALAPPDATA%\\CTF-Solver`. The MCP client reads that local token and sends it in the Authorization header. The service maps authenticated requests to one fixed local principal; MCP-supplied user IDs do not authorize access. Session IDs are random UUIDs and are insufficient by themselves to access data.

Session workspaces are isolated beneath the configured application data root. Artifact names must be normalized relative paths. Drive prefixes, UNC paths, traversal components, and link parents are rejected. Storage and upload limits are configurable; sessions expire and cleanup runs periodically. Workspace paths are never returned by the API. On Windows, the token is protected with current-user DPAPI; session metadata enables restart recovery and orphan cleanup. These measures are for a single-user local application, not a remotely exposed service.
