# Phase 13 — Iterative investigation engine

## Status and boundaries

`analysis.investigate` is an iterative controller over the existing six Python specialist analyzers. It plans from session-owned artifact signatures, extensions, content, and category; runs only statically registered analysis operations; records per-operation evidence and hypothesis updates; and writes a JSON report inside the session workspace. It never accepts command text and does not run uploaded binaries or checker scripts.

The MCP tool is `run_ctf_investigation`. It sends the typed request over the existing authenticated loopback service. Its output includes an investigation ID, initial multi-label classification and inventory, operation trace, findings, hypothesis updates, handoffs, candidate lifecycle, stop reason, budget values, and a session-relative report reference. The report is downloadable through the existing `download_session_artifact` tool.

## Operation planning and loop

Initial planning identifies actual supported format clues and makes deterministic, priority-ranked actions:

| Input evidence | Registered operation |
| --- | --- |
| ZIP, image, PCAP/PCAPNG, or other recognized forensic artifact | `forensics.file` |
| ELF, PE-like executable, APK, or native library | `reverse_engineering.file` |
| Source code or executable eligible for static pwn triage | `pwn.file` |
| HTML/JavaScript or matching offline web-source indicators | `web.file` |
| Readable text/cipher file | `crypto.text` |
| Otherwise unclassified artifact | `misc.file` |

The action queue orders higher-value recognizable formats first. Every step is checked against both the planner allowlist and `ANALYSIS_OPERATIONS`. Actions are deduplicated by relative artifact identity, operation name, and input SHA-256. Per-artifact operation counts and the global iteration cap prevent repeated analysis. A specialist can emit at most bounded text evidence into a handoff. Current actionable cross-domain routing is encoded-looking evidence from Forensics, Reverse Engineering, Web, or Misc into Crypto. The handoff records the producing operation, evidence reference, source artifact hash, and derived input hash. Crypto does not recursively hand evidence back, so the current graph terminates.

This is a rule-based planner, not an LLM-generated plan. Specialist heuristics and classification can miss relevant operations; unsupported tools are not silently invoked. The six initial step operations do not currently invoke a subprocess.

## Budgets

Callers may pass a `budgets` object. Omitted values use:

| Limit | Default | Accepted range |
| --- | ---: | ---: |
| `max_iterations` | 32 | 1–128 |
| `max_operations_per_artifact` | 4 | 1–12 |
| `max_execution_seconds` | 90 | 1–300 |
| `max_subprocess_output_bytes` | 65,536 | 1,024–1,048,576 |
| `max_generated_artifacts` | 4 | 1–32 |
| `max_nested_processing_depth` | 2 | 0–3 |
| `max_evidence_handoff_bytes` | 32,768 | 256–262,144 |

Files remain bounded to 256 artifacts, 32 MiB per file, and 256 MiB aggregate. Nested depth currently applies to session paths produced by the intake extractor (ancestor directory names ending in `_extracted`). The engine generates one report and no derived evidence files; the generated-artifact budget is reserved for that report and future derived outputs. Operation results are bounded by the configured output byte value. No subprocess operation is scheduled by this version, so that output setting currently caps operation-result payloads rather than a child process stream.

The wall-clock limit for synchronous Python analyzer calls is cooperative and cannot interrupt a parser while that call is in progress. The optional external `objdump` operation now runs through the Windows process supervisor, which applies Job Object process, memory, CPU-time and lifetime limits. This is a resource-control boundary, not a filesystem or network sandbox, so it does not make arbitrary uploaded code safe to execute.

## Evidence and hypotheses

Each accepted finding is annotated with evidence source, artifact SHA-256, operation ID, UTC timestamp, engine, confidence as reported by the specialist, related hypothesis IDs, and an independent-reproduction indicator. Invalid finding shapes are discarded rather than treated as support. Evidence remains associated with its originating artifact even when bounded text is passed to Crypto.

Hypotheses progress from `proposed` to `under_investigation`; findings make them `supported`, a failed operation makes the operation hypothesis `rejected`, and a successful analyzer with no relevant finding leaves it `under_investigation`. The implementation does not infer contradiction from absence of findings. No checker currently resolves a hypothesis. A `supported` heuristic hypothesis is not proof.

The service persists the completed investigation report, finding evidence, hypothesis updates, and top-level analysis history in the owning session's context. The report is also saved to `Reports/Investigation-<UUID>.json`; generated report names are unique and opened without overwriting an existing file.

## Candidate lifecycle and checker safety

The report separates:

- `candidate_extracted`: a specialist returned a flag-shaped candidate.
- `flag_format_status`: whether the candidate matches the generic flag syntax pattern. This validates shape only.
- `independently_reproduced`: the same candidate was returned by more than one distinct specialist engine.
- `challenge_checker_verified`: always false in this release.
- `verification_status`: always `unverified` in this release.

Independent engine agreement remains corroboration, not checker verification. Running a challenge-supplied checker is unsupported because it is executable challenge code, and the current Windows service has no filesystem or network sandbox suitable for it. The report explicitly records this blocker rather than trying to run it with ordinary process timeouts. See [Phase 14 execution isolation](PHASE14_EXECUTION_ISOLATION.md) for the supervisor's verified scope and limits.

## Synthetic end-to-end regression

`tests/test_mcp_integration.py::McpRuntimeIntegrationTests.test_mcp_discovery_and_synthetic_archive_workflow` uses a generated ZIP containing synthetic text, image metadata, nested ZIP, harmless executable-shaped data, USBPcap-shaped data, and an HTML page with a harmless encoded marker. Through the in-memory MCP client and an authenticated loopback service, it:

1. Initializes MCP and discovers `run_ctf_investigation`.
2. Creates a session and uploads/intakes the synthetic ZIP.
3. Calls the iterative MCP tool with Web and Crypto selected.
4. Checks that Web runs first and its evidence causes one Crypto operation.
5. Checks the report exists in the owning workspace and can be downloaded through MCP.
6. Checks persisted session context contains the completed investigation and verification remains `unverified`.

Additional tests cover priority/type planning, candidate status, iteration budget stop, no-candidate stop, duplicate handoff prevention, malformed findings, failed operations, argument bounds, and path traversal. This validates synthetic behavior only; no original L3m0n challenge artifact was used, and no real challenge solution or flag is claimed.

## Current gaps

- Priority scoring is fixed and heuristic, not learned from prior success or calibrated by challenge family.
- The dependency graph currently supports only a capped one-way handoff into Crypto; URL-to-offline-Web derived artifacts, archive-password trials, disassembly chaining, and richer Pwn-to-RE handoffs are not implemented.
- `contradicted` and `resolved` are representable lifecycle states, but no current analyzer/checker emits enough trusted evidence to set them.
- Checker execution and hard cancellation of an in-process Python analyzer are unsupported. The registered objdump step is available only when a validated executable and Windows Job Object supervisor are available; it is not a general subprocess facility.
- Original challenge-artifact regression coverage remains absent as recorded in [PHASE12_REGRESSION.md](PHASE12_REGRESSION.md).
