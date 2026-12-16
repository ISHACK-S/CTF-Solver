# Phase 16 — Advanced Windows forensics

## Delivered

The existing authenticated `analyze_forensic_artifact` MCP tool now dispatches artifact-matched native operations through the Phase 14 supervisor. PCAP/PCAPNG invokes TShark and optional `capinfos`; JPEG/PNG invokes ExifTool; ZIP invokes 7-Zip listing. Optional archive integrity testing is explicit (`verify_archive=true`), restricted to 32 MiB, and does not extract. Archive file extraction remains exclusively in the existing safe intake path. No archive password guessing is implemented.

External findings carry the source artifact name and SHA-256, utility/operation, structured parsed evidence, evidence location, confidence and completeness status. ExifTool `SourceFile` paths are removed from metadata output. TCP streams use TShark `follow,tcp,ascii`; associated frames, stream ID and TShark analysis anomaly frames are retained. Completeness is `not_proven_complete` or `anomaly_indicators_present`; the engine never treats an absence of reported anomaly flags as proof of capture completeness.

TShark field extraction aggregates packet and protocol counts, endpoints/conversations, DNS, HTTP, TLS SNI, TCP stream identifiers and USB HID data fields where supported by the installed dissector. It follows at most eight discovered TCP streams in one artifact operation. The existing dependency-free parser remains available and is explicitly marked best-effort rather than full TCP reassembly.

7-Zip parses technical listing output into entry names, declared sizes, packed sizes, CRCs, encryption flags and folder markers. It does not extract. Its optional integrity test runs only against the supervisor-staged archive with resource limits and does not attempt passwords.

## Current host tool status

See [the machine-specific toolchain JSON](Reports/Toolchain-20261215-144959.json) and [Markdown](Reports/Toolchain-20261215-144959.md). At audit time, TShark, `capinfos`, ExifTool and 7-Zip were registered but their executables were not found; version probes and real utility-operation smoke tests therefore returned `unsupported`. Windows tool installation was not attempted: the Winget catalog searches produced no output and were stopped after 20 seconds. No network settings were changed and no alternate installer was silently substituted.

When package connectivity is restored, the minimal Windows-native installation order is: Wireshark/TShark (offline capture parsing; Npcap is not required to read stored captures), ExifTool, then 7-Zip. If Wireshark setup requests an administrator action for Npcap/live capture, decline that optional component unless live capture is separately authorized. After each install, re-run `write_toolchain_report` and require both version and benign fixture operation checks before enabling the adapter.

## Safety and limitations

- All utilities are invoked by the existing Windows supervisor using explicit executable paths and argument arrays. No shell is used.
- Network capture analysis is offline; no live interfaces or remote hosts are contacted.
- TShark field extraction depends on the installed dissector fields. It does not promise TLS plaintext, complete TCP streams, every DNS encoding, all HTTP bodies, or every USB HID report layout.
- HID records preserve frame references and raw decoded data when TShark exposes it. Keyboard text reconstruction still depends on a known report format; descriptor-independent decoding is not claimed.
- ExifTool integration is structured and supports its available metadata groups, but it is unavailable on this host and has not been exercised against the real utility. Built-in EXIF support remains selected TIFF tags, not complete MakerNotes support.
- The safe extractor remains the only extraction mechanism. ZIP Slip, quotas, entry limits, ratio limits, nested-depth limits and link/reparse protections are unchanged.
- No original Wiretap Whiskers, WORD.EXE, Snapshot Secrets or Pressure Cooker artifacts were present or tested. Regression cases are synthetic only; no flags or challenge solutions are claimed.

## Tests

New parser tests validate ExifTool JSON, invalid JSON, TShark field aggregation, TCP-follow extraction, and 7-Zip technical listings. Forensics tests cover malformed PCAP global headers, JPEG trailer signatures, encrypted ZIP flags without extraction, planner dispatch, and existing HID/network/archive behavior. MCP integration invokes the same authenticated forensics tool against synthetic PNG, PCAPNG and ZIP artifacts and checks either a real successful operation or a structured unsupported status. The complete suite passed: **104 tests**.
