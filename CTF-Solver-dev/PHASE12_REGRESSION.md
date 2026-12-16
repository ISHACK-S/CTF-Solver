# Phase 12 regression and capability report

## Artifact provenance

The checkout and workspace were searched for challenge-named captures, images, executables, APKs, Unity archives, and metadata. No original challenge artifacts for the eight named challenges were found. The only binary file in the local challenge methodology folder was an unrelated `identity_crisis_image.png`.

Local write-ups are present under `../Challenges/Methodology/`:

| Challenge | Local reference | Original artifact here? | Regression status |
| --- | --- | --- | --- |
| Wiretap Whiskers | `wiretap_whiskers_wu.txt` | No `wiretap.pcap` | Synthetic segmented HTTP PCAP test only |
| WORD.EXE | `word_exe_wu.txt` | No `forsaken_pc.pcapng` or `server_recording.pcapng` | Synthetic USBPcap PCAPNG extraction and differential tests only |
| Snapshot Secrets | `snapshot_secrets_wu.txt` | No `postcard.jpg` | Synthetic EXIF UserComment JPEG test only |
| Strings Attached | `strings_attached_wu.txt` | No PE executable | Synthetic PE tables and objdump tests only |
| Super Over APK | `Super Over APK WU.md` | No `msd.apk` | APK/ELF/native library inventory logic tested synthetically; cipher solver unsupported |
| Timmy on Wheels | `Timmy on Wheels (Rev, Medium) – Wri.txt` | No Unity ZIP, executable, or `global-metadata.dat` | Metadata magic/version recognition only; actual Unity/asset analysis unsupported |
| Snake Charmer | `snake_charmer_wu.txt` | No original Python challenge file | Existing source-transcribed regression tests retained; no original artifact validation |
| The Vantage Signal | `The Vantage Signal Write-Up.txt` | No original `challenge.txt` | Existing source-transcribed transformation tests retained; automatic full-chain recovery not established |

Public references for the forensic/reverse-engineering challenge descriptions include [Wiretap Whiskers](https://happycppd.github.io/NxTWebsite/writeups/wiretap-whiskers.html), [WORD.EXE](https://happycppd.github.io/NxTWebsite/writeups/word-exe.html), [Snapshot Secrets](https://happycppd.github.io/NxTWebsite/writeups/snapshot-secrets.html), [Strings Attached](https://happycppd.github.io/NxTWebsite/writeups/strings-attached.html), [Super Over APK](https://happycppd.github.io/NxTWebsite/writeups/super-over-apk.html), and [Timmy on Wheels](https://happycppd.github.io/NxTWebsite/writeups/timmy-on-wheels.html). They are write-ups, not downloadable challenge artifacts in this workspace.

The local WORD.EXE notes and the public write-up's prose differ in how they describe subtraction direction; its worked numeric example computes player usage minus reference usage. The differential routine follows that arithmetic and exposes candidate bytes only. Without the original paired captures, this does not validate the challenge solve.

## Capability matrix

Statuses distinguish implemented code from evidence actually tested.

| Area | Implemented | Tested synthetically | Tested against original | Independent verification | Remaining limits |
| --- | --- | --- | --- | --- | --- |
| Crypto | Existing bounded encodings, XOR, classical ciphers, RSA, transforms | Yes; prior synthetic and source-transcribed fixtures retained | No | Existing exact mathematical checks only; no new reference challenge verified | No new phase 12 cipher recovered |
| Forensics: EXIF/PNG | TIFF/EXIF IFD tags including UserComment, PNG chunk inventory and CRC checks | Yes | No | Parser structure and CRCs only | Not all vendor MakerNote formats; no external ExifTool comparison |
| Forensics: PCAP | Ethernet/IPv4 TCP payload reconstruction; readable HTTP strings and form bodies | Yes, including split payload | No | No challenge server/checker | Limited IPv4/Ethernet; no IPv6 TCP, IP fragment reassembly, TLS, full HTTP framing, retransmit conflict resolution |
| Forensics: PCAPNG/HID | SHB/IDB/EPB reading and USBPcap keyboard report extraction; paired report comparison | Yes, including through MCP intake | No | Candidate report bytes only | No USB descriptor interpretation, endpoint/device selection parameters, timestamp alignment, or capture pairing heuristics |
| Reverse Engineering | PE sections/imports/exports, ELF sections/symbols, ASCII/UTF-16LE strings, APK ZIP inventory/native library list, IL2CPP metadata header; bounded GNU objdump disassembly | Yes | No | ObjDump tool version and analysis execution tested on a synthetic PE | Binary Android XML, JNI method mapping, full IL2CPP tables/assets, decompilation, CFG/function recovery unsupported; parsers are bounded partial implementations |
| Pwn | Prior source pattern triage; PE/ELF mitigation header indicators now exposed | Yes for headers/source patterns | No | No exploit or runtime mitigation validation | No stack layout/heap model, ROP discovery, exploit generation, or debugger loop |
| Web | Offline HTML forms/routes/cookie strings, source heuristics, JWT payload decode and optional HS256 verification with supplied key | Yes | No | HMAC comparison tested using synthetic key/token | No HTTP target testing; no explicit authorization workflow, cookie jar/session analysis, RS/ES JWT verification, or general JS AST/dataflow analysis |
| Misc | Signature/polyglot clue scan, invisible Unicode, binary text candidates | Yes | No | No challenge-level checker | QR/barcode, OCR, audio/spectrogram, steganography extraction unsupported |
| Orchestration | Multi-label dispatch; bounded single-pass evidence-to-Crypto handoff; finding dedupe and history | Yes, including authenticated MCP workflow | No | Handoff tests only | Cross-engine evidence semantics are heuristic; no persistent loop scheduler or tool-execution plans |

## Implemented changes

- Extended `ctf_solver/analysis/forensics.py` with a bounded TIFF/EXIF reader, PNG chunk CRC inventory, PCAPNG block reader, IPv4/TCP stream reassembly, HTTP body extraction, USBPcap report extraction, and paired HID report comparison.
- Extended `ctf_solver/analysis/reverse_engineering.py` with PE import/export parsing, ELF section/symbol and mitigation-header parsing, APK entry/native-library inventory, and IL2CPP global metadata header recognition.
- Added bounded static `objdump` integration through the argument-array execution engine. The current machine's GNU objdump `--version` probe succeeded; analysis is limited to the first 64 KiB and a 20-second timeout. Challenge binaries are parsed, not executed.
- Added optional HS256 JWT validation when a challenge-provided key is supplied. No key guessing is performed; payload-only JWT output stays marked unverified.
- Added a one-pass, capped evidence-to-Crypto handoff from Forensics, Reverse Engineering, and Web. Handoff candidates are hashed in logs and are not recursively redispatched.
- Added `compare_usb_hid_captures` and `disassemble_ctf_artifact` MCP tools.
- Improved nested ZIP reconnaissance with recursion, per-entry/aggregate expansion limits, compression-ratio checks, and content-signature detection.

No package installations were made. On this machine, GNU objdump was executable and its version was observed as GNU Binutils 2.45. Wireshark/tshark, ExifTool, Ghidra, radare2, JADX, and apktool were not found on PATH during this phase; the added standard-library parsers do not depend on them.

## Test results

The existing 54 tests were retained. The complete suite now has **64 passing tests**. New synthetic coverage exercises EXIF UserComment decoding, TCP segmentation and HTTP body recovery, PCAPNG USB report parsing, paired HID differential output through MCP, PE import/export tables, APK and IL2CPP identification, objdump invocation through MCP, HS256 validation, and Web-to-Crypto handoff. `compileall` also completed successfully.
