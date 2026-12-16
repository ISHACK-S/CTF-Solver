"""Typed, bounded forensic adapters over registered supervisor operations."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .models import make_finding

_TCP_ANOMALIES = ("tcp.analysis.lost_segment", "tcp.analysis.retransmission", "tcp.analysis.out_of_order", "tcp.analysis.duplicate_ack")


def analyze_with_native_tools(path: Path, source_name: str, workspace: Path, *, verify_archive: bool = False,
                              cancellation_event=None) -> dict[str, Any]:
    """Run only artifact-matched tools; unavailable integrations stay explicit."""
    from ..registry import discover_engine
    from .forensics import _detect_type

    artifact = path.resolve(strict=True)
    data = artifact.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    file_type = _detect_type(data[:8192])
    engine = discover_engine()
    attempts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    if file_type in {"JPEG", "PNG"}:
        result = engine.run("exiftool.inspect", {"path": str(artifact)}, workspace_root=workspace,
                            cancellation_event=cancellation_event)
        attempt = _attempt("exiftool.inspect", result)
        attempts.append(attempt)
        metadata, error = parse_exiftool_json(str(result.get("stdout", ""))) if result.get("success") else (None, None)
        if metadata is not None:
            keys = list(metadata)
            groups = {key.split(":", 1)[0] for key in keys if ":" in key}
            gps_keys = [key for key in keys if "GPS" in key.upper()]
            comments = {key: value for key, value in metadata.items() if "USERCOMMENT" in key.upper() or "COMMENT" in key.upper()}
            previews = [key for key in keys if any(token in key.lower() for token in ("thumbnail", "preview", "embeddedimage"))]
            evidence = {"source_utility": "ExifTool", "operation": "exiftool.inspect", "artifact_sha256": digest,
                        "metadata": metadata, "metadata_field_count": len(keys), "metadata_groups": sorted(groups),
                        "gps_metadata_present": bool(gps_keys), "gps_field_names": gps_keys,
                        "user_comments": comments, "preview_related_fields": previews,
                        "notable_fields_are_indicators_only": True, "completeness": "complete_tool_json" if not attempt.get("output_truncated") else "truncated"}
            finding = make_finding("Extracted structured image metadata with ExifTool", evidence, source_name,
                                   "exiftool_json_metadata", .98, "Review location, comments, timestamps, software and preview fields in challenge context").to_dict()
            finding.update({"artifact_sha256": digest, "evidence_location": {"artifact": source_name, "tag_names": keys[:500]},
                            "completeness": evidence["completeness"], "limitations": ["Tag presence alone does not establish tampering or maliciousness"]})
            findings.append(finding)
        elif error:
            attempt["parse_error"] = error

    if file_type == "PCAP":
        capture_op = "capinfos.summary" if engine.capabilities.get("capinfos") and engine.capabilities["capinfos"].supported else None
        if capture_op:
            result = engine.run(capture_op, {"path": str(artifact)}, workspace_root=workspace, cancellation_event=cancellation_event)
            attempts.append(_attempt(capture_op, result))
            if result.get("success"):
                metadata = parse_capinfos(str(result.get("stdout", "")))
                findings.append(_finding("Summarized capture metadata with capinfos", source_name, digest, capture_op,
                                         "wireshark_capinfos", metadata, .98, "Compare the capture time range and packet count with challenge context"))

        if engine.capabilities.get("tshark") and engine.capabilities["tshark"].supported:
            result = engine.run("tshark.capture.fields", {"path": str(artifact)}, workspace_root=workspace,
                                cancellation_event=cancellation_event)
            attempts.append(_attempt("tshark.capture.fields", result))
            if result.get("success"):
                capture = parse_tshark_fields(str(result.get("stdout", "")))
                findings.append(_finding("Parsed packet, protocol, endpoint, DNS, HTTP and TLS fields with TShark",
                                         source_name, digest, "tshark.capture.fields", capture, .98,
                                         "Review selected conversations and protocol data; field extraction does not prove stream completeness"))
                if capture["usb_hid_reports"]:
                    evidence = {"source_utility": "TShark", "operation": "tshark.capture.fields", "artifact_sha256": digest,
                                "reports": capture["usb_hid_reports"], "report_count": len(capture["usb_hid_reports"]),
                                "completeness": "decoded_reports_only", "limitations": ["HID interpretation depends on capture link type and dissector support; no keyboard text is claimed"]}
                    findings.append(_finding("Extracted USB HID report candidates with TShark", source_name, digest,
                                             "tshark_usb_hid_report_extraction", evidence, .85,
                                             "Confirm report descriptor and device type before decoding usages"))
                if capture["tcp_streams"]:
                    for stream in capture["tcp_streams"][:8]:
                        followed = engine.run("tshark.tcp.follow", {"path": str(artifact), "stream_id": stream["stream_id"]},
                                              workspace_root=workspace, cancellation_event=cancellation_event)
                        op_name = f"tshark.tcp.follow:{stream['stream_id']}"
                        attempts.append(_attempt(op_name, followed))
                        if not followed.get("success"):
                            continue
                        transcript = parse_tshark_follow(str(followed.get("stdout", "")))
                        anomalies = stream["anomaly_frames"]
                        completeness = "anomaly_indicators_present" if anomalies else "not_proven_complete"
                        evidence = {"source_utility": "TShark", "operation": "tshark.tcp.follow",
                                    "artifact_sha256": digest, "stream_id": stream["stream_id"],
                                    "frame_references": stream["frame_references"], "reassembled_payload_preview": transcript[:32768],
                                    "payload_sha256": hashlib.sha256(transcript.encode("latin1", "replace")).hexdigest(),
                                    "completeness": completeness, "anomaly_frames": anomalies,
                                    "method": "TShark follow,tcp,ascii stream reassembly", "credential_indicators": _credential_indicators(transcript)}
                        findings.append(_finding(f"Reconstructed TCP stream {stream['stream_id']} with TShark",
                                                 source_name, digest, op_name, "tshark_tcp_follow_reassembly", evidence, .9,
                                                 "Validate capture coverage and TCP analysis flags before relying on this stream"))
        else:
            attempts.append({"operation": "tshark.capture.fields", "status": "unsupported", "reason": "TShark executable is unavailable"})

    if file_type == "ZIP":
        result = engine.run("7zip.list", {"path": str(artifact)}, workspace_root=workspace, cancellation_event=cancellation_event)
        attempt = _attempt("7zip.list", result)
        attempts.append(attempt)
        if result.get("success"):
            entries = parse_7zip_listing(str(result.get("stdout", "")))
            evidence = {"source_utility": "7-Zip", "operation": "7zip.list", "artifact_sha256": digest,
                        "entries": entries, "entry_count": len(entries), "extraction_performed": False}
            findings.append(_finding("Inventoried archive entries with 7-Zip", source_name, digest,
                                     "7zip_archive_listing", evidence, .97,
                                     "Use the existing bounded safe intake extractor; 7-Zip listing does not extract files"))
        if verify_archive:
            if artifact.stat().st_size > 32 * 1024 * 1024:
                attempts.append({"operation": "7zip.test", "status": "blocked_size_limit", "error": "Archive integrity testing is limited to 32 MiB inputs"})
            else:
                tested = engine.run("7zip.test", {"path": str(artifact)}, workspace_root=workspace,
                                    cancellation_event=cancellation_event)
                attempts.append(_attempt("7zip.test", tested))
                if tested.get("success"):
                    output = str(tested.get("stdout", "")) + str(tested.get("stderr", ""))
                    ok = "Everything is Ok" in output
                    evidence = {"source_utility": "7-Zip", "operation": "7zip.test", "artifact_sha256": digest,
                                "integrity_test_passed": ok, "status": "passed" if ok else "indeterminate",
                                "encrypted_or_corrupt": not ok, "extraction_performed": False}
                    findings.append(_finding("Ran bounded 7-Zip archive integrity test", source_name, digest,
                                             "7zip_archive_integrity_test", evidence, .95 if ok else .6,
                                             "A failed test can indicate encryption or damage; do not brute-force without supplied evidence"))
    elif verify_archive:
        attempts.append({"operation": "7zip.test", "status": "not_applicable", "reason": "Artifact signature is not ZIP"})

    return {"operations_attempted": attempts, "findings": findings,
            "integrations": {"tshark": bool(engine.capabilities.get("tshark") and engine.capabilities["tshark"].supported),
                             "exiftool": bool(engine.capabilities.get("exiftool") and engine.capabilities["exiftool"].supported),
                             "7zip": bool(engine.capabilities.get("7zip") and engine.capabilities["7zip"].supported)},
            "verification_status": "unverified"}


def parse_exiftool_json(output: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        parsed = json.loads(output)
        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            return None, "ExifTool JSON must be a nonempty list of metadata objects"
        result = dict(parsed[0])
        result.pop("SourceFile", None)
        return result, None
    except (json.JSONDecodeError, TypeError) as error:
        return None, f"invalid ExifTool JSON: {error}"


def parse_tshark_fields(output: str) -> dict[str, Any]:
    reader = csv.DictReader(io.StringIO(output), delimiter="|", quotechar='"')
    rows = []
    for row in reader:
        if len(rows) >= 100000:
            break
        rows.append({key: (value or "") for key, value in row.items() if key is not None})
    protocol_counts: Counter[str] = Counter()
    endpoints: Counter[str] = Counter()
    conversations: Counter[tuple[str, str]] = Counter()
    streams: dict[int, dict[str, Any]] = {}
    dns: list[dict[str, Any]] = []
    http: list[dict[str, Any]] = []
    tls: list[dict[str, Any]] = []
    usb_hid: list[dict[str, Any]] = []
    frame_count = 0
    for row in rows:
        frame = _int(row.get("frame.number"))
        frame_count += bool(frame is not None)
        for protocol in row.get("frame.protocols", "").split(":"):
            if protocol: protocol_counts[protocol] += 1
        source = row.get("ip.src") or row.get("ipv6.src") or row.get("eth.src", "")
        destination = row.get("ip.dst") or row.get("ipv6.dst") or row.get("eth.dst", "")
        if source: endpoints[source] += 1
        if destination: endpoints[destination] += 1
        sport = row.get("tcp.srcport") or row.get("udp.srcport", "")
        dport = row.get("tcp.dstport") or row.get("udp.dstport", "")
        if source and destination:
            left, right = f"{source}:{sport}" if sport else source, f"{destination}:{dport}" if dport else destination
            conversations[tuple(sorted((left, right)))] += 1
        if row.get("dns.qry.name"):
            dns.append({"frame": frame, "query": row["dns.qry.name"], "is_response": row.get("dns.flags.response") == "1",
                        "answers": [x for x in (row.get("dns.a", "") + "," + row.get("dns.aaaa", "")).split(",") if x]})
        if row.get("http.request.method") or row.get("http.response.code"):
            http.append({"frame": frame, "method": row.get("http.request.method"), "host": row.get("http.host"),
                         "uri": row.get("http.request.uri"), "response_code": row.get("http.response.code"),
                         "authorization": row.get("http.authorization"), "cookie": row.get("http.cookie")})
        if row.get("tls.handshake.extensions_server_name"):
            tls.append({"frame": frame, "server_name": row["tls.handshake.extensions_server_name"]})
        hid_data = row.get("usbhid.data") or row.get("usb.capdata", "")
        if hid_data:
            usb_hid.append({"frame": frame, "device_address": row.get("usb.device_address"),
                            "endpoint_address": row.get("usb.endpoint_address"),
                            "report_id": row.get("usbhid.report_id"), "data": hid_data[:2048]})
        stream_id = _int(row.get("tcp.stream"))
        if stream_id is not None:
            item = streams.setdefault(stream_id, {"stream_id": stream_id, "frame_references": [], "anomaly_frames": [], "packet_count": 0, "payload_bytes": 0})
            if frame is not None and len(item["frame_references"]) < 2000: item["frame_references"].append(frame)
            item["packet_count"] += 1
            item["payload_bytes"] += _int(row.get("tcp.len")) or 0
            if any(row.get(key) for key in _TCP_ANOMALIES) and frame is not None and len(item["anomaly_frames"]) < 1000:
                item["anomaly_frames"].append(frame)
    return {"packet_count": frame_count, "protocol_hierarchy_counts": dict(protocol_counts),
            "endpoints": [{"address": key, "packet_references": value} for key, value in endpoints.most_common(500)],
            "conversations": [{"endpoints": list(key), "packet_count": value} for key, value in conversations.most_common(1000)],
            "dns_messages": dns[:5000], "http_messages": http[:5000], "tls_server_names": tls[:5000],
            "tcp_streams": [streams[key] for key in sorted(streams)], "usb_hid_reports": usb_hid[:10000],
            "truncated_by_parser": len(rows) >= 100000}


def parse_tshark_follow(output: str) -> str:
    payload = []
    for line in output.splitlines():
        if "|" not in line:
            continue
        parts = line.rsplit("|", 2)
        if len(parts) == 3 and re.match(r"^\s*[0-9a-fA-F]{8}\s", parts[0]):
            payload.append(parts[1])
    return "\n".join(payload)[:32768]


def parse_7zip_listing(output: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    current: dict[str, str] = {}
    for line in output.splitlines():
        if not line.strip():
            if "Path" in current and current["Path"] not in {"", "----------"}:
                entries.append(_archive_entry(current))
                if len(entries) >= 10000: break
            current = {}
            continue
        if " = " in line:
            key, value = line.split(" = ", 1)
            current[key.strip()] = value.strip()
    if len(entries) < 10000 and "Path" in current and current["Path"] not in {"", "----------"}:
        entries.append(_archive_entry(current))
    return entries[:10000]


def parse_capinfos(output: str) -> dict[str, str]:
    parsed = {}
    for line in output.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key.strip() and value.strip(): parsed[key.strip()] = value.strip()[:512]
    return parsed


def _archive_entry(row: dict[str, str]) -> dict[str, Any]:
    size = _int(row.get("Size"))
    return {"path": row.get("Path", "")[:1024], "size": size, "packed_size": _int(row.get("Packed Size")),
            "crc": row.get("CRC"), "encrypted": row.get("Encrypted", "-").lower() in {"+", "1", "yes"},
            "folder": row.get("Folder", "-").lower() in {"+", "1", "yes"}, "modified": row.get("Modified")}


def _credential_indicators(text: str) -> list[dict[str, str]]:
    patterns = ((r"(?i)(?:password|passwd|pwd)\s*[=:]\s*([^\s&]{1,128})", "password_like_value"),
                (r"(?i)(?:authorization|cookie|set-cookie)\s*:\s*([^\r\n]{1,256})", "http_credential_header"))
    results = []
    for pattern, label in patterns:
        for match in re.finditer(pattern, text):
            results.append({"type": label, "value": match.group(1)[:256]})
            if len(results) >= 50:return results
    return results


def _int(value: Any) -> int | None:
    try: return int(value) if value not in (None, "") else None
    except (ValueError, TypeError): return None


def _attempt(operation: str, result: dict[str, Any]) -> dict[str, Any]:
    return {"operation": operation, "status": result.get("status", "unknown"), "success": bool(result.get("success")),
            "return_code": result.get("return_code"), "duration_seconds": result.get("duration_seconds"),
            "output_truncated": bool(result.get("output_truncated")),
            "error": result.get("error") if not result.get("success") else None}


def _finding(description: str, source_name: str, digest: str, operation: str, method: str,
             evidence: dict[str, Any], confidence: float, next_step: str) -> dict[str, Any]:
    result = make_finding(description, evidence, source_name, method, confidence, next_step).to_dict()
    result.update({"artifact_sha256": digest, "operation_id": operation,
                   "evidence_location": evidence.get("evidence_location", {"artifact": source_name}),
                   "completeness": evidence.get("completeness", "structured_result"),
                   "limitations": evidence.get("limitations", [])})
    return result
