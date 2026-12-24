"""Bounded, evidence-driven investigation over artifacts in one session workspace."""
from __future__ import annotations

import hashlib
import json
import re
import stat
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .orchestrator import ENGINES, classify_file
from .reverse_engineering import build_artifact_relationships

REGISTERED_STEP_OPERATIONS = {
    "crypto.text", "crypto.plan", "crypto.pipeline", "crypto.classical", "crypto.rsa",
    "crypto.xor.repeating", "crypto.prng", "crypto.modern.inspect", "crypto.source.inspect",
    "crypto.hash.identify_verify", "forensics.file", "forensics.hid.compare", "reverse_engineering.file",
    "reverse_engineering.disassemble", "reverse_engineering.native_tools", "reverse_engineering.bash_recon",
    "pwn.file", "web.file", "misc.file",
}
DEFAULT_BUDGETS = {
    "max_iterations": 32,
    "max_operations_per_artifact": 4,
    "max_execution_seconds": 90,
    "max_subprocess_output_bytes": 65536,
    "max_generated_artifacts": 4,
    "max_nested_processing_depth": 2,
    "max_evidence_handoff_bytes": 32768,
    "max_web_seconds": 45,
    "max_browser_actions": 16,
    "max_http_requests": 8,
    "max_response_body_bytes": 262144,
}
_BUDGET_BOUNDS = {
    "max_iterations": (1, 128),
    "max_operations_per_artifact": (1, 12),
    "max_execution_seconds": (1, 300),
    "max_subprocess_output_bytes": (1024, 1024 * 1024),
    "max_generated_artifacts": (1, 32),
    "max_nested_processing_depth": (0, 3),
    "max_evidence_handoff_bytes": (256, 256 * 1024),
    "max_web_seconds": (1, 120),
    "max_browser_actions": (1, 64),
    "max_http_requests": (1, 32),
    "max_response_body_bytes": (1024, 1024 * 1024),
}
_FLAG = re.compile(r"(?i)(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[!-~]{1,256}\}")
_ENCODED = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/=_-]{16,2048}(?![A-Za-z0-9])")


def normalize_budgets(value: object) -> dict[str, int]:
    if value is None:
        return dict(DEFAULT_BUDGETS)
    if not isinstance(value, dict) or set(value) - set(DEFAULT_BUDGETS):
        raise ValueError("budgets must contain only documented integer limits")
    result = dict(DEFAULT_BUDGETS)
    for name, raw in value.items():
        low, high = _BUDGET_BOUNDS[name]
        if type(raw) is not int or not low <= raw <= high:
            raise ValueError(f"{name} must be an integer from {low} through {high}")
        result[name] = raw
    return result


def run_investigation(workspace: Path, parameters: dict[str, Any], execute: Any,
                      available: Any = None, *, web_runtime: dict[str, Any] | None = None) -> dict[str, Any]:
    """Plan and run only registered static analysis operations.

    `execute` is the registry's typed dispatcher; no command strings are accepted.
    A handoff is represented as bounded in-memory text and is never materialized
    as an arbitrary filesystem artifact.
    """
    if not isinstance(parameters, dict):
        return _error("invalid_arguments", "investigation parameters must be an object")
    try:
        budgets = normalize_budgets(parameters.get("budgets"))
        requested_files = parameters.get("filenames")
        requested_engines = parameters.get("engines")
        target_url = parameters.get("target_url")
        candidate_verifier_sha256 = parameters.get("candidate_verifier_sha256")
        if candidate_verifier_sha256 is not None and (not isinstance(candidate_verifier_sha256, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", candidate_verifier_sha256)):
            raise ValueError("candidate_verifier_sha256 must be a 64-character SHA-256 digest")
        if target_url is not None and (not isinstance(target_url, str) or len(target_url) > 2048):
            raise ValueError("target_url must be a URL string of at most 2048 characters")
        investigation_id = str(uuid.UUID(parameters["investigation_id"])) if parameters.get("investigation_id") else str(uuid.uuid4())
        cancellation_event = parameters.get("_cancellation_event")
        if cancellation_event is not None and not isinstance(cancellation_event, threading.Event):
            raise ValueError("invalid internal cancellation token")
        if requested_files is not None and (
            not isinstance(requested_files, list)
            or any(not isinstance(name, str) for name in requested_files)
        ):
            raise ValueError("filenames must be a list of relative artifact paths")
        if requested_engines is not None and (
            not isinstance(requested_engines, list)
            or any(not isinstance(name, str) for name in requested_engines)
            or not set(requested_engines) <= ENGINES
            or not requested_engines
        ):
            raise ValueError("engines must be a list of supported specialist names")
    except ValueError as error:
        return _error("invalid_arguments", str(error))

    started = time.monotonic()
    root = workspace.resolve(strict=True)
    try:
        files, depth_skipped = _inventory(root, requested_files, budgets["max_nested_processing_depth"])
    except (OSError, ValueError) as error:
        return _error("invalid_arguments", str(error))
    if not files and not target_url:
        return _error("invalid_arguments", "session contains no eligible challenge artifacts")

    selected = set(requested_engines or ENGINES)
    if target_url and "web" not in selected:
        return _error("invalid_arguments", "target_url investigations require the web engine")
    from .registry import ANALYSIS_OPERATIONS
    allowed_operations = REGISTERED_STEP_OPERATIONS & set(ANALYSIS_OPERATIONS)
    trace: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    hypotheses: dict[str, dict[str, Any]] = {}
    candidates: dict[str, dict[str, Any]] = {}
    visited: set[tuple[str, str, str]] = set()
    completed_operations: set[str] = set()
    completed_actions: set[tuple[str, str]] = set()
    artifact_operations: dict[str, int] = {}
    available = available or (lambda operation: operation in REGISTERED_STEP_OPERATIONS and operation != "reverse_engineering.disassemble")
    queue = _initial_plan(root, files, selected, available)
    queued: set[tuple[str, str, str]] = set()
    operation_states: list[dict[str, Any]] = []
    for action in queue:
        queued.add(_action_key(action))
        operation_states.append({"operation_id": action.get("operation_id"), "operation": action["operation"],
                                 "source_file": action["source_file"], "state": "queued", "transitions": ["queued"]})
        _propose_hypothesis(hypotheses, action, "Artifact type and available registered analyzer")

    stopping_reason = "operation_queue_exhausted"
    inventory_categories = sorted({category for item in files for category in item["categories"]} | ({"web"} if target_url else set()))
    iterations = 0
    while queue and iterations < budgets["max_iterations"]:
        if cancellation_event and cancellation_event.is_set():
            stopping_reason = "cancelled"
            for pending in queue:
                row = next((item for item in operation_states if item.get("operation") == pending["operation"] and item.get("source_file") == pending["source_file"] and item.get("state") == "queued"), None)
                if row is None:
                    row = {"operation": pending["operation"], "source_file": pending["source_file"], "transitions": ["queued"]}
                    operation_states.append(row)
                row["state"] = "cancelled"; row["transitions"].append("cancelled")
            queue.clear()
            break
        if time.monotonic() - started >= budgets["max_execution_seconds"]:
            stopping_reason = "execution_time_budget_exhausted"
            break
        # Highest-priority evidence handoffs are inserted at the front; the queue
        # remains deterministic for equally ranked artifact-driven operations.
        action = queue.pop(0)
        required_operation = action.get("requires_operation_id")
        if required_operation and required_operation not in completed_operations:
            _record_rejection(trace, action, "required parent operation did not complete")
            _set_state(operation_states, action, "failed", "dependency_failed")
            continue
        required_action = action.get("requires_operation")
        if required_action and (action["source_file"], required_action) not in completed_actions:
            _record_rejection(trace, action, "required prerequisite operation did not complete")
            _set_state(operation_states, action, "failed", "dependency_failed")
            continue
        key = _action_key(action)
        if key in visited:
            continue
        file_id, operation, input_digest = key
        if operation not in allowed_operations:
            # Defensive invariant: planner output can never become a shell command.
            stopping_reason = "planner_operation_not_registered"
            break
        state_row = next((row for row in operation_states if row.get("operation") == operation and row.get("source_file") == action["source_file"] and row.get("state") == "queued"), None)
        if state_row is None:
            state_row = {"operation": operation, "source_file": action["source_file"], "state": "queued", "transitions": ["queued"]}
            operation_states.append(state_row)
        state_row["operation_id"] = action.get("operation_id")
        state_row["state"] = "running"
        state_row["transitions"].append("running")
        if artifact_operations.get(file_id, 0) >= budgets["max_operations_per_artifact"]:
            _record_rejection(trace, action, "per-artifact operation budget exhausted")
            _set_state(operation_states, action, "failed", "operation_budget_exhausted")
            continue
        visited.add(key)
        action["operation_id"] = f"{investigation_id}:{iterations + 1}"
        artifact_operations[file_id] = artifact_operations.get(file_id, 0) + 1
        iterations += 1
        hypothesis = _propose_hypothesis(hypotheses, action, action["rationale"])
        hypothesis["status"] = "under_investigation"
        timestamp = _now()
        op_started = time.monotonic()
        step_parameters = dict(action["parameters"])
        step_parameters["_remaining_seconds"] = max(.1, budgets["max_execution_seconds"] - (op_started - started))
        step_parameters["_output_limit_bytes"] = budgets["max_subprocess_output_bytes"]
        step_parameters["_cancellation_event"] = cancellation_event
        step_parameters["_candidate_verifier_sha256"] = candidate_verifier_sha256
        try:
            result = execute(operation, step_parameters)
        except Exception as error:
            result = {"success": False, "status": "analysis_error", "findings": [], "error": type(error).__name__}
        elapsed = time.monotonic() - op_started
        result = _bound_result(result, budgets["max_subprocess_output_bytes"],
                               candidate_verifier_sha256)
        step_findings = result.get("findings", []) if isinstance(result, dict) else []
        if not isinstance(step_findings, list):
            step_findings = []
        enriched: list[dict[str, Any]] = []
        for item in step_findings:
            if not _valid_finding(item):
                continue
            finding = dict(item)
            finding.setdefault("source_file", action["source_file"])
            finding.setdefault("engine", operation.split(".", 1)[0])
            finding["evidence_source"] = action["source_file"]
            finding["artifact_sha256"] = action["artifact_sha256"]
            finding["operation_id"] = f"{investigation_id}:{iterations}"
            finding["timestamp"] = timestamp
            finding.setdefault("supporting_findings", [])
            finding.setdefault("contradicting_findings", [])
            finding.setdefault("related_hypotheses", [hypothesis["hypothesis_id"]])
            finding["independently_reproduced"] = False
            enriched.append(finding)
        findings = _dedupe_findings(findings + enriched)
        step_success = bool(isinstance(result, dict) and result.get("success"))
        final_state = ("cancelled" if result.get("status") == "cancelled" else
                       "timed_out" if result.get("status") in {"timeout", "timed_out"} else
                       "completed" if step_success else "failed")
        state_row.update(state=final_state, duration_seconds=round(elapsed, 4), status=result.get("status"))
        state_row["transitions"].append(final_state)
        hypothesis["status"] = "supported" if enriched else ("rejected" if not step_success else "under_investigation")
        if enriched:
            hypothesis["supporting_findings"] = _dedupe(hypothesis["supporting_findings"] + [x.get("finding_id") or x["operation_id"] for x in enriched])
        trace.append({
            "iteration": iterations, "operation_id": f"{investigation_id}:{iterations}",
            "operation": operation, "source_file": action["source_file"],
            "artifact_sha256": action["artifact_sha256"], "input_sha256": input_digest,
            "timestamp": timestamp, "duration_seconds": round(elapsed, 4),
            "status": result.get("status", "failed") if isinstance(result, dict) else "malformed_result",
            "state": final_state,
            "success": step_success, "finding_count": len(enriched),
            "output_truncated": bool(result.get("output_truncated")) if isinstance(result, dict) else False,
            "handoff_from": action.get("handoff_from"), "hypothesis_id": hypothesis["hypothesis_id"],
            "strategy_evidence_files": action.get("strategy_evidence_files", [action["source_file"]]),
            "strategy_fingerprint": action.get("strategy_fingerprint"),
            "requires_operation_id": action.get("requires_operation_id"),
            "handoff_evidence_id": action.get("handoff_evidence_id"),
        })
        if step_success:
            completed_operations.add(f"{investigation_id}:{iterations}")
            completed_actions.add((action["source_file"], operation))
        _collect_candidates(candidates, result, action, operation)
        if isinstance(result, dict):
            for candidate_hypothesis in result.get("transformation_hypotheses", [])[:64]:
                if not isinstance(candidate_hypothesis, dict):
                    continue
                algorithm = candidate_hypothesis.get("transformation")
                if not isinstance(algorithm, str):
                    continue
                parameters_fingerprint = json.dumps(candidate_hypothesis.get("parameters", {}),
                                                    sort_keys=True, default=str)
                hypothesis_key = f"{action['source_file']}|{algorithm}|{parameters_fingerprint}"
                hypothesis_id = hashlib.sha256(hypothesis_key.encode()).hexdigest()[:16]
                status = "supported" if candidate_hypothesis.get("status") == "candidate_recovered" else "rejected"
                hypotheses.setdefault(hypothesis_key, {
                    "hypothesis_id": hypothesis_id,
                    "statement": f"{algorithm} may recover a flag-shaped value from {action['source_file']}",
                    "status": status, "rationale": "Bounded static byte transformation probe",
                    "supporting_findings": [f"{investigation_id}:{iterations}"] if status == "supported" else [],
                    "contradicting_findings": [f"{investigation_id}:{iterations}"] if status == "rejected" else [],
                    "related_operations": [operation], "evidence_source": action["source_file"],
                    "artifact_sha256": action["artifact_sha256"],
                    "parameters": candidate_hypothesis.get("parameters", {}),
                })

        if final_state == "cancelled" or (cancellation_event and cancellation_event.is_set()):
            stopping_reason = "cancelled"
            for pending in queue:
                _set_state(operation_states, pending, "cancelled", "cancelled")
            queue.clear()
            break
        if elapsed >= budgets["max_execution_seconds"] or time.monotonic() - started >= budgets["max_execution_seconds"]:
            stopping_reason = "execution_time_budget_exhausted"
            break

        handoffs = _handoff_actions(action, enriched, files, selected, budgets, queued, visited)
        if operation == "reverse_engineering.file":
            handoffs.extend(_reverse_engineering_actions(
                action, result, files, selected, available, queued, visited))
        if operation == "crypto.plan":
            handoffs.extend(_crypto_strategy_actions(action, result, files, selected, budgets, queued, visited))
        for handoff in handoffs:
            handoff_key = _action_key(handoff)
            if handoff_key in queued or handoff_key in visited:
                continue
            queued.add(handoff_key)
            _propose_hypothesis(hypotheses, handoff, handoff["rationale"])
            # Preserve evidence ranking: repeated insert(0, ...) reversed
            # planner priority and could run a weaker, slower fallback first.
            queue.append(handoff)
        if handoffs:
            pending_handoffs = [item for item in queue if item.get("handoff_from")]
            other_pending = [item for item in queue if not item.get("handoff_from")]
            queue = pending_handoffs + other_pending

    live_web: dict[str, Any] | None = None
    live_candidate: dict[str, Any] | None = None
    if target_url:
        if web_runtime is None:
            return _error("scope_blocked", "live Web investigation requires an authorized service runtime")
        if cancellation_event and cancellation_event.is_set():
            stopping_reason = "cancelled"
        elif time.monotonic() - started >= budgets["max_execution_seconds"]:
            stopping_reason = "execution_time_budget_exhausted"
        else:
            from .live_web import investigate_web
            web_budgets = dict(budgets)
            web_budgets["max_web_seconds"] = min(budgets["max_web_seconds"],
                max(1, int(budgets["max_execution_seconds"] - (time.monotonic() - started))))
            try:
                live_web = investigate_web(target_url, web_runtime, web_budgets, cancellation_event,
                    headless=parameters.get("headless", True))
            except Exception as error:
                live_web = {"success": False, "status": "analysis_error", "error": type(error).__name__,
                    "actions": [], "findings": [], "hypotheses": [], "candidate_flags": [],
                    "verification": {"status": "not_attempted"}}
            findings = _dedupe_findings(findings + live_web.get("findings", []))
            for index, action in enumerate(live_web.get("actions", []), 1):
                trace.append({"iteration": iterations + index, "operation_id": f"{investigation_id}:web:{index}",
                    "operation": action.get("operation", "web.unknown"), "source_file": action.get("url", target_url),
                    "timestamp": _now(), "duration_seconds": None, "status": action.get("status", "completed"),
                    "state": "completed" if action.get("status") not in {"failed", "cancelled"} else action.get("status"),
                    "success": action.get("status") not in {"failed", "cancelled"}, "finding_count": 0,
                    "evidence_source": action.get("evidence_source")})
            for item in live_web.get("hypotheses", []):
                hypotheses[item.get("hypothesis_id", str(uuid.uuid4()))] = item
            if live_web.get("candidate_flags"):
                live_candidate = {**live_web["candidate_flags"][0], "source": "authorized_live_web",
                    "evidence_source": live_web.get("target")}
            if live_web.get("status") == "cancelled": stopping_reason = "cancelled"
            elif live_web.get("status") == "budget_exhausted": stopping_reason = "web_budget_exhausted"
            elif live_web.get("verification", {}).get("status") == "independently_verified":
                stopping_reason = "web_candidate_independently_verified"

    if stopping_reason == "cancelled":
        pass
    elif queue and iterations >= budgets["max_iterations"]:
        stopping_reason = "iteration_budget_exhausted"
    elif not queue and iterations == 0 and not target_url:
        stopping_reason = "no_registered_operations_for_artifacts"
    elif not queue and candidates:
        stopping_reason = "candidate_found_investigation_completed_unverified"

    _mark_independent_candidates(candidates, trace)
    verifier_used = False
    expected_digest = candidate_verifier_sha256.lower() if candidate_verifier_sha256 is not None else None
    for candidate in candidates.values():
        if expected_digest is not None:
            actual_digest = hashlib.sha256(candidate["value"].encode("utf-8")).hexdigest()
            if actual_digest == expected_digest:
                candidate["challenge_verifier_verified"] = True
                candidate["verification_status"] = "challenge-verified"
                candidate["status"] = "challenge-verified"
                candidate["verification_evidence"] = {"method": "caller_supplied_sha256", "candidate_sha256": actual_digest}
                verifier_used = True
        candidate["lifecycle"] = ["discovered"] + (["decoded"] if candidate.get("evidence_sources") else [])
        if candidate.get("flag_format_status") == "valid": candidate["lifecycle"].append("structurally_validated")
        if candidate.get("independently_reproduced"): candidate["lifecycle"].append("independently_reproduced")
        if candidate.get("challenge_verifier_verified"): candidate["lifecycle"].append("challenge-verified")
    candidate_flags = list(candidates.values()) + ([live_candidate] if live_candidate else [])
    from ..checkers import discover_checkers
    checker_candidates = discover_checkers(root, [item["path"] for item in files])
    report = {
        "success": True,
        "status": "cancelled" if stopping_reason == "cancelled" else ("completed" if not stopping_reason.endswith("exhausted") else "budget_exhausted"),
        "investigation_id": investigation_id,
        "classification": inventory_categories,
        "inventory": files,
        "artifact_relationships": build_artifact_relationships(files),
        "skipped_artifacts": depth_skipped,
        "operations_performed": trace,
        "operation_states": operation_states,
        "findings": findings,
        "hypothesis_updates": list(hypotheses.values()),
        "rejected_approaches": [
            {"operation": item.get("operation"), "source_file": item.get("source_file"),
             "status": item.get("status"), "reason": item.get("reason")}
            for item in trace if item.get("status") == "not_run"
        ],
        "cross_engine_handoffs": [item for item in trace if item.get("handoff_from")],
        "candidate_flags": candidate_flags,
        "verification_status": ((live_web or {}).get("verification", {}).get("status", "unverified")
            if live_web else ("challenge-verified" if verifier_used else "unverified")),
        "web_investigation": live_web,
        "stopping_reason": stopping_reason,
        "budget": budgets,
        "generated_artifacts": [f"Reports/Investigation-{investigation_id}.json"],
        "elapsed_seconds": round(time.monotonic() - started, 4),
        "checker_lifecycle": {"candidates": checker_candidates, "approval_supported": False,
            "execution_supported": False, "reason": "Challenge-provided checkers are untrusted executable code; this version does not execute them."},
    }
    report["report_reference"] = f"Reports/Investigation-{investigation_id}.json"
    storage_quota = parameters.get("_storage_quota_bytes", 512 * 1024 * 1024)
    if type(storage_quota) is not int or storage_quota < 0:
        return _error("invalid_arguments", "invalid service storage quota")
    try:
        report_path = _write_report(root, investigation_id, report, storage_quota)
    except ValueError as error:
        return _error("quota_exceeded" if "quota" in str(error) else "storage_error", str(error))
    report["report_reference"] = report_path
    return report


def _inventory(root: Path, requested: list[str] | None, max_nested_depth: int) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    candidates = requested if requested is not None else [
        path.relative_to(root).as_posix() for path in root.rglob("*")
        if path.is_file() and not path.is_symlink() and path.name != ".session.json"
        and not (path.relative_to(root).parts[0].lower() == "reports" if path.relative_to(root).parts else False)
    ]
    if len(candidates) > 256:
        raise ValueError("challenge exceeds analysis file count limit")
    result = []
    skipped = []
    total = 0
    for relative in candidates:
        normalized = relative.replace("\\", "/")
        if not normalized or normalized.startswith("/") or ":" in normalized or any(part in {"", ".", ".."} for part in normalized.split("/")):
            raise ValueError("artifact path must be relative and normalized")
        nested_depth = sum(part.lower().endswith("_extracted") for part in normalized.split("/")[:-1])
        if nested_depth > max_nested_depth:
            skipped.append({"filename": normalized, "reason": "maximum nested extraction depth exceeded"})
            continue
        lexical_path = root / Path(*normalized.split("/"))
        cursor = lexical_path
        while cursor != root and root in cursor.parents:
            if _is_reparse_or_symlink(cursor):
                raise ValueError("symbolic links and reparse points are not valid investigation artifacts")
            cursor = cursor.parent
        path = lexical_path.resolve(strict=True)
        if root not in path.parents or not path.is_file():
            raise ValueError("artifact path is outside the challenge workspace or is not a regular file")
        size = path.stat().st_size
        total += size
        if size > 32 * 1024 * 1024 or total > 256 * 1024 * 1024:
            raise ValueError("challenge exceeds analysis size limits")
        item = classify_file(path, normalized)
        item["binary_format"] = item["format"]
        item["format"] = _format_hint(path, item["header_hex"])
        result.append(item)
    return result, skipped


def _format_hint(path: Path, header_hex: str) -> str:
    head = bytes.fromhex(header_hex)
    if head.startswith(b"\x7fELF"): return "elf"
    if head.startswith(b"MZ"): return "pe_or_dos"
    if path.suffix.lower() == ".apk": return "apk"
    if path.suffix.lower() == ".jar": return "jar"
    if head.startswith(b"dex\n"): return "dex"
    if head.startswith(b"\xca\xfe\xba\xbe"): return "java_class"
    if head.startswith((b"\xaf\x1b\xb1\xfa", b"\xfa\xb1\x1b\xaf")): return "unity_metadata"
    if head.startswith(b"PK\x03\x04"): return "zip_or_apk"
    if head.startswith(b"\x89PNG\r\n\x1a\n"): return "png"
    if head.startswith(b"\xff\xd8\xff"): return "jpeg"
    if head.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a")): return "pcap_or_pcapng"
    if path.suffix.lower() in {".html", ".htm"}: return "html"
    if path.suffix.lower() == ".js": return "javascript"
    if path.suffix.lower() == ".apk": return "apk"
    return "text_or_unknown"


def _initial_plan(root: Path, files: list[dict[str, Any]], selected: set[str], available: Any) -> list[dict[str, Any]]:
    actions = []
    for item in files:
        categories = set(item["categories"])
        path = item["path"]
        digest = item["sha256"]
        applicable: list[tuple[str, str]] = []
        if "forensics" in categories: applicable.append(("forensics.file", "recognized forensic signature or archive type"))
        if "reverse_engineering" in categories: applicable.append(("reverse_engineering.file", "executable, APK, or native binary signature/type"))
        binary_format = item.get("binary_format", item["format"])
        if binary_format in {"ELF", "PE", "DOTNET"} and "reverse_engineering" in selected and available("reverse_engineering.native_tools"):
            applicable.append(("reverse_engineering.native_tools", "GNU binutils capability is registered and available for bounded static output"))
        if (binary_format == "ELF" and "reverse_engineering" in selected
                and available("reverse_engineering.bash_recon")
                and not available("reverse_engineering.native_tools")):
            applicable.append(("reverse_engineering.bash_recon", "fixed Bash workflow is available as the bounded ELF inspection fallback"))
        if "pwn" in categories and path.lower().endswith((".c", ".h", ".cpp", ".cc", ".rs")):
            applicable.append(("pwn.file", "source code is eligible for static pwn triage"))
        if "web" in categories: applicable.append(("web.file", "web source or response indicators are present"))
        if categories == {"misc"}: applicable.append(("misc.file", "no more specific specialist category matched"))
        for operation, rationale in applicable:
            engine = "crypto" if operation == "crypto.text" else operation.split(".", 1)[0]
            if engine not in selected:
                continue
            parameters = {"filename": path} if operation != "crypto.text" else {"text": _read_text(root / Path(*path.split("/"))), "source_file": path}
            if operation == "crypto.text" and not parameters["text"]:
                continue
            priority = {"forensics.file": 100 if item["format"] in {"pcap_or_pcapng", "zip_or_apk"} else 75,
                        "reverse_engineering.file": max(70, int(item.get("priority", 70))),
                        "reverse_engineering.native_tools": 83,
                        "web.file": 90, "crypto.text": 85, "pwn.file": 65, "misc.file": 40}.get(operation, 20)
            action = _make_action(item, operation, parameters, rationale, digest, priority=priority)
            if operation in {"reverse_engineering.disassemble", "reverse_engineering.native_tools", "reverse_engineering.bash_recon"}:
                action["requires_operation"] = "reverse_engineering.file"
                action["requires_source_file"] = path
            actions.append(action)
    if "forensics" in selected:
        captures = [item for item in files if Path(item["path"]).suffix.lower() in {".pcap", ".pcapng"}]
        if len(captures) == 2:
            captures.sort(key=lambda row: row["path"].lower())
            player = next((row for row in captures if "player" in row["path"].lower()), captures[0])
            reference = next((row for row in captures if row is not player and "reference" in row["path"].lower()),
                             next(row for row in captures if row is not player))
            actions.append(_make_action(player, "forensics.hid.compare",
                {"player_filename": player["path"], "reference_filename": reference["path"]},
                "Exactly two authorized capture artifacts are available for a bounded USB HID differential comparison",
                hashlib.sha256((player["sha256"] + reference["sha256"]).encode()).hexdigest(),
                priority=88, evidence_files=[player["path"], reference["path"]]))
    crypto_inputs = [item for item in files if item["size"] <= 256 * 1024 and
        ("crypto" in item["categories"] or Path(item["path"]).suffix.lower() in
         {".txt", ".json", ".rsa", ".cipher", ".enc", ".bin", ".dat", ".crib", ".known", ".hint", ".py", ".js", ".c", ".cc", ".cpp", ".java", ".rs"})]
    if "crypto" in selected and crypto_inputs:
        crypto_inputs = sorted(crypto_inputs, key=lambda row: (row["path"], row["sha256"]))[:64]
        anchor = crypto_inputs[0]
        combined = hashlib.sha256("|".join(item["sha256"] for item in crypto_inputs).encode()).hexdigest()
        actions.append(_make_action(anchor, "crypto.plan", {"filenames": [item["path"] for item in crypto_inputs]},
            "Inspect the bounded artifact set and rank only evidence-supported cryptographic strategies",
            combined, priority=89, evidence_files=[item["path"] for item in crypto_inputs]))
    return sorted(actions, key=lambda action: (-action["priority"], action["source_file"], action["operation"]))


def _crypto_strategy_actions(action: dict[str, Any], result: Any, files: list[dict[str, Any]],
                             selected: set[str], budgets: dict[str, int],
                             queued: set[tuple[str, str, str]], visited: set[tuple[str, str, str]]) -> list[dict[str, Any]]:
    if not isinstance(result, dict) or not isinstance(result.get("recommendations"), list):
        return []
    by_path = {row["path"]: row for row in files}
    output = []
    for item in result["recommendations"][:4]:
        if not isinstance(item, dict): continue
        operation, parameters = item.get("operation"), item.get("parameters")
        if operation not in REGISTERED_STEP_OPERATIONS or not str(operation).startswith("crypto.") or not isinstance(parameters, dict):
            continue
        source = parameters.get("source_file", action["source_file"])
        if not isinstance(source, str) or source not in by_path:
            continue
        engine = str(operation).split(".", 1)[0]
        if engine not in selected: continue
        digest = str(item.get("input_fingerprint", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            digest = hashlib.sha256(json.dumps(parameters, sort_keys=True, default=str).encode()).hexdigest()
        candidate = _make_action(by_path[source], operation, parameters,
            str(item.get("rationale", "Crypto evidence planner recommendation")), digest,
            priority=int(float(item.get("evidence_score", .5)) * 100),
            handoff_from="crypto_planner", requires_operation_id=action.get("operation_id"),
            strategy_evidence_files=item.get("evidence_files", [source]),
            strategy_fingerprint=digest)
        key = _action_key(candidate)
        if key in queued or key in visited or any(_action_key(row) == key for row in output): continue
        output.append(candidate)
    return output


def _read_text(path: Path) -> str:
    try:
        data = path.read_bytes()[:65536]
    except OSError:
        return ""
    if not data or b"\x00" in data:
        return ""
    text = data.decode("utf-8", "replace")
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if printable / max(1, len(text)) >= .85 else ""


def _make_action(item: dict[str, Any], operation: str, parameters: dict[str, Any], rationale: str, digest: str, **extra: Any) -> dict[str, Any]:
    return {"file_id": item["path"], "source_file": item["path"], "artifact_sha256": item["sha256"],
            "operation": operation, "parameters": parameters, "rationale": rationale,
            "input_sha256": digest, **extra}


def _action_key(action: dict[str, Any]) -> tuple[str, str, str]:
    return action["file_id"], action["operation"], action["input_sha256"]


def _handoff_actions(action: dict[str, Any], findings: list[dict[str, Any]], files: list[dict[str, Any]], selected: set[str], budgets: dict[str, int], queued: set[tuple[str, str, str]], visited: set[tuple[str, str, str]]) -> list[dict[str, Any]]:
    producer = action["operation"].split(".", 1)[0]
    if producer not in {"forensics", "reverse_engineering", "web", "misc"} or "crypto" not in selected:
        return []
    output = []
    seen_values: set[str] = set()
    used = 0
    for finding in findings:
        for value in _leaf_strings(finding.get("evidence", {})):
            for candidate in _ENCODED.findall(value):
                # Preserve Base64 padding and URL-safe alphabet characters; the
                # previous strip() removed valid '=' padding and broke decoding.
                if re.fullmatch(r"(?i)(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})", candidate):
                    continue
                if len(candidate) < 16 or candidate in seen_values:
                    continue
                encoded = candidate.encode("utf-8")
                if used + len(encoded) > budgets["max_evidence_handoff_bytes"]:
                    return output
                seen_values.add(candidate); used += len(encoded)
                item = next(row for row in files if row["path"] == action["source_file"])
                handoff = _make_action(item, "crypto.text", {"text": candidate, "source_file": action["source_file"]},
                    f"{producer} produced an encoded-looking value in finding evidence", hashlib.sha256(encoded).hexdigest(),
                    handoff_from=producer, handoff_evidence_id=finding.get("finding_id") or action.get("operation_id"),
                    requires_operation_id=action.get("operation_id"), priority=110)
                if _action_key(handoff) not in queued and _action_key(handoff) not in visited:
                    output.append(handoff)
    return output


def _reverse_engineering_actions(action: dict[str, Any], result: Any,
                                 files: list[dict[str, Any]], selected: set[str],
                                 available: Any,
                                 queued: set[tuple[str, str, str]],
                                 visited: set[tuple[str, str, str]]) -> list[dict[str, Any]]:
    if "reverse_engineering" not in selected or not isinstance(result, dict) or not result.get("success"):
        return []
    artifact = next((item for item in files if item["path"] == action["source_file"]), None)
    if not artifact or artifact.get("binary_format") not in {"PE", "DOTNET", "ELF"}:
        return []
    if not available("reverse_engineering.disassemble"):
        return []
    evidence = " ".join(_leaf_strings(result.get("findings", []))).lower()
    markers = ("flag", "password", "correct", "incorrect", "wrong", "validate",
               "verify", "xor", "secret", "serial", "compare", "authentication")
    matched = [marker for marker in markers if marker in evidence]
    if not matched:
        return []
    digest = hashlib.sha256(
        (artifact["sha256"] + "|validation-cues|" + "|".join(matched)).encode()
    ).hexdigest()
    follow_up = _make_action(
        artifact, "reverse_engineering.disassemble", {"filename": artifact["path"]},
        "Static strings or symbols suggest a validation routine; inspect bounded disassembly next",
        digest, priority=105, handoff_from="reverse_engineering",
        handoff_evidence_id=action.get("operation_id"),
        requires_operation_id=action.get("operation_id"),
        requires_operation="reverse_engineering.file",
        strategy_evidence_files=[artifact["path"]],
        strategy_fingerprint=digest,
    )
    return [] if _action_key(follow_up) in queued or _action_key(follow_up) in visited else [follow_up]


def _leaf_strings(value: Any, limit: int = 200) -> list[str]:
    output: list[str] = []
    def visit(node: Any) -> None:
        if len(output) >= limit: return
        if isinstance(node, str): output.append(node[:4096])
        elif isinstance(node, dict):
            for key, child in list(node.items())[:100]: visit(child)
        elif isinstance(node, list):
            for child in node[:100]: visit(child)
    visit(value)
    return output


def _valid_finding(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if not isinstance(value.get("evidence", {}), dict):
        return False
    confidence = value.get("confidence")
    if confidence is not None and (type(confidence) not in (int, float) or not 0 <= confidence <= 1):
        return False
    return all(isinstance(value.get(key, ""), str) for key in ("description", "analysis_method", "source_file")) and bool(value.get("description")) and bool(value.get("analysis_method"))


def _propose_hypothesis(store: dict[str, dict[str, Any]], action: dict[str, Any], rationale: str) -> dict[str, Any]:
    key = f"{action['source_file']}|{action['operation']}|{action['input_sha256']}"
    if key not in store:
        store[key] = {"hypothesis_id": hashlib.sha256(key.encode()).hexdigest()[:16], "statement": f"{action['operation']} may reveal useful evidence in {action['source_file']}", "status": "proposed", "rationale": rationale, "supporting_findings": [], "contradicting_findings": [], "related_operations": [action["operation"]], "evidence_source": action["source_file"], "artifact_sha256": action["artifact_sha256"]}
    return store[key]


def _collect_candidates(store: dict[str, dict[str, Any]], result: Any, action: dict[str, Any], operation: str) -> None:
    if not isinstance(result, dict): return
    for candidate in result.get("candidate_flags", []):
        if not isinstance(candidate, dict) or not isinstance(candidate.get("value"), str): continue
        value = candidate["value"]
        record = store.setdefault(value, {"value": value, "source_file": candidate.get("source_file", action["source_file"]), "evidence_sources": [], "candidate_extracted": True, "flag_format_status": "valid" if _FLAG.fullmatch(value) else "not_validated", "independently_reproduced": False, "challenge_checker_verified": False, "verification_status": "unverified"})
        record["evidence_sources"].append({
            "operation": operation, "artifact_sha256": action["artifact_sha256"],
            "timestamp": _now(), "confidence": candidate.get("confidence"),
            "analysis_method": candidate.get("analysis_method"),
            "transformation": candidate.get("transformation"),
            "parameters": candidate.get("parameters", {}),
            "offset": candidate.get("offset"),
        })
        if candidate.get("transformation"):
            record.setdefault("candidate_transformations", []).append({
                "transformation": candidate["transformation"],
                "parameters": candidate.get("parameters", {}),
                "artifact_sha256": action["artifact_sha256"],
                "verification_status": "unverified",
            })


def _mark_independent_candidates(candidates: dict[str, dict[str, Any]], trace: list[dict[str, Any]]) -> None:
    del trace
    for item in candidates.values():
        distinct_engines = {str(e.get("operation", "")).split(".", 1)[0] for e in item["evidence_sources"]}
        item["independently_reproduced"] = len(distinct_engines) > 1
        item["status"] = "independently_reproduced" if item["independently_reproduced"] else ("format_validated_candidate" if item["flag_format_status"] == "valid" else "candidate_extracted")


def _bound_result(result: Any, byte_limit: int,
                  candidate_verifier_sha256: str | None = None) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {"success": False, "status": "malformed_result", "findings": [], "error": "operation returned a non-object result"}
    compact = json.dumps(result, ensure_ascii=True, default=str)
    if len(compact.encode("utf-8")) <= byte_limit:
        return result
    result = json.loads(json.dumps(result, default=str))
    for key in ("findings", "candidate_flags", "candidates"):
        if not isinstance(result.get(key), list):
            continue
        values = result[key]
        kept = values[:32]
        if key == "candidate_flags" and candidate_verifier_sha256:
            verified = next((item for item in values
                if isinstance(item, dict) and isinstance(item.get("value"), str)
                and hashlib.sha256(item["value"].encode("utf-8")).hexdigest()
                == candidate_verifier_sha256.lower()), None)
            if verified is not None and all(item.get("value") != verified["value"]
                                            for item in kept if isinstance(item, dict)):
                kept = kept[:31] + [verified]
        result[key] = kept
    result["output_truncated"] = True
    limit = max(128, byte_limit // 8)
    _truncate_strings(result, limit)
    while len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > byte_limit and result.get("findings"):
        result["findings"].pop()
    if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > byte_limit:
        return {"success": bool(result.get("success")), "status": result.get("status", "analyzed"), "findings": [], "candidate_flags": [], "output_truncated": True}
    return result


def _truncate_strings(value: Any, limit: int) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and len(child.encode("utf-8", "replace")) > limit:
                value[key] = child[:limit] + "…[truncated]"
            else: _truncate_strings(child, limit)
    elif isinstance(value, list):
        for child in value: _truncate_strings(child, limit)


def _write_report(root: Path, investigation_id: str, report: dict[str, Any], storage_quota: int) -> str:
    serialized = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    used = sum(path.stat().st_size for path in root.rglob("*") if path.is_file() and not path.is_symlink())
    if used + len(serialized) > storage_quota:
        raise ValueError("session storage quota exceeded while saving investigation report")
    directory = root / "Reports"
    if (directory.exists() or directory.is_symlink()) and _is_reparse_or_symlink(directory):
        raise ValueError("report directory must not be a symbolic link or reparse point")
    directory.mkdir(exist_ok=True)
    if root not in directory.resolve().parents:
        raise ValueError("report directory escapes session workspace")
    path = directory / f"Investigation-{investigation_id}.json"
    with path.open("x", encoding="utf-8") as stream:
        stream.write(serialized.decode("utf-8"))
    return path.relative_to(root).as_posix()


def _is_reparse_or_symlink(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    reparse_attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(info, "st_file_attributes", 0) & reparse_attribute)


def _record_rejection(trace: list[dict[str, Any]], action: dict[str, Any], reason: str) -> None:
    trace.append({"operation": action["operation"], "source_file": action["source_file"], "status": "not_run", "reason": reason})


def _set_state(states: list[dict[str, Any]], action: dict[str, Any], state: str, status: str) -> None:
    row = next((item for item in states if item.get("operation") == action["operation"] and item.get("source_file") == action["source_file"] and item.get("state") == "queued"), None)
    if row is None:
        row = {"operation": action["operation"], "source_file": action["source_file"], "transitions": ["queued"]}
        states.append(row)
    row.update(state=state, status=status)
    row.setdefault("transitions", ["queued"]).append(state)


def _dedupe(values: list[Any]) -> list[Any]:
    return list(dict.fromkeys(values))


def _dedupe_findings(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output = []; seen = set()
    for item in values:
        key = (item.get("analysis_method"), item.get("source_file"), json.dumps(item.get("evidence"), sort_keys=True, default=str))
        if key not in seen: seen.add(key); output.append(item)
    return output


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _error(status: str, message: str) -> dict[str, Any]:
    return {"success": False, "status": status, "findings": [], "candidate_flags": [], "error": message}
