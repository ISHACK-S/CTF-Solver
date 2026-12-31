"""Loopback-only JSON service for the Windows-native execution engine."""

from __future__ import annotations

import argparse
import json
import os
import hmac
import base64
import threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from .application import CtfSolverApplication
from .composition import ApplicationComposition
from .contracts import (
    AppError,
    ArtifactDeleteRequest,
    ArtifactDownloadRequest,
    ArtifactListRequest,
    ArtifactUploadRequest,
    CreateSessionRequest,
    DeleteSessionRequest,
    ErrorKind,
    GetSessionRequest,
    ListSessionsRequest,
)
from .registry import discover_engine
from .rest_api import RestAPIAdapter
from .sessions import SessionStore
from .intake import inspect_challenge_archive, IntakeError
from .credentials import load_or_create_token
from .analysis.models import ChallengeContext
from .analysis.registry import run_analysis, ANALYSIS_OPERATION_POLICIES
from .analysis.active_web import (BrowserManager, ScopeError, SessionRateLimiter,
    TargetScope, TcpSessionManager, bounded_http_request, _redact_url)
import uuid


MAX_REQUEST_BYTES = int(os.environ.get("CTF_MAX_REQUEST_BYTES", 48 * 1024 * 1024))
MAX_WEB_REQUEST_BYTES = 2 * 1024 * 1024


def _load_or_create_token() -> str:
    state_root = os.environ.get("LOCALAPPDATA", os.path.join(os.path.expanduser("~"), "AppData", "Local"))
    token_path = os.path.join(state_root, "CTF-Solver", "service.token")
    return load_or_create_token(token_path)


def _operation_policy(operation: Any) -> dict[str, Any]:
    return {key: getattr(operation, key) for key in (
        "name", "tool", "timeout_seconds", "classification", "input_parameter",
        "argument_policy", "memory_limit_bytes", "process_limit", "output_limit_bytes",
        "output_file_limit", "output_disk_limit_bytes", "workspace_required",
        "network_requirement", "requires_network_isolation", "requires_filesystem_sandbox",
        "hard_limits_required", "enabled",
    )}


class ExecutionRequestHandler(BaseHTTPRequestHandler):
    engine = discover_engine()
    sessions = SessionStore()
    application: CtfSolverApplication | None = None
    composition: ApplicationComposition | None = None
    token = _load_or_create_token()
    active_investigations: dict[tuple[str, str], threading.Event] = {}
    investigation_lock = threading.RLock()
    server_version = "CTFSolver/1"
    browser_manager = BrowserManager()
    tcp_sessions = TcpSessionManager()
    network_limiter = SessionRateLimiter()

    @classmethod
    def configure_composition(cls, composition: ApplicationComposition) -> None:
        composition.configure_http_handler(cls)

    @classmethod
    def get_composition(cls) -> ApplicationComposition:
        if cls.composition is None:
            composition = ApplicationComposition(
                session_store=cls.sessions,
                engine=cls.engine,
                browser_manager=cls.browser_manager,
                tcp_sessions=cls.tcp_sessions,
                network_limiter=cls.network_limiter,
            )
            cls.configure_composition(composition)
        return cls.composition

    @classmethod
    def _cancel_session_work(cls, session_id: str) -> None:
        if cls.composition is not None:
            cls.composition.cancel_session_work(session_id)
            return
        with cls.investigation_lock:
            active = [key for key in cls.active_investigations if key[0] == session_id]
            for key in active:
                cls.active_investigations[key].set()
                cls.active_investigations.pop(key, None)
        cls.browser_manager.cancel_session(session_id)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        is_rest = path == "/api/v1" or path.startswith("/api/v1/")
        if path != "/health" and not self._authorized():
            if is_rest:
                self._write_rest_response(RestAPIAdapter._error_response(
                    ErrorKind.AUTHORIZATION_FAILED,
                    "Bearer token required",
                    status_code=401,
                ))
                return
            self._write_json(401, {"success": False, "status": "unauthorized", "error": "Bearer token required"})
            return
        if path == "/health":
            self._write_json(200, {"status": "healthy", "platform": "windows-native"})
            return
        if is_rest:
            self._write_rest_response(self.get_composition().rest_api.handle("GET", self.path))
            return
        if urlparse(self.path).path == "/api/capabilities":
            self._write_json(200, {
                "capabilities": [vars(capability) for capability in self.engine.capabilities.values()],
                "external_operations": [_operation_policy(operation) for operation in self.engine.operations.values()],
                "analysis_operations": ANALYSIS_OPERATION_POLICIES,
                "future_untrusted_operations": [{"name": "challenge.checker.execute", "classification": "untrusted",
                    "enabled": False, "requires_filesystem_sandbox": True, "requires_network_isolation": True,
                    "reason": "No approved untrusted-code isolation environment is available"}],
                "supervisor": self.engine.supervisor.capabilities,
                "active_network": {
                    "browser": self.browser_manager.capability(),
                    "tcp_backend": "bounded Python sockets",
                    "ncat_executable": self.engine.capabilities.get("ncat").executable if self.engine.capabilities.get("ncat") else None,
                    "ncat_interactive": False,
                    "ncat_interactive_reason": "ProcessSupervisor supports bounded one-shot processes only; interactive TCP uses the native Python socket backend",
                    "scope_enforcement": True,
                },
            })
            return
        if urlparse(self.path).path == "/api/tools/nmap":
            body = self._body_or_error()
            if body is not None:
                self._run_nmap_request(body.get("session_id"), body)
            return
        if urlparse(self.path).path == "/api/forensics/exiftool":
            body = self._body_or_error()
            if body is None: return
            try:
                with self.sessions.operation(str(body.get("session_id", "")), "local") as session:
                    workspace = Path(session["workspace"])
                    result = self.engine.run("exiftool.inspect", body, workspace_root=workspace)
            except KeyError:
                self._write_json(404, {"success": False, "status": "missing_session", "error": "Session not found or expired"})
                return
            self._write_json(200, result)
            return
        path = urlparse(self.path).path
        if path == "/api/sessions":
            if self.application is not None:
                try:
                    result = self.application.list_sessions(ListSessionsRequest())
                except AppError as error:
                    self._write_application_error(error)
                    return
                self._write_json(200, {"success": result.success, "sessions": result.sessions})
                return
            self._write_json(200, {"success": True, "sessions": self.sessions.list_for_owner("local")})
            return
        if path.startswith("/api/sessions/") and path.endswith("/artifacts"):
            session_id = path.split("/")[3]
            if self.application is not None:
                try:
                    result = self.application.list_artifacts(
                        ArtifactListRequest(session_id=session_id)
                    )
                except AppError as error:
                    self._write_application_error(error)
                    return
                self._write_json(200, {
                    "success": True,
                    "artifacts": [
                        {"filename": item.filename, "size": item.size}
                        for item in result.artifacts
                    ],
                })
                return
            result = self._session_call(lambda: self.sessions.list_artifacts(session_id, "local"))
            if result is not None:
                self._write_json(200, {"success": True, "artifacts": result})
            return
        if path.startswith("/api/sessions/"):
            session_id = path.split("/")[3]
            if self.application is not None:
                try:
                    record = self.application.get_session(
                        GetSessionRequest(session_id=session_id)
                    )
                except AppError as error:
                    self._write_application_error(error)
                    return
                suffix = path.split("/")[-1]
                if suffix == "context":
                    self._write_json(200, {
                        "success": True,
                        "session_id": record.session_id,
                        "challenge_context": record.challenge_context,
                        "active_web_history": record.active_web_history or [],
                    })
                else:
                    self._write_json(200, {
                        "success": True,
                        "session_id": record.session_id,
                        "created_at": record.created_at,
                        "challenge_context": record.challenge_context,
                    })
                return
            record = self.sessions.get(session_id, "local")
            if record:
                suffix = path.split("/")[-1]
                if suffix == "context":
                    self._write_json(200, {"success": True, "session_id": session_id,
                        "challenge_context": record["context"].get("challenge"),
                        "active_web_history": record["context"].get("active_web_history", [])[-100:]})
                else:
                    self._write_json(200, {"success": True, "session_id": session_id, "created_at": record["created"], "challenge_context": record["context"].get("challenge")})
            else:
                self._write_json(404, {"success": False, "status": "missing_session", "error": "Session not found or expired"})
            return
        self._write_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        is_rest = path == "/api/v1" or path.startswith("/api/v1/")
        if not self._authorized():
            if is_rest:
                self._write_rest_response(RestAPIAdapter._error_response(
                    ErrorKind.AUTHORIZATION_FAILED,
                    "Bearer token required",
                    status_code=401,
                ))
                return
            self._write_json(401, {"success": False, "status": "unauthorized", "error": "Bearer token required"})
            return
        if is_rest:
            rest_parts = path.strip("/").split("/")
            is_bodyless_cancel = (
                len(rest_parts) == 7
                and rest_parts[:3] == ["api", "v1", "sessions"]
                and rest_parts[4] == "investigations"
                and rest_parts[6] == "cancel"
                and self.headers.get("Content-Length", "0") == "0"
            )
            if is_bodyless_cancel:
                body = None
            else:
                try:
                    content_length = int(self.headers.get("Content-Length", "0"))
                    if content_length > MAX_REQUEST_BYTES:
                        self._write_rest_response(RestAPIAdapter._error_response(
                            ErrorKind.QUOTA_EXCEEDED,
                            "Request body exceeds the configured size limit",
                            status_code=413,
                        ))
                        return
                    body = self._read_json()
                except (ValueError, json.JSONDecodeError):
                    self._write_rest_response(RestAPIAdapter._error_response(
                        ErrorKind.INVALID_ARGUMENTS,
                        "Invalid JSON object or request size",
                        status_code=400,
                    ))
                    return
            self._write_rest_response(
                self.get_composition().rest_api.handle("POST", self.path, body)
            )
            return
        if path == "/api/tools/nmap":
            body = self._body_or_error()
            if body is not None:
                self._run_nmap_request(body.get("session_id"), body)
            return
        if path.startswith("/api/browser/"):
            body = self._body_or_error(MAX_WEB_REQUEST_BYTES)
            if body is None: return
            session_id = str(body.get("session_id", ""))
            operation = path.rsplit("/", 1)[-1].replace("-", "_")
            try:
                with self.sessions.operation(session_id, "local") as record:
                    scope = TargetScope.parse(record["context"].get("target_scope"))
                    self.network_limiter.check(session_id)
                    result = self.browser_manager.call(operation, session_id, body.get("browser_session_id"), scope=scope.public_dict(),
                        workspace=Path(record["workspace"]), **{k:v for k,v in body.items() if k not in {"session_id", "browser_session_id"}})
                    self._record_network_event(session_id, {"operation": f"browser.{operation}",
                        **{k: v for k, v in result.items() if k in {"status", "status_code", "artifact", "browser_session_id"}}})
                self._write_json(200, result)
            except ScopeError as error:
                self._write_json(403, {"success": False, "status": "scope_blocked", "error": str(error)})
            except KeyError as error:
                status = "missing_session" if error.args == ("session not found",) else "missing_browser"
                self._write_json(404, {"success": False, "status": status, "error": str(error)})
            except (ValueError, TypeError, TimeoutError) as error:
                self._write_json(400, {"success": False, "status": "invalid_arguments", "error": str(error)})
            except Exception as error:
                self._write_json(502, {"success": False, "status": "browser_error", "error": type(error).__name__})
            return
        if path.startswith("/api/web/"):
            body = self._body_or_error(MAX_WEB_REQUEST_BYTES)
            if body is None: return
            session_id = str(body.get("session_id", ""))
            try:
                with self.sessions.operation(session_id, "local") as record:
                    action = path.rsplit("/", 1)[-1]
                    self.network_limiter.check(session_id)
                    if action == "scope":
                        scope = TargetScope.parse(body.get("scope")).with_nmap_bindings()
                        self.sessions.update_context(session_id, "local", "target_scope", scope.public_dict())
                        self._record_network_event(session_id, {"operation": "scope", "status": "authorized_scope_recorded", "scope": scope.public_dict()})
                        self._write_json(200, {"success": True, "status": "authorized_scope_recorded", "scope": scope.public_dict()})
                        return
                    scope = TargetScope.parse(record["context"].get("target_scope"))
                    if action == "http":
                        method = body.get("method", "GET").upper()
                        if method in {"POST", "PUT", "PATCH", "DELETE"} and not scope.active_testing:
                            raise ScopeError("state-changing HTTP methods require explicit active_testing authorization")
                        result = bounded_http_request(scope, method, body.get("url", ""),
                            headers=body.get("headers"), json_body=body.get("json_body"), form=body.get("form"),
                            body=body.get("body"), timeout=body.get("timeout", 10), max_bytes=body.get("max_bytes", 1024*1024),
                            allow_delete=scope.active_testing, include_sensitive=body.get("include_sensitive", False))
                        self._record_network_event(session_id, {"operation": "http", "method": method, "url": _redact_url(result.get("url", "")),
                            "status_code": result.get("status_code"), "redirects": result.get("redirects", []), "body_bytes": result.get("body_bytes")})
                        self._write_json(200, result); return
                    if action == "tcp-connect":
                        result = self.tcp_sessions.connect(session_id, scope, body.get("host", ""), body.get("port"),
                            tls=body.get("tls", False), timeout=body.get("timeout", 5))
                    elif action == "tcp-send":
                        result = self.tcp_sessions.send(session_id, body.get("tcp_session_id", ""), text=body.get("text"), hex_data=body.get("hex_data"))
                    elif action == "tcp-receive":
                        result = self.tcp_sessions.receive(session_id, body.get("tcp_session_id", ""), body.get("timeout", 1), body.get("max_bytes", 8192))
                    elif action == "tcp-status":
                        result = self.tcp_sessions.status(session_id, body.get("tcp_session_id", ""))
                    elif action == "tcp-close":
                        result = self.tcp_sessions.close(session_id, body.get("tcp_session_id", ""))
                    else:
                        self._write_json(400, {"success": False, "status": "unsupported", "operation": action}); return
                    self._record_network_event(session_id, {"operation": action, **{k: v for k, v in result.items() if k in {"status", "status_code", "url", "bytes_sent", "bytes_received", "tcp_session_id"}}})
                    self._write_json(200, result)
            except ScopeError as error:
                self._write_json(403, {"success": False, "status": "scope_blocked", "error": str(error)})
            except KeyError as error:
                status = "missing_session" if error.args == ("session not found",) else "missing_tcp_session"
                message = "Session not found or expired" if status == "missing_session" else "TCP session not found"
                self._write_json(404, {"success": False, "status": status, "error": message})
            except (ValueError, TypeError) as error:
                self._write_json(400, {"success": False, "status": "invalid_arguments", "error": str(error)[:300]})
            except TimeoutError:
                self._write_json(504, {"success": False, "status": "network_timeout", "error": "network operation timed out"})
            except OSError as error:
                self._write_json(502, {"success": False, "status": "network_error", "error": type(error).__name__})
            return
        if path == "/api/investigations/cancel":
            body = self._body_or_error()
            if body is None: return
            session_id = str(body.get("session_id", ""))
            try:
                investigation_id = str(uuid.UUID(str(body.get("investigation_id", ""))))
            except ValueError:
                self._write_json(400, {"success": False, "status": "invalid_arguments", "error": "investigation_id must be a UUID"})
                return
            if not self.sessions.get(session_id, "local"):
                self._write_json(404, {"success": False, "status": "missing_session", "error": "Session not found or expired"})
                return
            with self.investigation_lock:
                cancellation = self.active_investigations.get((session_id, investigation_id))
                if cancellation is None:
                    self._write_json(200, {"success": False, "status": "not_running", "investigation_id": investigation_id})
                else:
                    cancellation.set()
                    self._write_json(200, {"success": True, "status": "cancellation_requested", "investigation_id": investigation_id})
            return
        if path == "/api/sessions":
            body = self._body_or_error()
            if body is None:
                return
            if self.application is not None:
                try:
                    session = self.application.create_session(CreateSessionRequest())
                except AppError as error:
                    self._write_application_error(error)
                    return
                self._write_json(201, {"success": True, "session_id": session.session_id})
                return
            try:
                session = self.sessions.create("local")
                self._write_json(201, {"success": True, **session})
            except ValueError as error:
                self._write_json(400, {"success": False, "status": "invalid_arguments", "error": str(error)})
            return
        if path == "/api/artifacts/upload":
            body = self._body_or_error()
            if body is None:
                return
            if self.application is not None:
                try:
                    result = self.application.upload_artifact(ArtifactUploadRequest(
                        session_id=str(body.get("session_id", "")),
                        filename=str(body.get("filename", "")),
                        content_base64=body.get("content", ""),
                    ))
                except AppError as error:
                    self._write_application_error(error)
                    return
                self._write_json(201, {
                    "success": result.success,
                    "filename": result.artifact.filename,
                    "size": result.artifact.size,
                })
                return
            try:
                result = self.sessions.save(str(body.get("session_id", "")), "local", str(body.get("filename", "")), body.get("content", ""))
                self._write_json(201, {"success": True, **result})
            except Exception as error:
                self._session_error(error)
            return
        if path == "/api/artifacts/download":
            body = self._body_or_error()
            if body is None:
                return
            if self.application is not None:
                try:
                    result = self.application.download_artifact(ArtifactDownloadRequest(
                        session_id=str(body.get("session_id", "")),
                        filename=str(body.get("filename", "")),
                    ))
                except AppError as error:
                    self._write_application_error(error)
                    return
                self._write_json(200, {
                    "success": True,
                    "filename": result.filename,
                    "size": result.size,
                    "content": result.content_base64,
                })
                return
            try:
                self._write_json(200, {"success": True, **self.sessions.load(str(body.get("session_id", "")), "local", str(body.get("filename", "")))})
            except Exception as error:
                self._session_error(error)
            return
        if path == "/api/artifacts/delete":
            body = self._body_or_error()
            if body is None:
                return
            if self.application is not None:
                try:
                    self.application.delete_artifact(ArtifactDeleteRequest(
                        session_id=str(body.get("session_id", "")),
                        filename=str(body.get("filename", "")),
                    ))
                except AppError as error:
                    self._write_application_error(error)
                    return
                self._write_json(200, {"success": True, "status": "deleted"})
                return
            try:
                deleted = self.sessions.delete_artifact(str(body.get("session_id", "")), "local", str(body.get("filename", "")))
                self._write_json(200 if deleted else 404, {"success": deleted, "status": "deleted" if deleted else "missing_artifact"})
            except Exception as error:
                self._session_error(error)
            return
        if path == "/api/challenges/intake":
            body = self._body_or_error()
            if body is None:
                return
            try:
                session_id = str(body.get("session_id", ""))
                with self.sessions.operation(session_id, "local") as session:
                    saved = self.sessions.save(session_id, "local", str(body.get("filename", "challenge.zip")), body.get("content", ""))
                    workspace = Path(session["workspace"])
                    archive_path = workspace / saved["filename"]
                    report = inspect_challenge_archive(archive_path, workspace / (Path(str(saved["filename"])).stem + "_extracted"))
                    report_name = Path(str(saved["filename"])).stem + "_recon.json"
                    self.sessions.save(session_id, "local", report_name, base64.b64encode(json.dumps(report, indent=2).encode()).decode())
                    challenge = ChallengeContext(
                        challenge_id=str(uuid.uuid4()),
                        original_files=[saved["filename"]],
                        extracted_files=[str(item["path"]) for item in report["files"]],
                        file_hashes={str(item["path"]): str(item["sha256"]) for item in report["files"]},
                        reconnaissance=report,
                        selected_engines=list(report["classification"]),
                    )
                    self.sessions.update_context(session_id, "local", "challenge", challenge.to_dict())
                self._write_json(200, {"success": True, "status": "analyzed", "report_artifact": report_name, "report": report})
            except Exception as error:
                self._session_error(error)
            return
        if path == "/api/analysis/run":
            body = self._body_or_error()
            if body is None:
                return
            session_id = str(body.get("session_id", ""))
            operation = body.get("operation")
            parameters = body.get("parameters", {})
            if not isinstance(operation, str) or not isinstance(parameters, dict):
                self._write_json(400, {"success": False, "status": "invalid_arguments", "findings": [], "error": "operation and parameters object are required"})
                return
            investigation_event = None
            if operation == "analysis.investigate":
                # This value is supplied by the service, never trusted from the caller.
                try:
                    investigation_id = str(uuid.UUID(str(parameters.get("investigation_id") or uuid.uuid4())))
                except ValueError:
                    self._write_json(400, {"success": False, "status": "invalid_arguments", "error": "investigation_id must be a UUID"})
                    return
                investigation_event = threading.Event()
                parameters = {**parameters, "investigation_id": investigation_id,
                              "_storage_quota_bytes": self.sessions.quota_bytes,
                              "_cancellation_event": investigation_event}
            try:
                workspace = self.sessions.workspace_for(session_id, "local")
            except KeyError:
                self._write_json(404, {"success": False, "status": "missing_session", "findings": [], "error": "Session not found or expired"})
                return
            if investigation_event:
                with self.investigation_lock:
                    self.active_investigations[(session_id, investigation_id)] = investigation_event
            try:
                web_runtime = None
                if operation == "analysis.investigate" and parameters.get("target_url"):
                    record = self.sessions.get(session_id, "local")
                    try:
                        if not record:
                            raise KeyError
                        scope = TargetScope.parse(record["context"].get("target_scope"))
                        scope.validate_url(parameters["target_url"], "browser")
                        if not scope.browser or not scope.http:
                            raise ScopeError("investigation requires browser and HTTP authorization for this target")
                        web_runtime = {"session_id": session_id, "scope": scope.public_dict(),
                            "browser_manager": self.browser_manager, "workspace": workspace,
                            "storage_quota_bytes": self.sessions.quota_bytes,
                            "http_request": bounded_http_request, "network_limiter": self.network_limiter}
                    except (KeyError, TypeError, ValueError, ScopeError) as error:
                        self._write_json(403, {"success": False, "status": "scope_blocked",
                            "findings": [], "error": str(error)[:300] or "authorized target scope is required"})
                        return
                with self.sessions.operation(session_id, "local") as active_session:
                    workspace = Path(active_session["workspace"])
                    if web_runtime:
                        web_runtime["workspace"] = workspace
                    result = run_analysis(operation, parameters, workspace, web_runtime=web_runtime)
            except KeyError as error:
                if error.args != ("session not found",):
                    raise
                self._write_json(404, {"success": False, "status": "missing_session",
                    "findings": [], "error": "Session not found or expired"})
                return
            finally:
                if investigation_event:
                    with self.investigation_lock:
                        self.active_investigations.pop((session_id, investigation_id), None)
            record = self.sessions.get(session_id, "local")
            if record and record["context"].get("challenge"):
                context = record["context"]["challenge"]
                challenge_id = str(context.get("challenge_id", ""))
                for finding in result.get("findings", []):
                    if not finding.get("challenge_id"):
                        finding["challenge_id"] = challenge_id
                engine_name = operation.split(".", 1)[0]
                if operation == "analysis.orchestrate":
                    context["selected_engines"] = list(dict.fromkeys(context.get("selected_engines", []) + result.get("classification", [])))
                    context["engine_status"] = {**context.get("engine_status", {}), **{k: v.get("status", "unknown") for k, v in result.get("engine_results", {}).items()}}
                    context.setdefault("hypotheses", []).extend(result.get("hypotheses", []))
                    context.setdefault("rejected_approaches", []).extend(result.get("rejected_approaches", []))
                    context.setdefault("handoffs", []).extend(result.get("handoffs", []))
                elif operation == "analysis.investigate":
                    investigation_summary = {key: result.get(key) for key in (
                        "investigation_id", "status", "classification", "operations_performed", "operation_states",
                        "hypothesis_updates", "cross_engine_handoffs", "candidate_flags",
                        "stopping_reason", "report_reference", "verification_status", "checker_lifecycle",
                    )}
                    context.setdefault("investigations", []).append(investigation_summary)
                    context["investigations"] = context["investigations"][-20:]
                    context["selected_engines"] = list(dict.fromkeys(context.get("selected_engines", []) + result.get("classification", [])))
                    context["hypotheses"] = result.get("hypothesis_updates", context.get("hypotheses", []))
                    context.setdefault("evidence", []).extend({key: finding.get(key) for key in (
                        "operation_id", "evidence_source", "artifact_sha256", "timestamp", "confidence",
                        "analysis_method", "related_hypotheses",
                    )} for finding in result.get("findings", []))
                    context["evidence"] = context["evidence"][-5000:]
                else:
                    context["selected_engines"] = list(dict.fromkeys(context.get("selected_engines", []) + [engine_name]))
                history = {"operation": operation, "status": result.get("status")}
                context.setdefault("tool_execution_history", []).append(history)
                context.setdefault("analysis_history", []).append(history)
                for finding in result.get("findings", []):
                    if not finding.get("challenge_id"):
                        finding["challenge_id"] = challenge_id
                    if not finding.get("engine"):
                        finding["engine"] = engine_name if operation != "analysis.orchestrate" else ""
                context.setdefault("findings", []).extend(result.get("findings", []))
                context.setdefault("candidate_flags", []).extend(result.get("candidate_flags", []))
                self.sessions.update_context(session_id, "local", "challenge", context)
            self._write_json(200, result)
            return
        if path == "/api/sessions/delete":
            body = self._body_or_error()
            if body is None:
                return
            session_to_delete = str(body.get("session_id", ""))
            if self.application is not None:
                try:
                    self.application.delete_session(
                        DeleteSessionRequest(session_id=session_to_delete)
                    )
                except AppError as error:
                    if error.kind == ErrorKind.MISSING_SESSION:
                        self._write_json(404, {
                            "success": False,
                            "status": "missing_session",
                        })
                    else:
                        self._write_json(500, {
                            "success": False,
                            "status": "internal_error",
                            "error": error.message,
                        })
                    return
                self._write_json(200, {"success": True, "status": "deleted"})
                return
            self._cancel_session_work(session_to_delete)
            deleted = self.sessions.delete(session_to_delete, "local")
            if deleted:
                self.browser_manager.close_session(session_to_delete)
                self.tcp_sessions.close_session(session_to_delete)
                self.network_limiter.clear(session_to_delete)
            self._write_json(200 if deleted else 404, {"success": deleted, "status": "deleted" if deleted else "missing_session"})
            return
        if path == "/api/sessions/context":
            body = self._body_or_error()
            if body is None:
                return
            if body.get("key") == "target_scope":
                self._write_json(400, {"success": False, "status": "invalid_arguments",
                    "error": "Target scope must be recorded through the authorized scope endpoint"})
                return
            try:
                updated = self.sessions.update_context(str(body.get("session_id", "")), "local", str(body.get("key", "")), body.get("value"))
                self._write_json(200 if updated else 404, {"success": updated, "status": "updated" if updated else "missing_session"})
            except ValueError as error:
                self._write_json(400, {"success": False, "status": "invalid_arguments", "error": str(error)})
            return
        if path == "/api/sessions/create":
            self._write_json(405, {"success": False, "status": "invalid_arguments", "error": "Use POST to create a session"})
            return
        if path != "/api/operations/run":
            self._write_json(404, {"error": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_REQUEST_BYTES:
                self._write_json(413, {"error": "Request body is empty or exceeds the size limit"})
                return
            body: Any = json.loads(self.rfile.read(length))
            if not isinstance(body, dict) or not isinstance(body.get("parameters", {}), dict):
                self._write_json(400, {"error": "Expected operation and parameters object"})
                return
            operation = body.get("operation")
            if not isinstance(operation, str):
                self._write_json(400, {"error": "operation must be a string"})
                return
            if operation == "nmap.scan":
                self._run_nmap_request(body.get("session_id"), body.get("parameters", {}))
                return
            spec = self.engine.operations.get(operation)
            if spec is None:
                self._write_json(200, self.engine.run(operation, body.get("parameters", {})))
                return
            if spec.input_parameter:
                session_id = body.get("session_id")
                if not isinstance(session_id, str) or not session_id:
                    self._write_json(400, {"success": False, "status": "workspace_required", "error": "File analysis operations require an authenticated session_id"})
                    return
                try:
                    with self.sessions.operation(session_id, "local") as session:
                        result = self.engine.run(operation, body.get("parameters", {}),
                            workspace_root=Path(session["workspace"]))
                except KeyError:
                    self._write_json(404, {"success": False, "status": "missing_session", "error": "Session not found or expired"})
                    return
            else:
                result = self.engine.run(operation, body.get("parameters", {}))
            self._write_json(200, result)
        except (ValueError, json.JSONDecodeError):
            self._write_json(400, {"error": "Invalid JSON request"})

    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        is_rest = path == "/api/v1" or path.startswith("/api/v1/")
        if not self._authorized():
            if is_rest:
                self._write_rest_response(RestAPIAdapter._error_response(
                    ErrorKind.AUTHORIZATION_FAILED,
                    "Bearer token required",
                    status_code=401,
                ))
                return
            self._write_json(401, {"success": False, "status": "unauthorized", "error": "Bearer token required"})
            return
        if is_rest:
            self._write_rest_response(self.get_composition().rest_api.handle("DELETE", self.path))
            return
        self._write_json(404, {"error": "Not found"})

    def _read_json(self, max_bytes: int = MAX_REQUEST_BYTES) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > max_bytes:
            raise ValueError("request body exceeds limit")
        body = json.loads(self.rfile.read(length))
        if not isinstance(body, dict):
            raise ValueError("expected JSON object")
        return body

    def _authorized(self) -> bool:
        scheme, _, supplied = self.headers.get("Authorization", "").partition(" ")
        return scheme.lower() == "bearer" and bool(supplied) and hmac.compare_digest(supplied, self.token)

    def _body_or_error(self, max_bytes: int = MAX_REQUEST_BYTES) -> dict[str, Any] | None:
        try:
            return self._read_json(max_bytes)
        except (ValueError, json.JSONDecodeError):
            self._write_json(400, {"success": False, "status": "invalid_arguments", "error": "Invalid JSON object or request size"})
            return None

    def _session_call(self, callback: Any) -> Any:
        try:
            return callback()
        except KeyError:
            self._write_json(404, {"success": False, "status": "missing_session", "error": "Session not found or expired"})
            return None
        except FileNotFoundError:
            self._write_json(404, {"success": False, "status": "missing_artifact", "error": "Artifact not found"})
            return None

    def _run_nmap_request(self, session_id: object, parameters: object) -> None:
        if not isinstance(session_id, str) or not session_id:
            self._write_json(400, {"success": False, "status": "missing_session",
                "error": "Nmap scans require an authenticated session_id"})
            return
        if not isinstance(parameters, dict):
            self._write_json(400, {"success": False, "status": "invalid_arguments",
                "error": "Nmap parameters must be an object"})
            return
        try:
            with self.sessions.operation(session_id, "local") as record:
                scope = TargetScope.parse(record["context"].get("target_scope"))
                self.network_limiter.check(session_id)
                result = self.engine.run("nmap.scan", parameters, authorization_scope=scope)
        except KeyError:
            self._write_json(404, {"success": False, "status": "missing_session",
                "error": "Session not found or expired"})
            return
        except (ScopeError, TypeError, ValueError) as error:
            self._write_json(403, {"success": False, "status": "scope_blocked",
                "error": str(error) or "an explicit authorized target scope is required"})
            return
        status_code = 403 if result.get("status") == "scope_blocked" else 200
        self._write_json(status_code, result)

    def _session_error(self, error: Exception) -> None:
        if isinstance(error, OverflowError):
            self._write_json(413, {"success": False, "status": "upload_too_large", "error": str(error)})
        elif isinstance(error, ValueError):
            status = 413 if "quota" in str(error) else 400
            self._write_json(status, {"success": False, "status": "quota_exceeded" if status == 413 else "invalid_arguments", "error": str(error)})
        elif isinstance(error, KeyError):
            self._write_json(404, {"success": False, "status": "missing_session", "error": "Session not found or expired"})
        elif isinstance(error, FileNotFoundError):
            self._write_json(404, {"success": False, "status": "missing_artifact", "error": "Artifact not found"})
        else:
            self._write_json(500, {"success": False, "status": "internal_error", "error": "Artifact operation failed"})

    def _write_application_error(self, error: AppError) -> None:
        status_code = {
            ErrorKind.MISSING_SESSION: 404,
            ErrorKind.MISSING_ARTIFACT: 404,
            ErrorKind.AUTHORIZATION_FAILED: 403,
            ErrorKind.INVALID_ARGUMENTS: 400,
            ErrorKind.QUOTA_EXCEEDED: 413,
        }.get(error.kind, 500)
        status = error.kind.value
        if (
            error.kind == ErrorKind.QUOTA_EXCEEDED
            and "individual upload size limit" in error.message
        ):
            status = "upload_too_large"
        self._write_json(status_code, {
            "success": False,
            "status": status,
            "error": error.message,
        })

    def _write_json(self, status: int, value: dict[str, object]) -> None:
        encoded = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _write_rest_response(self, response: Any) -> None:
        self.send_response(response.status_code)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in response.headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(response.body)

    def _record_network_event(self, session_id: str, event: dict[str, Any]) -> None:
        record = self.sessions.get(session_id, "local")
        if not record: return
        context = record["context"]
        history = context.setdefault("active_web_history", [])
        history.append({**event, "timestamp": __import__("time").time()})
        context["active_web_history"] = history[-500:]
        self.sessions.update_context(session_id, "local", "active_web_history", context["active_web_history"])

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Windows-native CTF execution service")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback interface to bind")
    parser.add_argument("--port", type=int, default=int(os.environ.get("API_PORT", "5000")))
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("The execution service may only bind to a loopback address")
    composition = ExecutionRequestHandler.get_composition()
    server = ThreadingHTTPServer((args.host, args.port), ExecutionRequestHandler)
    server.daemon_threads = True
    composition.start_cleanup()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        composition.cancel_all_work()
        server.shutdown()
        server.server_close()
        composition.shutdown()


if __name__ == "__main__":
    main()
