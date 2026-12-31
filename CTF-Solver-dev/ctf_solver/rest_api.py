"""Versioned REST adapter for the transport-independent CTF-Solver application."""
from __future__ import annotations

import base64
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import MISSING, fields, is_dataclass
import inspect
import threading
from typing import Any, get_type_hints
from urllib.parse import parse_qs, unquote, urlsplit
import uuid

from . import contracts
from .analysis.registry import ANALYSIS_OPERATIONS
from .application import CtfSolverApplication
from .contracts import (
    CONTRACT_VERSION,
    AppError,
    ArtifactDeleteRequest,
    ArtifactDownloadRequest,
    ArtifactListRequest,
    ArtifactUploadRequest,
    CandidateVerificationRequest,
    ChallengeInspectionRequest,
    ChallengeIntakeRequest,
    CreateSessionRequest,
    DeleteSessionRequest,
    ErrorKind,
    GetSessionRequest,
    InvestigationCancelRequest,
    InvestigationStatusRequest,
    ListSessionsRequest,
    StartInvestigationRequest,
)


API_VERSION = "1"
MAX_ACTIVE_INVESTIGATIONS = 16


class RestAPIResponse:
    def __init__(
        self,
        status_code: int,
        body: bytes,
        content_type: str,
        headers: dict[str, str] | None = None,
    ):
        self.status_code = status_code
        self.body = body
        self.content_type = content_type
        self.headers = headers or {}


class RestAPIAdapter:
    """Translate versioned HTTP requests to canonical application operations."""

    def __init__(
        self,
        application: CtfSolverApplication,
        *,
        max_workers: int = 4,
        max_active_investigations: int = MAX_ACTIVE_INVESTIGATIONS,
    ):
        if max_workers < 1 or max_active_investigations < max_workers:
            raise ValueError("investigation limits must allow at least one worker")
        self.application = application
        self.max_active_investigations = max_active_investigations
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="ctf-rest-investigation",
        )
        self._investigation_lock = threading.RLock()
        self._investigations: dict[tuple[str, str], Future[Any]] = {}
        self._shutdown = False

    def handle(
        self,
        method: str,
        target: str,
        body: dict[str, Any] | None = None,
    ) -> RestAPIResponse:
        try:
            return self._handle(method, target, body)
        except AppError as error:
            return self.error_response(error)

    def _handle(
        self,
        method: str,
        target: str,
        body: dict[str, Any] | None,
    ) -> RestAPIResponse:
        parsed = urlsplit(target)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if path == "/api/v1/capabilities":
            if method == "GET":
                return self._json(200, self._capabilities())
            return self._method_not_allowed("GET")
        if path == "/api/v1/candidates/verify":
            if method == "POST":
                request = self._contract_body(body, CandidateVerificationRequest)
                return self._json(200, self.application.verify_candidate(request).to_dict())
            return self._method_not_allowed("POST")
        if path == "/api/v1/sessions":
            if method == "POST":
                result = self.application.create_session(
                    self._contract_body(body, CreateSessionRequest)
                )
                return self._json(201, result.to_dict())
            if method == "GET":
                self._reject_query(query, {"owner"})
                request = ListSessionsRequest(
                    owner=self._query_value(query, "owner")
                )
                return self._json(200, self.application.list_sessions(request).to_dict())
            return self._method_not_allowed("GET, POST")

        prefix = "/api/v1/sessions/"
        if not path.startswith(prefix):
            return self._not_found()
        parts = path[len(prefix):].split("/")
        if not parts or not parts[0]:
            return self._not_found()
        session_id = parts[0]
        if len(parts) == 1:
            if method == "GET":
                self._reject_query(query, set())
                result = self.application.get_session(
                    GetSessionRequest(session_id=session_id)
                )
                return self._json(200, result.to_dict())
            if method == "DELETE":
                self._reject_query(query, set())
                result = self.application.delete_session(
                    DeleteSessionRequest(session_id=session_id)
                )
                return self._json(200, result.to_dict())
            return self._method_not_allowed("GET, DELETE")

        resource = parts[1]
        if resource in {"intake", "inspection", "analysis"} and len(parts) == 2:
            if method != "POST":
                return self._method_not_allowed("POST")
        if resource == "intake" and len(parts) == 2 and method == "POST":
            request = self._contract_body(body, ChallengeIntakeRequest)
            self._require_path_session(session_id, request.session_id)
            return self._json(200, self.application.intake_challenge(request).to_dict())
        if resource == "inspection" and len(parts) == 2 and method == "POST":
            request = self._contract_body(body, ChallengeInspectionRequest)
            self._require_path_session(session_id, request.session_id)
            return self._analysis_response(self.application.inspect_challenge(request))
        if resource == "analysis" and len(parts) == 2 and method == "POST":
            request = self._contract_body(body, contracts.AnalysisRequest)
            self._require_path_session(session_id, request.session_id)
            return self._analysis_response(self.application.run_analysis(request))
        if resource == "investigations":
            if not parts[2:] and method != "POST":
                return self._method_not_allowed("POST")
            return self._investigation_route(method, session_id, parts[2:], body)
        if resource == "artifacts":
            return self._artifact_route(method, session_id, parts[2:], body)
        if resource == "reports" and len(parts) >= 3:
            if method != "GET":
                return self._method_not_allowed("GET")
            self._reject_query(query, set())
            if any(not part for part in parts[2:]):
                return self._not_found()
            result = self.application.get_report(session_id, "/".join(parts[2:]))
            return self._binary(result.content_base64, result.filename)
        return self._not_found()

    def shutdown(self) -> None:
        with self._investigation_lock:
            if self._shutdown:
                return
            self._shutdown = True
            futures = list(self._investigations.values())
        for future in futures:
            future.cancel()
        self._executor.shutdown(wait=True, cancel_futures=True)

    def cancel_session(self, session_id: str) -> None:
        with self._investigation_lock:
            futures = [
                future for (owner_session_id, _), future in self._investigations.items()
                if owner_session_id == session_id
            ]
        for future in futures:
            future.cancel()

    def cancel_orphans(self, live_session_ids: set[str]) -> None:
        with self._investigation_lock:
            orphaned = {
                session_id
                for session_id, _ in self._investigations
                if session_id not in live_session_ids
            }
        for session_id in orphaned:
            self.cancel_session(session_id)

    def _artifact_route(
        self,
        method: str,
        session_id: str,
        remainder: list[str],
        body: dict[str, Any] | None,
    ) -> RestAPIResponse:
        if not remainder:
            if method == "GET":
                result = self.application.list_artifacts(
                    ArtifactListRequest(session_id=session_id)
                )
                return self._json(200, result.to_dict())
            if method == "POST":
                request = self._contract_body(body, ArtifactUploadRequest)
                self._require_path_session(session_id, request.session_id)
                return self._json(201, self.application.upload_artifact(request).to_dict())
            return self._method_not_allowed("GET, POST")
        if any(not part for part in remainder):
            return self._not_found()
        filename = "/".join(remainder)
        if method == "GET":
            result = self.application.download_artifact(
                ArtifactDownloadRequest(session_id=session_id, filename=filename)
            )
            return self._binary(result.content_base64, result.filename)
        if method == "DELETE":
            result = self.application.delete_artifact(
                ArtifactDeleteRequest(session_id=session_id, filename=filename)
            )
            return self._json(200, result.to_dict())
        return self._method_not_allowed("GET, DELETE")

    def _investigation_route(
        self,
        method: str,
        session_id: str,
        remainder: list[str],
        body: dict[str, Any] | None,
    ) -> RestAPIResponse:
        if not remainder and method == "POST":
            request = self._contract_body(body, StartInvestigationRequest)
            self._require_path_session(session_id, request.session_id)
            investigation_id = request.investigation_id
            if investigation_id is None:
                investigation_id = str(uuid.uuid4())
            investigation_id = self._normalize_investigation_id(investigation_id)
            request = StartInvestigationRequest(
                session_id=request.session_id,
                filenames=request.filenames,
                engines=request.engines,
                budgets=request.budgets,
                investigation_id=investigation_id,
                target_url=request.target_url,
                candidate_verifier_sha256=request.candidate_verifier_sha256,
            )
            self.application.get_session({"session_id": session_id})
            key = (session_id, investigation_id)
            with self._investigation_lock:
                if self._shutdown:
                    return self._error_response(
                        ErrorKind.INTERNAL_ERROR,
                        "REST application is shutting down",
                        status_code=503,
                    )
                self._prune_completed_investigations()
                if key in self._investigations:
                    return self._error_response(
                        ErrorKind.INVALID_ARGUMENTS,
                        "investigation_id has already been submitted",
                        status_code=409,
                    )
                previous = self.application.get_investigation_status({
                    "session_id": session_id,
                    "investigation_id": investigation_id,
                })
                if previous.status is not contracts.InvestigationStatus.UNKNOWN:
                    return self._error_response(
                        ErrorKind.INVALID_ARGUMENTS,
                        "investigation_id has already been used",
                        status_code=409,
                    )
                if sum(not future.done() for future in self._investigations.values()) >= self.max_active_investigations:
                    return self._error_response(
                        ErrorKind.QUOTA_EXCEEDED,
                        "investigation queue is full",
                        status_code=429,
                    )
                try:
                    future = self._executor.submit(
                        self.application.start_investigation,
                        request,
                    )
                except RuntimeError:
                    return self._error_response(
                        ErrorKind.INTERNAL_ERROR,
                        "REST application is shutting down",
                        status_code=503,
                    )
                self._investigations[key] = future
            return self._json(202, {
                "contract_version": CONTRACT_VERSION,
                "success": True,
                "status": "accepted",
                "session_id": session_id,
                "investigation_id": investigation_id,
                "status_url": f"/api/v1/sessions/{session_id}/investigations/{investigation_id}",
            })
        if len(remainder) == 1 and method == "GET":
            investigation_id = self._normalize_investigation_id(remainder[0])
            key = (session_id, investigation_id)
            self.application.get_session({"session_id": session_id})
            with self._investigation_lock:
                future = self._investigations.get(key)
            if future is not None and future.cancelled():
                from .contracts import InvestigationStatusResult
                return self._json(200, InvestigationStatusResult(
                    investigation_id=investigation_id,
                    session_id=session_id,
                    status=contracts.InvestigationStatus.CANCELLED,
                    stopping_reason="cancelled_before_start",
                ).to_dict())
            result = self.application.get_investigation_status(
                InvestigationStatusRequest(
                    session_id=session_id,
                    investigation_id=investigation_id,
                )
            )
            if result.status is contracts.InvestigationStatus.UNKNOWN and future is not None and not future.done():
                from .contracts import InvestigationStatusResult
                result = InvestigationStatusResult(
                    investigation_id=investigation_id,
                    session_id=session_id,
                    status=contracts.InvestigationStatus.RUNNING,
                )
            return self._json(200, result.to_dict())
        if len(remainder) == 2 and remainder[1] == "cancel" and method == "POST":
            request = InvestigationCancelRequest(
                session_id=session_id,
                investigation_id=self._normalize_investigation_id(remainder[0]),
            )
            self.application.get_session({"session_id": session_id})
            key = (session_id, request.investigation_id)
            with self._investigation_lock:
                future = self._investigations.get(key)
                if future is not None and future.cancel():
                    from .contracts import InvestigationCancelResult
                    return self._json(200, InvestigationCancelResult(
                        investigation_id=request.investigation_id,
                        session_id=session_id,
                        status="cancellation_requested",
                        success=True,
                    ).to_dict())
            result = self.application.cancel_investigation(request)
            return self._json(200 if result.success else 409, result.to_dict())
        return self._not_found()

    def _capabilities(self) -> dict[str, Any]:
        inventory = self.application.list_capabilities()
        application_capabilities = []
        excluded = {
            "bind_session_lifecycle",
            "ensure_session_lifecycle_available",
            "cancel_session_investigations",
            "active_investigation_sessions",
            "investigation_event_registry",
            "investigation_registry_lock",
        }
        for name, method in inspect.getmembers(self.application, predicate=callable):
            if name.startswith("_") or name in excluded or name == "list_capabilities":
                continue
            signature = inspect.signature(method)
            parameters = list(signature.parameters.values())
            if not parameters:
                continue
            first = parameters[0]
            hints = get_type_hints(method)
            annotation = hints.get(first.name)
            request_contracts = self._contract_types(annotation)
            if not request_contracts and name != "get_report":
                continue
            inputs = []
            if request_contracts:
                for request_type in request_contracts:
                    inputs.extend(self._contract_input_fields(request_type))
            else:
                inputs = [
                    {"name": parameter.name, "required": True, "type": "string"}
                    for parameter in parameters
                ]
            application_capabilities.append({
                "identifier": f"application.{name}",
                "description": inspect.getdoc(method) or f"Application operation: {name}",
                "supported_inputs": inputs,
                "restrictions": ["session owner is fixed by the authenticated application"],
                "available": True,
            })

        analysis_capabilities = []
        tool_availability = {item.name: item for item in inventory.tools}
        for name, policy in inventory.analysis_operations.items():
            executable = policy.get("executable")
            available = True
            reason = ""
            if executable:
                tool = tool_availability.get(str(executable))
                available = bool(tool and tool.supported)
                reason = tool.reason if tool and not tool.supported else ""
            analysis_capabilities.append({
                "identifier": f"analysis.{name}",
                "description": ANALYSIS_OPERATIONS.get(name, name),
                "supported_inputs": [
                    {"name": "session_id", "required": True, "type": "string"},
                    {"name": "parameters", "required": False, "type": "object"},
                ],
                "restrictions": {
                    key: value
                    for key, value in policy.items()
                    if key in {
                        "classification", "argument_policy", "timeout_seconds",
                        "memory_limit_bytes", "process_limit", "output_limit_bytes",
                        "workspace_required", "network_requirement",
                        "untrusted_code_execution",
                    }
                },
                "available": available,
                "reason": reason,
            })
        return {
            "contract_version": CONTRACT_VERSION,
            "api_version": API_VERSION,
            "application_operations": application_capabilities,
            "analysis_operations": analysis_capabilities,
            "external_tools": [
                {
                    "identifier": f"tool.{tool.name}",
                    "description": tool.reason or f"Registered executable: {tool.name}",
                    "supported_inputs": [],
                    "restrictions": ["invoked only through registered operations and the Windows supervisor"],
                    "available": tool.supported,
                    "invokable_via_api": False,
                    "reason": tool.reason,
                }
                for tool in inventory.tools
            ],
            "supervisor": inventory.supervisor,
        }

    @classmethod
    def _contract_types(cls, annotation: Any) -> list[type]:
        if isinstance(annotation, type) and is_dataclass(annotation) and issubclass(annotation, contracts.CanonicalContract):
            return [annotation]
        arguments = getattr(annotation, "__args__", ())
        return [
            item for item in arguments
            if isinstance(item, type)
            and is_dataclass(item)
            and issubclass(item, contracts.CanonicalContract)
        ]

    @staticmethod
    def _contract_input_fields(contract_type: type) -> list[dict[str, Any]]:
        return [
            {
                "name": item.name,
                "required": item.default is MISSING and item.default_factory is MISSING,
                "type": str(get_type_hints(contract_type).get(item.name, Any)),
            }
            for item in fields(contract_type)
            if item.name != "contract_version"
        ]

    @staticmethod
    def _contract_body(body: dict[str, Any] | None, contract_type: type) -> Any:
        if not isinstance(body, dict):
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "JSON object body is required")
        return contract_type.from_dict(body)

    @staticmethod
    def _normalize_investigation_id(value: str) -> str:
        try:
            return str(uuid.UUID(value))
        except (TypeError, ValueError) as error:
            raise AppError(
                ErrorKind.INVALID_ARGUMENTS,
                "investigation_id must be a UUID",
            ) from error

    @staticmethod
    def _require_path_session(path_session_id: str, body_session_id: str) -> None:
        if path_session_id != body_session_id:
            raise AppError(
                ErrorKind.INVALID_ARGUMENTS,
                "session_id must match the session in the URL",
            )

    @staticmethod
    def _query_value(query: dict[str, list[str]], name: str) -> str | None:
        values = query.get(name)
        if not values:
            return None
        if len(values) != 1:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, f"{name} must appear once")
        return values[0]

    @staticmethod
    def _reject_query(query: dict[str, list[str]], allowed: set[str]) -> None:
        unknown = set(query) - allowed
        if unknown:
            raise AppError(
                ErrorKind.INVALID_ARGUMENTS,
                f"Unsupported query parameter: {sorted(unknown)[0]}",
            )

    @staticmethod
    def error_response(error: AppError) -> RestAPIResponse:
        status_code = {
            ErrorKind.INVALID_ARGUMENTS: 400,
            ErrorKind.MISSING_SESSION: 404,
            ErrorKind.MISSING_ARTIFACT: 404,
            ErrorKind.AUTHORIZATION_FAILED: 403,
            ErrorKind.SCOPE_VIOLATION: 403,
            ErrorKind.QUOTA_EXCEEDED: 413,
            ErrorKind.UNSUPPORTED_OPERATION: 501,
            ErrorKind.TOOL_UNAVAILABLE: 503,
            ErrorKind.ANALYSIS_FAILED: 422,
            ErrorKind.INTERNAL_ERROR: 500,
        }[error.kind]
        return RestAPIAdapter._error_response(
            error.kind,
            error.message,
            status_code=status_code,
        )

    @staticmethod
    def _error_response(
        kind: ErrorKind,
        message: str,
        *,
        status_code: int,
    ) -> RestAPIResponse:
        return RestAPIAdapter._json(status_code, {
            "contract_version": CONTRACT_VERSION,
            "success": False,
            "status": kind.value,
            "error": message,
        })

    @staticmethod
    def _method_not_allowed(allow: str) -> RestAPIResponse:
        return RestAPIAdapter._json(405, {
            "contract_version": CONTRACT_VERSION,
            "success": False,
            "status": "method_not_allowed",
            "error": "HTTP method is not supported for this resource",
        }, {"Allow": allow})

    @staticmethod
    def _not_found() -> RestAPIResponse:
        return RestAPIAdapter._json(404, {
            "contract_version": CONTRACT_VERSION,
            "success": False,
            "status": "not_found",
            "error": "REST resource not found",
        })

    @staticmethod
    def _json(
        status_code: int,
        value: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> RestAPIResponse:
        import json
        return RestAPIResponse(
            status_code,
            json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
            headers,
        )

    @staticmethod
    def _binary(content_base64: str, filename: str) -> RestAPIResponse:
        from urllib.parse import quote
        return RestAPIResponse(
            200,
            base64.b64decode(content_base64, validate=True),
            "application/octet-stream",
            {
                "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename, safe='')}",
                "X-Contract-Version": CONTRACT_VERSION,
            },
        )

    @staticmethod
    def _analysis_response(result: contracts.AnalysisResult) -> RestAPIResponse:
        status_code = 200
        if not result.success:
            status_code = {
                "invalid_arguments": 400,
                "unsupported": 501,
                "scope_blocked": 403,
                "tool_unavailable": 503,
                "analysis_error": 422,
                "failed": 422,
            }.get(result.status, 422)
        return RestAPIAdapter._json(status_code, result.to_dict())

    def _prune_completed_investigations(self) -> None:
        if len(self._investigations) < self.max_active_investigations * 2:
            return
        completed = [
            key for key, future in self._investigations.items()
            if future.done()
        ]
        for key in completed:
            self._investigations.pop(key, None)
