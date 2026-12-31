"""Transport-independent application facade over existing CTF-Solver engines."""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from .contracts import (
    AppError,
    ErrorKind,
    VerificationStatus,
    InvestigationStatus,
    CreateSessionRequest,
    SessionResult,
    GetSessionRequest,
    SessionView,
    ListSessionsRequest,
    ListSessionsResult,
    DeleteSessionRequest,
    DeleteSessionResult,
    ArtifactUploadRequest,
    ArtifactUploadResult,
    ArtifactDownloadRequest,
    ArtifactDownloadReference,
    ArtifactListRequest,
    ArtifactListResult,
    ArtifactDeleteRequest,
    ArtifactDeleteResult,
    ArtifactMetadata,
    ChallengeIntakeRequest,
    ChallengeIntakeResult,
    ChallengeInspectionRequest,
    AnalysisRequest,
    AnalysisResult,
    StartInvestigationRequest,
    InvestigationStartResult,
    InvestigationStatusRequest,
    InvestigationStatusResult,
    InvestigationCancelRequest,
    InvestigationCancelResult,
    CandidateVerificationRequest,
    CandidateVerificationResult,
    CapabilityInventory,
    ToolAvailability,
)
from .analysis.models import ChallengeContext
from .analysis.registry import run_analysis, ANALYSIS_OPERATION_POLICIES
from .intake import inspect_challenge_archive
from .registry import discover_engine
from .sessions import SessionStore


class CtfSolverApplication:
    """Stable application boundary that reuses existing solver implementations."""

    def __init__(self,
                 session_store: SessionStore | None = None,
                 engine: Any | None = None,
                 owner: str = "local"):
        self.sessions = session_store if session_store is not None else SessionStore()
        self.engine = engine if engine is not None else discover_engine()
        self.owner = owner
        self._investigation_lock = threading.RLock()
        self._investigation_events: dict[tuple[str, str], threading.Event] = {}
        self._investigation_results: dict[tuple[str, str],
                                          InvestigationStatusResult] = {}
        self._session_delete_started: Callable[[str], None] | None = None
        self._session_deleted: Callable[[str], None] | None = None
        self._lifecycle_owner: object | None = None

    def bind_session_lifecycle(
        self,
        owner: object,
        *,
        on_delete_started: Callable[[str], None],
        on_deleted: Callable[[str], None],
    ) -> None:
        self.ensure_session_lifecycle_available(owner)
        self._lifecycle_owner = owner
        self._session_delete_started = on_delete_started
        self._session_deleted = on_deleted

    def ensure_session_lifecycle_available(self, owner: object) -> None:
        if self._lifecycle_owner is not None and self._lifecycle_owner is not owner:
            raise ValueError("application already has a session lifecycle owner")

    def cancel_session_investigations(self, session_id: str) -> int:
        with self._investigation_lock:
            active = [
                key for key in self._investigation_events
                if key[0] == session_id
            ]
            for key in active:
                self._investigation_events.pop(key).set()
            return len(active)

    def active_investigation_sessions(self) -> set[str]:
        with self._investigation_lock:
            return {session_id for session_id, _ in self._investigation_events}

    @property
    def investigation_event_registry(self) -> dict[tuple[str, str], threading.Event]:
        return self._investigation_events

    @property
    def investigation_registry_lock(self) -> threading.RLock:
        return self._investigation_lock

    def create_session(self, request: CreateSessionRequest | dict[str, Any]) -> SessionResult:
        request = self._contract(request, CreateSessionRequest)
        owner = request.owner or self.owner
        if owner != self.owner:
            raise AppError(ErrorKind.AUTHORIZATION_FAILED,
                           "Caller cannot select a different session owner")
        if not isinstance(owner, str) or not owner:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "owner must be a non-empty string")
        try:
            record = self.sessions.create(owner)
        except ValueError as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, str(error)) from error
        return SessionResult(session_id=record["session_id"])

    def get_session(self, request: GetSessionRequest | dict[str, Any]) -> SessionView:
        request = self._contract(request, GetSessionRequest)
        record = self.sessions.get(request.session_id, self.owner)
        if not record:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired")
        challenge = record["context"].get("challenge")
        return SessionView(
            session_id=request.session_id,
            created_at=float(record["created"]),
            challenge_context=challenge,
            active_web_history=record["context"].get("active_web_history", [])[-100:],
        )

    def list_sessions(self, request: ListSessionsRequest | dict[str, Any] | None = None) -> ListSessionsResult:
        if request is None:
            request = ListSessionsRequest()
        else:
            request = self._contract(request, ListSessionsRequest)
        owner = request.owner or self.owner
        if owner != self.owner:
            raise AppError(ErrorKind.AUTHORIZATION_FAILED,
                           "Caller cannot list a different session owner")
        return ListSessionsResult(
            sessions=self.sessions.list_for_owner(owner),
        )

    def delete_session(self, request: DeleteSessionRequest | dict[str, Any]) -> DeleteSessionResult:
        request = self._contract(request, DeleteSessionRequest)
        if not self.sessions.get(request.session_id, self.owner):
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired")
        try:
            if self._session_delete_started is not None:
                self._session_delete_started(request.session_id)
        except Exception as error:
            raise AppError(ErrorKind.INTERNAL_ERROR,
                           "Session cleanup could not be prepared",
                           type(error).__name__) from error
        deleted = self.sessions.delete(request.session_id, self.owner)
        if not deleted:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired")
        try:
            if self._session_deleted is not None:
                self._session_deleted(request.session_id)
        except Exception as error:
            raise AppError(ErrorKind.INTERNAL_ERROR,
                           "Session was deleted but runtime cleanup failed",
                           type(error).__name__) from error
        return DeleteSessionResult(
            deleted=True,
            session_id=request.session_id,
        )

    def upload_artifact(self, request: ArtifactUploadRequest | dict[str, Any]) -> ArtifactUploadResult:
        request = self._contract(request, ArtifactUploadRequest)
        try:
            result = self.sessions.save(
                request.session_id,
                self.owner,
                request.filename,
                request.content_base64,
            )
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        except OverflowError as error:
            raise AppError(ErrorKind.QUOTA_EXCEEDED, str(error)) from error
        except ValueError as error:
            if "quota" in str(error).lower():
                raise AppError(ErrorKind.QUOTA_EXCEEDED, str(error)) from error
            raise AppError(ErrorKind.INVALID_ARGUMENTS, str(error)) from error
        metadata = ArtifactMetadata(
            filename=str(result["filename"]),
            size=int(result["size"]),
        )
        return ArtifactUploadResult(artifact=metadata)

    def list_artifacts(self, request: ArtifactListRequest | dict[str, Any]) -> ArtifactListResult:
        request = self._contract(request, ArtifactListRequest)
        try:
            rows = self.sessions.list_artifacts(request.session_id, self.owner)
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        return ArtifactListResult(
            session_id=request.session_id,
            artifacts=[ArtifactMetadata(filename=row["filename"],
                                        size=int(row["size"]))
                       for row in rows],
        )

    def download_artifact(self, request: ArtifactDownloadRequest | dict[str, Any]) -> ArtifactDownloadReference:
        request = self._contract(request, ArtifactDownloadRequest)
        try:
            result = self.sessions.load(
                request.session_id,
                self.owner,
                request.filename,
            )
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        except FileNotFoundError as error:
            raise AppError(ErrorKind.MISSING_ARTIFACT,
                           "Artifact not found") from error
        except ValueError as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, str(error)) from error
        return ArtifactDownloadReference(
            filename=str(result["filename"]),
            size=int(result["size"]),
            content_base64=str(result["content"]),
        )

    def delete_artifact(self, request: ArtifactDeleteRequest | dict[str, Any]) -> ArtifactDeleteResult:
        request = self._contract(request, ArtifactDeleteRequest)
        try:
            deleted = self.sessions.delete_artifact(
                request.session_id,
                self.owner,
                request.filename,
            )
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        except ValueError as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, str(error)) from error
        if not deleted:
            raise AppError(ErrorKind.MISSING_ARTIFACT,
                           "Artifact not found")
        return ArtifactDeleteResult(
            deleted=True,
            session_id=request.session_id,
            filename=request.filename,
        )

    def intake_challenge(self, request: ChallengeIntakeRequest | dict[str, Any]) -> ChallengeIntakeResult:
        request = self._contract(request, ChallengeIntakeRequest)
        try:
            with self.sessions.operation(request.session_id, self.owner) as session:
                saved = self.sessions.save(
                    request.session_id,
                    self.owner,
                    request.filename,
                    request.content_base64,
                )
                workspace = Path(session["workspace"])
                archive_path = workspace / str(saved["filename"])
                stem = Path(str(saved["filename"])).stem
                report = inspect_challenge_archive(
                    archive_path,
                    workspace / f"{stem}_extracted",
                )
                report_name = f"{stem}_recon.json"
                self.sessions.save(
                    request.session_id,
                    self.owner,
                    report_name,
                        base64.b64encode(
                            json.dumps(report, indent=2).encode("utf-8")
                        ).decode("ascii"),
                )
                context = ChallengeContext(
                    challenge_id=str(uuid.uuid4()),
                    original_files=[str(saved["filename"])],
                    extracted_files=[str(item["path"]) for item in report["files"]],
                    file_hashes={str(item["path"]): str(item["sha256"])
                                 for item in report["files"]},
                    reconnaissance=report,
                    selected_engines=list(report["classification"]),
                )
                self.sessions.update_context(
                    request.session_id,
                    self.owner,
                    "challenge",
                    context.to_dict(),
                )
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        except OverflowError as error:
            raise AppError(ErrorKind.QUOTA_EXCEEDED, str(error)) from error
        except ValueError as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, str(error)) from error
        except Exception as error:
            raise AppError(ErrorKind.INTERNAL_ERROR,
                           "Challenge intake failed") from error
        return ChallengeIntakeResult(
            session_id=request.session_id,
            report_artifact=report_name,
            report=report,
        )

    def inspect_challenge(self, request: ChallengeInspectionRequest | dict[str, Any]) -> AnalysisResult:
        return self.run_analysis(AnalysisRequest(
            session_id=request.session_id if isinstance(request, ChallengeInspectionRequest)
            else str(request.get("session_id", "")),
            operation="analysis.orchestrate",
            parameters={
                "filenames": request.filenames if isinstance(request, ChallengeInspectionRequest)
                else request.get("filenames"),
                "engines": request.engines if isinstance(request, ChallengeInspectionRequest)
                else request.get("engines"),
            },
        ))

    def run_analysis(self, request: AnalysisRequest | dict[str, Any]) -> AnalysisResult:
        request = self._contract(request, AnalysisRequest)
        if not request.operation:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "operation must be a non-empty string")
        try:
            workspace = self.sessions.workspace_for(request.session_id, self.owner)
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        try:
            with self.sessions.operation(request.session_id, self.owner) as session:
                value = run_analysis(
                    request.operation,
                    dict(request.parameters or {}),
                    Path(session["workspace"]),
                )
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        except ValueError as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, str(error)) from error
        except Exception as error:
            raise AppError(ErrorKind.ANALYSIS_FAILED,
                           "Analysis operation failed",
                           type(error).__name__) from error
        if not isinstance(value, dict):
            raise AppError(ErrorKind.ANALYSIS_FAILED,
                           "Analysis operation returned a malformed result")
        self._persist_analysis_context(request.session_id, request.operation, value)
        return AnalysisResult(
            success=bool(value.get("success", False)),
            status=str(value.get("status", "unknown")),
            findings=value.get("findings", []) if isinstance(value.get("findings", []), list)
            else [],
            candidate_flags=value.get("candidate_flags", [])
            if isinstance(value.get("candidate_flags", []), list) else [],
            value=value,
        )

    def start_investigation(self, request: StartInvestigationRequest | dict[str, Any]) -> InvestigationStartResult:
        request = self._contract(request, StartInvestigationRequest)
        try:
            investigation_id = str(uuid.UUID(request.investigation_id
                                             if request.investigation_id
                                             else str(uuid.uuid4())))
        except (TypeError, ValueError) as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "investigation_id must be a UUID") from error
        try:
            workspace = self.sessions.workspace_for(request.session_id, self.owner)
        except KeyError as error:
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error

        cancellation = threading.Event()
        key = (request.session_id, investigation_id)
        with self._investigation_lock:
            self._investigation_events[key] = cancellation
            self._investigation_results[key] = InvestigationStatusResult(
                investigation_id=investigation_id,
                session_id=request.session_id,
                status=InvestigationStatus.RUNNING,
            )

        parameters = {
            "filenames": request.filenames,
            "engines": request.engines,
            "budgets": request.budgets,
            "investigation_id": investigation_id,
            "target_url": request.target_url,
            "candidate_verifier_sha256": request.candidate_verifier_sha256,
            "_storage_quota_bytes": self.sessions.quota_bytes,
            "_cancellation_event": cancellation,
        }
        try:
            with self.sessions.operation(request.session_id, self.owner) as session:
                value = run_analysis(
                    "analysis.investigate",
                    parameters,
                    Path(session["workspace"]),
                )
        except KeyError as error:
            status = InvestigationStatusResult(
                investigation_id=investigation_id,
                session_id=request.session_id,
                status=InvestigationStatus.FAILED,
                stopping_reason="missing_session",
            )
            with self._investigation_lock:
                self._investigation_results[key] = status
                self._investigation_events.pop(key, None)
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired") from error
        except Exception as error:
            status = InvestigationStatusResult(
                investigation_id=investigation_id,
                session_id=request.session_id,
                status=InvestigationStatus.FAILED,
                stopping_reason=type(error).__name__,
                result={"error": type(error).__name__},
            )
            with self._investigation_lock:
                self._investigation_results[key] = status
                self._investigation_events.pop(key, None)
            raise AppError(ErrorKind.ANALYSIS_FAILED,
                           "Investigation failed",
                           type(error).__name__) from error

        final_status = InvestigationStatus.CANCELLED if cancellation.is_set() else (
            InvestigationStatus.COMPLETED if value.get("success") else
            InvestigationStatus.FAILED
        )
        status = InvestigationStatusResult(
            investigation_id=investigation_id,
            session_id=request.session_id,
            status=final_status,
            stopping_reason=value.get("stopping_reason"),
            result=value,
        )
        self._persist_investigation_context(request.session_id, status, value)
        with self._investigation_lock:
            self._investigation_results[key] = status
            self._investigation_events.pop(key, None)
        return InvestigationStartResult(
            investigation_id=investigation_id,
            session_id=request.session_id,
            status=final_status,
            result=value,
        )

    def get_investigation_status(self,
                                 request: InvestigationStatusRequest | dict[str, Any]) -> InvestigationStatusResult:
        if isinstance(request, dict):
            request = InvestigationStatusRequest.from_dict(request)
        elif not isinstance(request, InvestigationStatusRequest):
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "Invalid investigation status request")
        session_id = request.session_id
        investigation_id = request.investigation_id
        if not self.sessions.get(session_id, self.owner):
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired")
        try:
            investigation_id = str(uuid.UUID(investigation_id))
        except (TypeError, ValueError) as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "investigation_id must be a UUID") from error
        key = (session_id, investigation_id)
        with self._investigation_lock:
            status = self._investigation_results.get(key)
        if status:
            return status
        record = self.sessions.get(session_id, self.owner)
        if record:
            investigations = record["context"].get("challenge", {}).get("investigations", [])
            summary = next((item for item in reversed(investigations)
                            if item.get("investigation_id") == investigation_id), None)
            if summary:
                summary_status = str(summary.get("status", ""))
                if summary_status == "cancelled":
                    resolved_status = InvestigationStatus.CANCELLED
                elif summary_status == "failed":
                    resolved_status = InvestigationStatus.FAILED
                else:
                    resolved_status = InvestigationStatus.COMPLETED
                return InvestigationStatusResult(
                    investigation_id=investigation_id,
                    session_id=session_id,
                    status=resolved_status,
                    stopping_reason=summary.get("stopping_reason"),
                    result=summary,
                )
        return InvestigationStatusResult(
            investigation_id=investigation_id,
            session_id=session_id,
            status=InvestigationStatus.UNKNOWN,
            stopping_reason="not_running_or_not_recoverable",
        )

    def cancel_investigation(self, request: InvestigationCancelRequest | dict[str, Any]) -> InvestigationCancelResult:
        request = (self._contract(request, InvestigationCancelRequest)
                   if not isinstance(request, InvestigationCancelRequest)
                   else request)
        try:
            investigation_id = str(uuid.UUID(request.investigation_id))
        except (TypeError, ValueError) as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "investigation_id must be a UUID") from error
        if not self.sessions.get(request.session_id, self.owner):
            raise AppError(ErrorKind.MISSING_SESSION,
                           "Session not found or expired")
        key = (request.session_id, investigation_id)
        with self._investigation_lock:
            event = self._investigation_events.get(key)
            if event is None:
                status = "not_running"
                success = False
            else:
                event.set()
                status = "cancellation_requested"
                success = True
        return InvestigationCancelResult(
            investigation_id=investigation_id,
            session_id=request.session_id,
            status=status,
            success=success,
        )

    def list_capabilities(self) -> CapabilityInventory:
        tools = []
        for name, capability in self.engine.capabilities.items():
            tools.append(ToolAvailability(
                name=name,
                supported=bool(capability.supported),
                reason=str(capability.reason or ""),
            ))
        return CapabilityInventory(
            analysis_operations={
                name: dict(policy)
                for name, policy in ANALYSIS_OPERATION_POLICIES.items()
            },
            tools=tools,
            supervisor={
                name: bool(value)
                for name, value in self.engine.supervisor.capabilities.items()
                if isinstance(value, bool)
            },
        )

    def verify_candidate(self, request: CandidateVerificationRequest | dict[str, Any]) -> CandidateVerificationResult:
        request = self._contract(request, CandidateVerificationRequest)
        digest = request.sha256.lower()
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "sha256 must be a 64-character hexadecimal digest")
        actual = hashlib.sha256(request.candidate.encode("utf-8")).hexdigest()
        verified = actual == digest
        return CandidateVerificationResult(
            candidate=request.candidate,
            sha256=digest,
            status=VerificationStatus.CHALLENGE_VERIFIED
            if verified else VerificationStatus.UNVERIFIED,
            verified=verified,
        )

    def get_report(self, session_id: str, filename: str) -> ArtifactDownloadReference:
        return self.download_artifact(ArtifactDownloadRequest(
            session_id=session_id,
            filename=filename,
        ))

    def _persist_analysis_context(self, session_id: str,
                                  operation: str,
                                  value: dict[str, Any]) -> None:
        record = self.sessions.get(session_id, self.owner)
        if not record or not record["context"].get("challenge"):
            return
        context = record["context"]["challenge"]
        challenge_id = str(context.get("challenge_id", ""))
        engine_name = operation.split(".", 1)[0]
        if operation == "analysis.orchestrate":
            context["selected_engines"] = list(dict.fromkeys(
                context.get("selected_engines", []) +
                list(value.get("classification", []))
            ))
            context["engine_status"] = {
                **context.get("engine_status", {}),
                **{
                    key: item.get("status", "unknown")
                    for key, item in value.get("engine_results", {}).items()
                },
            }
            context.setdefault("hypotheses", []).extend(value.get("hypotheses", []))
            context.setdefault("rejected_approaches", []).extend(
                value.get("rejected_approaches", []))
        else:
            context["selected_engines"] = list(dict.fromkeys(
                context.get("selected_engines", []) + [engine_name]))
        history = {"operation": operation, "status": value.get("status")}
        context.setdefault("tool_execution_history", []).append(history)
        context.setdefault("analysis_history", []).append(history)
        for finding in value.get("findings", []):
            if not isinstance(finding, dict):
                continue
            finding.setdefault("challenge_id", challenge_id)
            if not finding.get("engine"):
                finding["engine"] = (engine_name
                                     if operation != "analysis.orchestrate" else "")
            context.setdefault("findings", []).append(finding)
        context.setdefault("candidate_flags", []).extend(
            value.get("candidate_flags", []))
        self.sessions.update_context(
            session_id,
            self.owner,
            "challenge",
            context,
        )

    def _persist_investigation_context(self, session_id: str,
                                       status: InvestigationStatusResult,
                                       value: dict[str, Any]) -> None:
        record = self.sessions.get(session_id, self.owner)
        if not record or not record["context"].get("challenge"):
            return
        context = record["context"]["challenge"]
        summary = {
            "investigation_id": status.investigation_id,
            "status": status.status.value,
            "classification": value.get("classification"),
            "operations_performed": value.get("operations_performed"),
            "operation_states": value.get("operation_states"),
            "hypothesis_updates": value.get("hypothesis_updates"),
            "cross_engine_handoffs": value.get("cross_engine_handoffs"),
            "candidate_flags": value.get("candidate_flags"),
            "stopping_reason": value.get("stopping_reason"),
            "report_reference": value.get("report_reference"),
            "verification_status": value.get("verification_status"),
            "checker_lifecycle": value.get("checker_lifecycle"),
        }
        context.setdefault("investigations", []).append(summary)
        context["investigations"] = context["investigations"][-20:]
        context["selected_engines"] = list(dict.fromkeys(
            context.get("selected_engines", []) +
            list(value.get("classification", []))
        ))
        context["hypotheses"] = value.get(
            "hypothesis_updates",
            context.get("hypotheses", []),
        )
        context.setdefault("evidence", []).extend(
            {
                "operation_id": finding.get("operation_id"),
                "evidence_source": finding.get("evidence_source"),
                "artifact_sha256": finding.get("artifact_sha256"),
                "timestamp": finding.get("timestamp"),
                "confidence": finding.get("confidence"),
                "analysis_method": finding.get("analysis_method"),
                "related_hypotheses": finding.get("related_hypotheses"),
            }
            for finding in value.get("findings", [])
            if isinstance(finding, dict)
        )
        context["evidence"] = context["evidence"][-5000:]
        self.sessions.update_context(
            session_id,
            self.owner,
            "challenge",
            context,
        )

    @staticmethod
    def _contract(request: Any, contract_type: type) -> Any:
        if isinstance(request, contract_type):
            return request
        if isinstance(request, dict):
            return contract_type.from_dict(request)
        raise AppError(ErrorKind.INVALID_ARGUMENTS,
                       f"{contract_type.__name__} is required")
