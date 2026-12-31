"""Transport-independent contracts for the CTF-Solver application core."""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields, is_dataclass
from enum import Enum
from typing import Any, ClassVar, Mapping, TypeVar, get_args, get_origin, get_type_hints


CONTRACT_VERSION = "1.0"
T = TypeVar("T", bound="CanonicalContract")


class ErrorKind(str, Enum):
    INVALID_ARGUMENTS = "invalid_arguments"
    MISSING_SESSION = "missing_session"
    MISSING_ARTIFACT = "missing_artifact"
    AUTHORIZATION_FAILED = "authorization_failed"
    SCOPE_VIOLATION = "scope_violation"
    QUOTA_EXCEEDED = "quota_exceeded"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    TOOL_UNAVAILABLE = "tool_unavailable"
    ANALYSIS_FAILED = "analysis_failed"
    INTERNAL_ERROR = "internal_error"


class VerificationStatus(str, Enum):
    UNVERIFIED = "unverified"
    CHALLENGE_VERIFIED = "challenge-verified"
    INDEPENDENTLY_VERIFIED = "independently_verified"
    REJECTED = "rejected"
    NOT_ATTEMPTED = "not_attempted"


class InvestigationStatus(str, Enum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AppError(Exception):
    kind: ErrorKind
    message: str
    detail: str = ""
    contract_version: str = CONTRACT_VERSION

    def __str__(self) -> str:
        return self.message

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "success": False,
            "status": self.kind.value,
            "error": self.message,
        }


class CanonicalContract:
    contract_version: ClassVar[str] = CONTRACT_VERSION

    def __post_init__(self) -> None:
        hints = get_type_hints(type(self))
        for name, annotation in hints.items():
            if name == "contract_version":
                continue
            value = getattr(self, name)
            _validate_contract_field(name, annotation, value)

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value = _enum_to_json(value)
        value["contract_version"] = CONTRACT_VERSION
        return value

    @classmethod
    def from_dict(cls: type[T], value: Mapping[str, Any]) -> T:
        if not isinstance(value, Mapping):
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Contract data must be an object")
        version = value.get("contract_version", CONTRACT_VERSION)
        if version != CONTRACT_VERSION:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"Unsupported contract version: {version}")
        allowed = {field.name for field in fields(cls)}
        unknown = set(value) - allowed - {"contract_version"}
        if unknown:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"Unknown contract fields: {', '.join(sorted(unknown))}")
        hints = get_type_hints(cls)
        data = {}
        for key, item in value.items():
            if key not in allowed:
                continue
            data[key] = _convert_contract_field(hints.get(key), item)
        try:
            return cls(**data)
        except TypeError as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           "Contract is missing required fields or contains invalid fields",
                           str(error)) from error


def _enum_to_json(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {key: _enum_to_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_enum_to_json(item) for item in value]
    if isinstance(value, tuple):
        return [_enum_to_json(item) for item in value]
    return value


def _convert_contract_field(annotation: Any, value: Any) -> Any:
    if value is None:
        return None
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        try:
            return annotation(value)
        except (TypeError, ValueError) as error:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"Invalid enum value: {value}") from error
    if isinstance(annotation, type) and issubclass(annotation, CanonicalContract):
        if isinstance(value, Mapping):
            return annotation.from_dict(value)
        raise AppError(ErrorKind.INVALID_ARGUMENTS,
                       f"Invalid contract object for {annotation.__name__}")
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin is list and args:
        if not isinstance(value, list):
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Expected a JSON array")
        return [_convert_contract_field(args[0], item) for item in value]
    if origin is dict and len(args) == 2:
        if not isinstance(value, dict):
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Expected a JSON object")
        return value
    if origin is __import__("types").UnionType or origin is __import__("typing").Union:
        for candidate in args:
            if candidate is type(None) and value is None:
                return None
            try:
                return _convert_contract_field(candidate, value)
            except AppError:
                continue
        raise AppError(ErrorKind.INVALID_ARGUMENTS, "Value does not match the contract type")
    if annotation is str:
        if not isinstance(value, str):
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Expected a string")
    elif annotation is int:
        if type(value) is not int:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Expected an integer")
    elif annotation is float:
        if type(value) not in (int, float):
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Expected a number")
    elif annotation is bool:
        if type(value) is not bool:
            raise AppError(ErrorKind.INVALID_ARGUMENTS, "Expected a boolean")
    return value


def _validate_contract_field(name: str, annotation: Any, value: Any) -> None:
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin is __import__("types").UnionType or origin is __import__("typing").Union:
        if value is None:
            if type(None) in args:
                return
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} is required")
        for candidate in args:
            if candidate is type(None):
                continue
            try:
                _validate_contract_field(name, candidate, value)
                return
            except AppError:
                continue
        raise AppError(ErrorKind.INVALID_ARGUMENTS,
                       f"{name} does not match the contract type")
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        if not isinstance(value, annotation):
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} must be a valid {annotation.__name__}")
    elif annotation is str:
        if not isinstance(value, str):
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} must be a string")
        if name in {"session_id", "operation", "filename", "candidate", "sha256",
                    "investigation_id"} and not value:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} is required")
    elif annotation is int:
        if type(value) is not int:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} must be an integer")
    elif annotation is float:
        if type(value) not in (int, float):
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} must be a number")
    elif annotation is bool:
        if type(value) is not bool:
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} must be a boolean")
    elif isinstance(annotation, type) and issubclass(annotation, CanonicalContract):
        if not isinstance(value, annotation):
            raise AppError(ErrorKind.INVALID_ARGUMENTS,
                           f"{name} must be a {annotation.__name__}")


@dataclass(frozen=True)
class CreateSessionRequest(CanonicalContract):
    owner: str | None = None


@dataclass(frozen=True)
class SessionResult(CanonicalContract):
    session_id: str
    created_at: float | None = None
    success: bool = True


@dataclass(frozen=True)
class GetSessionRequest(CanonicalContract):
    session_id: str


@dataclass(frozen=True)
class SessionView(CanonicalContract):
    session_id: str
    created_at: float
    challenge_context: dict[str, Any] | None = None
    active_web_history: list[dict[str, Any]] | None = None


@dataclass(frozen=True)
class ListSessionsRequest(CanonicalContract):
    owner: str | None = None


@dataclass(frozen=True)
class ListSessionsResult(CanonicalContract):
    sessions: list[dict[str, Any]]
    success: bool = True


@dataclass(frozen=True)
class DeleteSessionRequest(CanonicalContract):
    session_id: str


@dataclass(frozen=True)
class DeleteSessionResult(CanonicalContract):
    deleted: bool
    session_id: str


@dataclass(frozen=True)
class ArtifactMetadata(CanonicalContract):
    filename: str
    size: int


@dataclass(frozen=True)
class ArtifactUploadRequest(CanonicalContract):
    session_id: str
    filename: str
    content_base64: str


@dataclass(frozen=True)
class ArtifactUploadResult(CanonicalContract):
    artifact: ArtifactMetadata
    success: bool = True


@dataclass(frozen=True)
class ArtifactDownloadRequest(CanonicalContract):
    session_id: str
    filename: str


@dataclass(frozen=True)
class ArtifactDownloadReference(CanonicalContract):
    filename: str
    size: int
    content_base64: str


@dataclass(frozen=True)
class ArtifactListRequest(CanonicalContract):
    session_id: str


@dataclass(frozen=True)
class ArtifactListResult(CanonicalContract):
    session_id: str
    artifacts: list[ArtifactMetadata]


@dataclass(frozen=True)
class ArtifactDeleteRequest(CanonicalContract):
    session_id: str
    filename: str


@dataclass(frozen=True)
class ArtifactDeleteResult(CanonicalContract):
    deleted: bool
    session_id: str
    filename: str


@dataclass(frozen=True)
class ChallengeIntakeRequest(CanonicalContract):
    session_id: str
    filename: str
    content_base64: str


@dataclass(frozen=True)
class ChallengeIntakeResult(CanonicalContract):
    session_id: str
    report_artifact: str
    report: dict[str, Any]


@dataclass(frozen=True)
class ChallengeInspectionRequest(CanonicalContract):
    session_id: str
    filenames: list[str] | None = None
    engines: list[str] | None = None


@dataclass(frozen=True)
class AnalysisRequest(CanonicalContract):
    session_id: str
    operation: str
    parameters: dict[str, Any] | None = None


@dataclass(frozen=True)
class OperationResult(CanonicalContract):
    success: bool
    status: str
    value: dict[str, Any]


@dataclass(frozen=True)
class AnalysisResult(CanonicalContract):
    success: bool
    status: str
    findings: list[dict[str, Any]]
    candidate_flags: list[dict[str, Any]]
    value: dict[str, Any]


@dataclass(frozen=True)
class StartInvestigationRequest(CanonicalContract):
    session_id: str
    filenames: list[str] | None = None
    engines: list[str] | None = None
    budgets: dict[str, int] | None = None
    investigation_id: str | None = None
    target_url: str | None = None
    candidate_verifier_sha256: str | None = None


@dataclass(frozen=True)
class InvestigationStatusResult(CanonicalContract):
    investigation_id: str
    session_id: str
    status: InvestigationStatus
    stopping_reason: str | None = None
    result: dict[str, Any] | None = None


@dataclass(frozen=True)
class InvestigationStartResult(CanonicalContract):
    investigation_id: str
    session_id: str
    status: InvestigationStatus
    result: dict[str, Any]


@dataclass(frozen=True)
class InvestigationStatusRequest(CanonicalContract):
    session_id: str
    investigation_id: str


@dataclass(frozen=True)
class InvestigationCancelRequest(CanonicalContract):
    session_id: str
    investigation_id: str


@dataclass(frozen=True)
class InvestigationCancelResult(CanonicalContract):
    investigation_id: str
    session_id: str
    status: str
    success: bool


@dataclass(frozen=True)
class CandidateVerificationRequest(CanonicalContract):
    candidate: str
    sha256: str


@dataclass(frozen=True)
class CandidateVerificationResult(CanonicalContract):
    candidate: str
    sha256: str
    status: VerificationStatus
    verified: bool


@dataclass(frozen=True)
class SpecialistCapability(CanonicalContract):
    name: str
    description: str
    classification: str
    workspace_required: bool


@dataclass(frozen=True)
class ToolAvailability(CanonicalContract):
    name: str
    supported: bool
    reason: str


@dataclass(frozen=True)
class CapabilityInventory(CanonicalContract):
    analysis_operations: dict[str, dict[str, Any]]
    tools: list[ToolAvailability]
    supervisor: dict[str, bool]


@dataclass(frozen=True)
class ReportReference(CanonicalContract):
    session_id: str
    filename: str
    size: int
    content_base64: str
