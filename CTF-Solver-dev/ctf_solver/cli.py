"""Provider-independent CTF-Solver command-line adapter."""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
from pathlib import Path
import sys
from typing import Any, TextIO
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .composition import ApplicationComposition
from .contracts import (
    AppError,
    ArtifactDeleteRequest,
    ArtifactDownloadReference,
    ArtifactDownloadRequest,
    ArtifactListRequest,
    ArtifactUploadRequest,
    CandidateVerificationRequest,
    ChallengeInspectionRequest,
    ChallengeIntakeRequest,
    CreateSessionRequest,
    DeleteSessionRequest,
    GetSessionRequest,
    InvestigationCancelRequest,
    InvestigationStatusRequest,
    ListSessionsRequest,
    StartInvestigationRequest,
    AnalysisRequest,
)


EXIT_OK = 0
EXIT_USAGE = 2
EXIT_APPLICATION = 3
EXIT_REMOTE = 4
EXIT_FILE = 5
DEFAULT_API_URL = os.environ.get(
    "CTF_SOLVER_URL",
    "http://127.0.0.1:5000/api/v1",
)
DEFAULT_TIMEOUT = 300
DEFAULT_MAX_UPLOAD_BYTES = 32 * 1024 * 1024


class CLIError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status: str,
        exit_code: int,
        payload: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.status = status
        self.exit_code = exit_code
        self.payload = payload


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, _request, _file, _code, _message, _headers, _url):
        return None


class RemoteRESTClient:
    """Small authenticated REST transport; it contains no solver logic."""

    def __init__(self, base_url: str, token: str, timeout: float = DEFAULT_TIMEOUT):
        parsed = urlsplit(base_url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise CLIError(
                "API URL must be an HTTP(S) URL without embedded credentials, query, or fragment",
                status="invalid_arguments",
                exit_code=EXIT_USAGE,
            )
        if not token or any(char in token for char in "\r\n"):
            raise CLIError(
                "A non-empty bearer token is required",
                status="authorization_failed",
                exit_code=EXIT_APPLICATION,
            )
        if timeout <= 0:
            raise CLIError(
                "Request timeout must be greater than zero",
                status="invalid_arguments",
                exit_code=EXIT_USAGE,
            )
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self._opener = build_opener(_NoRedirect())

    def request_json(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        status, content, _headers = self._request(method, path, body)
        try:
            value = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise CLIError(
                "REST service returned invalid JSON",
                status="remote_protocol_error",
                exit_code=EXIT_REMOTE,
            ) from error
        if not isinstance(value, dict):
            raise CLIError(
                "REST service returned a non-object JSON response",
                status="remote_protocol_error",
                exit_code=EXIT_REMOTE,
            )
        if not 200 <= status < 300:
            self._raise_response_error(status, value)
        return value

    def request_binary(self, method: str, path: str) -> tuple[bytes, dict[str, str]]:
        status, content, headers = self._request(method, path, None)
        if not 200 <= status < 300:
            self._raise_response_error(status, self._decode_error(content))
        return content, headers

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
    ) -> tuple[int, bytes, dict[str, str]]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return (
                    response.status,
                    response.read(),
                    {key.lower(): value for key, value in response.headers.items()},
                )
        except HTTPError as error:
            try:
                content = error.read(64 * 1024)
            finally:
                error.close()
            self._raise_response_error(error.code, self._decode_error(content))
        except (URLError, TimeoutError, OSError) as error:
            raise CLIError(
                f"Unable to reach the configured REST service ({type(error).__name__})",
                status="remote_unavailable",
                exit_code=EXIT_REMOTE,
            ) from error

    @staticmethod
    def _decode_error(content: bytes) -> dict[str, Any]:
        try:
            value = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    @staticmethod
    def _raise_response_error(status_code: int, payload: dict[str, Any]) -> None:
        message = payload.get("error")
        if not isinstance(message, str) or not message:
            message = f"REST service returned HTTP {status_code}"
        exit_code = EXIT_REMOTE if status_code >= 500 or status_code == 429 else EXIT_APPLICATION
        raise CLIError(
            message,
            status=str(payload.get("status", "remote_http_error")),
            exit_code=exit_code,
            payload=payload or {
                "success": False,
                "status": "remote_http_error",
                "error": message,
            },
        )


class LocalApplicationTransport:
    """Direct canonical application calls owned by an injected composition."""

    def __init__(self, composition: ApplicationComposition):
        if not isinstance(composition, ApplicationComposition):
            raise TypeError("local CLI mode requires an ApplicationComposition")
        self.composition = composition
        self.application = composition.application
        self.max_upload_bytes = composition.sessions.max_upload_bytes

    @staticmethod
    def _dict(result: Any) -> dict[str, Any]:
        if hasattr(result, "to_dict"):
            return result.to_dict()
        if isinstance(result, dict):
            return result
        raise TypeError("application operation returned a non-contract result")

    def create_session(self, request: CreateSessionRequest) -> dict[str, Any]:
        return self._dict(self.application.create_session(request))

    def list_sessions(self, request: ListSessionsRequest) -> dict[str, Any]:
        return self._dict(self.application.list_sessions(request))

    def get_session(self, request: GetSessionRequest) -> dict[str, Any]:
        return self._dict(self.application.get_session(request))

    def delete_session(self, request: DeleteSessionRequest) -> dict[str, Any]:
        return self._dict(self.application.delete_session(request))

    def intake_challenge(self, request: ChallengeIntakeRequest) -> dict[str, Any]:
        return self._dict(self.application.intake_challenge(request))

    def inspect_challenge(self, request: ChallengeInspectionRequest) -> dict[str, Any]:
        return self._dict(self.application.inspect_challenge(request))

    def list_artifacts(self, request: ArtifactListRequest) -> dict[str, Any]:
        return self._dict(self.application.list_artifacts(request))

    def download_artifact(self, request: ArtifactDownloadRequest) -> dict[str, Any]:
        return self._dict(self.application.download_artifact(request))

    def delete_artifact(self, request: ArtifactDeleteRequest) -> dict[str, Any]:
        return self._dict(self.application.delete_artifact(request))

    def run_analysis(self, request: AnalysisRequest) -> dict[str, Any]:
        return self._dict(self.application.run_analysis(request))

    def list_capabilities(self) -> dict[str, Any]:
        return self._dict(self.application.list_capabilities())

    def start_investigation(self, request: StartInvestigationRequest) -> dict[str, Any]:
        return self._dict(self.application.start_investigation(request))

    def investigation_status(self, request: InvestigationStatusRequest) -> dict[str, Any]:
        return self._dict(self.application.get_investigation_status(request))

    def cancel_investigation(self, request: InvestigationCancelRequest) -> dict[str, Any]:
        return self._dict(self.application.cancel_investigation(request))

    def verify_candidate(self, request: CandidateVerificationRequest) -> dict[str, Any]:
        return self._dict(self.application.verify_candidate(request))

    def get_report(self, session_id: str, filename: str) -> dict[str, Any]:
        return self._dict(self.application.get_report(session_id, filename))


class RemoteRESTTransport:
    """Canonical CLI operation mapping over the existing versioned REST API."""

    def __init__(self, client: RemoteRESTClient):
        self.client = client
        self.max_upload_bytes = DEFAULT_MAX_UPLOAD_BYTES

    @staticmethod
    def _id(value: str) -> str:
        return quote(value, safe="")

    @classmethod
    def _artifact_path(cls, value: str) -> str:
        return "/".join(quote(part, safe="") for part in value.split("/"))

    def create_session(self, request: CreateSessionRequest) -> dict[str, Any]:
        return self.client.request_json("POST", "sessions", request.to_dict())

    def list_sessions(self, _request: ListSessionsRequest) -> dict[str, Any]:
        return self.client.request_json("GET", "sessions")

    def get_session(self, request: GetSessionRequest) -> dict[str, Any]:
        return self.client.request_json("GET", f"sessions/{self._id(request.session_id)}")

    def delete_session(self, request: DeleteSessionRequest) -> dict[str, Any]:
        return self.client.request_json("DELETE", f"sessions/{self._id(request.session_id)}")

    def intake_challenge(self, request: ChallengeIntakeRequest) -> dict[str, Any]:
        return self.client.request_json(
            "POST",
            f"sessions/{self._id(request.session_id)}/intake",
            request.to_dict(),
        )

    def inspect_challenge(self, request: ChallengeInspectionRequest) -> dict[str, Any]:
        return self.client.request_json(
            "POST",
            f"sessions/{self._id(request.session_id)}/inspection",
            request.to_dict(),
        )

    def list_artifacts(self, request: ArtifactListRequest) -> dict[str, Any]:
        return self.client.request_json(
            "GET",
            f"sessions/{self._id(request.session_id)}/artifacts",
        )

    def download_artifact(self, request: ArtifactDownloadRequest) -> dict[str, Any]:
        content, _headers = self.client.request_binary(
            "GET",
            f"sessions/{self._id(request.session_id)}/artifacts/{self._artifact_path(request.filename)}",
        )
        return ArtifactDownloadReference(
            filename=request.filename,
            size=len(content),
            content_base64=base64.b64encode(content).decode("ascii"),
        ).to_dict()

    def delete_artifact(self, request: ArtifactDeleteRequest) -> dict[str, Any]:
        return self.client.request_json(
            "DELETE",
            f"sessions/{self._id(request.session_id)}/artifacts/{self._artifact_path(request.filename)}",
        )

    def run_analysis(self, request: AnalysisRequest) -> dict[str, Any]:
        return self.client.request_json(
            "POST",
            f"sessions/{self._id(request.session_id)}/analysis",
            request.to_dict(),
        )

    def list_capabilities(self) -> dict[str, Any]:
        return self.client.request_json("GET", "capabilities")

    def start_investigation(self, request: StartInvestigationRequest) -> dict[str, Any]:
        return self.client.request_json(
            "POST",
            f"sessions/{self._id(request.session_id)}/investigations",
            request.to_dict(),
        )

    def investigation_status(self, request: InvestigationStatusRequest) -> dict[str, Any]:
        return self.client.request_json(
            "GET",
            f"sessions/{self._id(request.session_id)}/investigations/{self._id(request.investigation_id)}",
        )

    def cancel_investigation(self, request: InvestigationCancelRequest) -> dict[str, Any]:
        return self.client.request_json(
            "POST",
            f"sessions/{self._id(request.session_id)}/investigations/{self._id(request.investigation_id)}/cancel",
        )

    def verify_candidate(self, request: CandidateVerificationRequest) -> dict[str, Any]:
        return self.client.request_json("POST", "candidates/verify", request.to_dict())

    def get_report(self, session_id: str, filename: str) -> dict[str, Any]:
        content, _headers = self.client.request_binary(
            "GET",
            f"sessions/{self._id(session_id)}/reports/{self._artifact_path(filename)}",
        )
        return ArtifactDownloadReference(
            filename=filename,
            size=len(content),
            content_base64=base64.b64encode(content).decode("ascii"),
        ).to_dict()


class CLIAdapter:
    """Map parsed CLI commands to application contracts and transport operations."""

    def __init__(
        self,
        *,
        composition: ApplicationComposition | None = None,
        remote_transport: RemoteRESTTransport | None = None,
    ):
        if (composition is None) == (remote_transport is None):
            raise ValueError("provide exactly one of composition or remote_transport")
        self.transport = (
            LocalApplicationTransport(composition)
            if composition is not None
            else remote_transport
        )

    def execute(self, args: argparse.Namespace) -> dict[str, Any]:
        group, action = args.group, args.action
        if group == "sessions":
            if action == "create":
                return self.transport.create_session(CreateSessionRequest(owner=args.owner))
            if action == "list":
                return self.transport.list_sessions(ListSessionsRequest())
            if action == "get":
                return self.transport.get_session(GetSessionRequest(args.session_id))
            return self.transport.delete_session(DeleteSessionRequest(args.session_id))

        if group == "challenge":
            if action == "intake":
                content = _read_file(args.archive, self.transport.max_upload_bytes)
                request = ChallengeIntakeRequest(
                    session_id=args.session_id,
                    filename=Path(args.archive).name,
                    content_base64=base64.b64encode(content).decode("ascii"),
                )
                return self.transport.intake_challenge(request)
            if action == "inspect":
                return self.transport.inspect_challenge(ChallengeInspectionRequest(
                    session_id=args.session_id,
                    filenames=args.filename,
                    engines=args.engine,
                ))

        if group == "artifacts":
            if action == "list":
                return self.transport.list_artifacts(ArtifactListRequest(args.session_id))
            if action == "inspect":
                result = self.transport.run_analysis(AnalysisRequest(
                    session_id=args.session_id,
                    operation="forensics.file",
                    parameters={
                        "filename": args.filename,
                        "verify_archive": args.verify_archive,
                    },
                ))
                return result
            if action == "download":
                result = self.transport.download_artifact(ArtifactDownloadRequest(
                    session_id=args.session_id,
                    filename=args.filename,
                ))
                return _save_download(
                    result,
                    args.output,
                    args.force,
                )
            result = self.transport.delete_artifact(ArtifactDeleteRequest(
                session_id=args.session_id,
                filename=args.filename,
            ))
            return result

        if group == "analysis":
            if action == "capabilities":
                return self.transport.list_capabilities()
            return self.transport.run_analysis(AnalysisRequest(
                session_id=args.session_id,
                operation=args.operation,
                parameters=_parse_json_object(args.parameters, "--parameters"),
            ))

        if group == "investigations":
            if action == "start":
                return self.transport.start_investigation(StartInvestigationRequest(
                    session_id=args.session_id,
                    filenames=args.filename,
                    engines=args.engine,
                    budgets=_parse_budgets(args.budgets),
                    investigation_id=args.investigation_id,
                    target_url=args.target_url,
                    candidate_verifier_sha256=args.candidate_verifier_sha256,
                ))
            if action == "status":
                return self.transport.investigation_status(InvestigationStatusRequest(
                    session_id=args.session_id,
                    investigation_id=args.investigation_id,
                ))
            return self.transport.cancel_investigation(InvestigationCancelRequest(
                session_id=args.session_id,
                investigation_id=args.investigation_id,
            ))

        if group == "verify":
            return self.transport.verify_candidate(CandidateVerificationRequest(
                candidate=args.candidate,
                sha256=args.sha256,
            ))

        if group == "reports":
            result = self.transport.get_report(args.session_id, args.filename)
            return _save_download(result, args.output, args.force)

        raise CLIError(
            "Unsupported CLI command",
            status="invalid_arguments",
            exit_code=EXIT_USAGE,
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctf-solver",
        description="Investigate CTF challenges through the shared CTF-Solver application.",
    )
    parser.add_argument(
        "--mode",
        choices=("local", "remote"),
        default=os.environ.get("CTF_SOLVER_MODE", "local"),
        help="Use the local application composition or a remote REST service.",
    )
    parser.add_argument(
        "--api-url",
        default=DEFAULT_API_URL,
        help="Versioned REST base URL (remote mode; default: %(default)s).",
    )
    parser.add_argument(
        "--token-env",
        default="CTF_SOLVER_TOKEN",
        help="Environment variable containing the remote bearer token (never pass the token as an argument).",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=DEFAULT_TIMEOUT,
        help="Remote request timeout in seconds.",
    )
    parser.add_argument("--json", dest="json_output", action="store_true", help="Emit one JSON result to stdout.")

    groups = parser.add_subparsers(dest="group", required=True)

    sessions = groups.add_parser("sessions", help="Create and manage sessions.")
    session_commands = sessions.add_subparsers(dest="action", required=True)
    create = session_commands.add_parser("create", help="Create a session.")
    create.add_argument("--owner", help="Optional owner identifier; the application enforces its fixed owner.")
    _add_json_flag(create)
    list_sessions = session_commands.add_parser("list", help="List owned sessions.")
    _add_json_flag(list_sessions)
    get_session = session_commands.add_parser("get", help="Get a session and challenge context.")
    get_session.add_argument("session_id")
    _add_json_flag(get_session)
    delete_session = session_commands.add_parser("delete", help="Delete a session and its owned runtime resources.")
    delete_session.add_argument("session_id")
    _add_json_flag(delete_session)

    challenge = groups.add_parser("challenge", help="Intake and inspect challenge files.")
    challenge_commands = challenge.add_subparsers(dest="action", required=True)
    intake = challenge_commands.add_parser("intake", help="Safely intake a ZIP archive into a session.")
    intake.add_argument("session_id")
    intake.add_argument("archive", help="Path to a local challenge ZIP archive.")
    _add_json_flag(intake)
    inspect = challenge_commands.add_parser("inspect", help="Analyze files already in a session.")
    inspect.add_argument("session_id")
    inspect.add_argument("--filename", action="append", help="Session-relative path; repeat to filter.")
    inspect.add_argument("--engine", action="append", help="Engine name; repeat to select multiple.")
    _add_json_flag(inspect)

    artifacts = groups.add_parser("artifacts", help="List, inspect, download, and delete artifacts.")
    artifact_commands = artifacts.add_subparsers(dest="action", required=True)
    artifact_list = artifact_commands.add_parser("list", help="List session artifacts.")
    artifact_list.add_argument("session_id")
    _add_json_flag(artifact_list)
    artifact_inspect = artifact_commands.add_parser("inspect", help="Run the registered forensics.file inspection.")
    artifact_inspect.add_argument("session_id")
    artifact_inspect.add_argument("filename", help="Session-relative artifact path.")
    artifact_inspect.add_argument("--verify-archive", action="store_true")
    _add_json_flag(artifact_inspect)
    artifact_download = artifact_commands.add_parser("download", help="Save an artifact to a local file.")
    artifact_download.add_argument("session_id")
    artifact_download.add_argument("filename", help="Session-relative artifact path.")
    artifact_download.add_argument("--output", help="Destination path (default: artifact basename).")
    artifact_download.add_argument("--force", action="store_true", help="Replace an existing destination file.")
    _add_json_flag(artifact_download)
    artifact_delete = artifact_commands.add_parser("delete", help="Delete a session artifact.")
    artifact_delete.add_argument("session_id")
    artifact_delete.add_argument("filename")
    _add_json_flag(artifact_delete)

    analysis = groups.add_parser("analysis", help="Discover and run registered analysis operations.")
    analysis_commands = analysis.add_subparsers(dest="action", required=True)
    capabilities = analysis_commands.add_parser("capabilities", help="List application and tool capabilities.")
    _add_json_flag(capabilities)
    run_analysis = analysis_commands.add_parser("run", help="Run one registered analysis operation.")
    run_analysis.add_argument("session_id")
    run_analysis.add_argument("operation")
    run_analysis.add_argument(
        "--parameters",
        default="{}",
        help="Operation parameters as a JSON object.",
    )
    _add_json_flag(run_analysis)

    investigations = groups.add_parser("investigations", help="Start, inspect, or cancel investigations.")
    investigation_commands = investigations.add_subparsers(dest="action", required=True)
    start = investigation_commands.add_parser("start", help="Start an evidence-driven investigation.")
    start.add_argument("session_id")
    start.add_argument("--filename", action="append", help="Session-relative input path; repeat to filter.")
    start.add_argument("--engine", action="append", help="Engine name; repeat to select multiple.")
    start.add_argument("--budgets", default="{}", help="Investigation budgets as a JSON object.")
    start.add_argument("--investigation-id", help="Optional UUID; generated by the core/API when omitted.")
    start.add_argument("--target-url", help="Live target URL; requires an authorized runtime and scope.")
    start.add_argument("--candidate-verifier-sha256")
    _add_json_flag(start)
    status = investigation_commands.add_parser("status", help="Get the current investigation status.")
    status.add_argument("session_id")
    status.add_argument("investigation_id")
    _add_json_flag(status)
    cancel = investigation_commands.add_parser("cancel", help="Request cancellation of an investigation.")
    cancel.add_argument("session_id")
    cancel.add_argument("investigation_id")
    _add_json_flag(cancel)

    verify = groups.add_parser("verify", help="Verify candidate values.")
    verify_commands = verify.add_subparsers(dest="action", required=True)
    verify_candidate = verify_commands.add_parser("candidate", help="Compare candidate SHA-256 with the supplied digest.")
    verify_candidate.add_argument("candidate")
    verify_candidate.add_argument("--sha256", required=True)
    _add_json_flag(verify_candidate)

    reports = groups.add_parser("reports", help="Retrieve session reports.")
    report_commands = reports.add_subparsers(dest="action", required=True)
    get_report = report_commands.add_parser("get", help="Save a report artifact to a local file.")
    get_report.add_argument("session_id")
    get_report.add_argument("filename", help="Session-relative report path.")
    get_report.add_argument("--output", help="Destination path (default: report basename).")
    get_report.add_argument("--force", action="store_true", help="Replace an existing destination file.")
    _add_json_flag(get_report)
    return parser


def main(
    argv: list[str] | None = None,
    *,
    composition: ApplicationComposition | None = None,
    remote_transport: RemoteRESTTransport | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    owned_composition = None
    try:
        if args.mode == "local":
            if remote_transport is not None:
                raise CLIError(
                    "A remote transport cannot be used in local mode",
                    status="invalid_arguments",
                    exit_code=EXIT_USAGE,
                )
            if composition is None:
                owned_composition = ApplicationComposition()
                composition = owned_composition
            adapter = CLIAdapter(composition=composition)
        else:
            if composition is not None:
                raise CLIError(
                    "A local composition cannot be used in remote mode",
                    status="invalid_arguments",
                    exit_code=EXIT_USAGE,
                )
            if remote_transport is None:
                token = os.environ.get(args.token_env)
                if not token and sys.stdin.isatty():
                    token = getpass.getpass("REST bearer token: ")
                if not token:
                    raise CLIError(
                        f"Set {args.token_env} or run interactively to enter the REST bearer token.",
                        status="authorization_failed",
                        exit_code=EXIT_APPLICATION,
                    )
                remote_transport = RemoteRESTTransport(
                    RemoteRESTClient(args.api_url, token, timeout=args.timeout)
                )
            adapter = CLIAdapter(remote_transport=remote_transport)

        if (
            args.mode == "local"
            and args.group == "investigations"
            and args.action == "start"
            and not args.json_output
        ):
            print(
                "Starting investigation; local application execution is synchronous.",
                file=stderr,
                flush=True,
            )
        result = adapter.execute(args)
        if _is_failed_result(result):
            _emit_result(result, args.json_output, stdout, stderr)
            return EXIT_APPLICATION
        _emit_result(result, args.json_output, stdout, stderr)
        return EXIT_OK
    except CLIError as error:
        payload = error.payload or {
            "success": False,
            "status": error.status,
            "error": error.message,
        }
        _emit_result(payload, args.json_output, stdout, stderr, error=True)
        return error.exit_code
    except AppError as error:
        _emit_result(error.to_dict(), args.json_output, stdout, stderr, error=True)
        return EXIT_USAGE if error.kind.value == "invalid_arguments" else EXIT_APPLICATION
    except OSError as error:
        cli_error = {
            "success": False,
            "status": "file_error",
            "error": f"Local file operation failed ({type(error).__name__})",
        }
        _emit_result(cli_error, args.json_output, stdout, stderr, error=True)
        return EXIT_FILE
    finally:
        if owned_composition is not None:
            owned_composition.shutdown()


def _read_file(path_value: str, limit: int) -> bytes:
    path = Path(path_value)
    try:
        with path.open("rb") as source:
            content = source.read(limit + 1)
    except OSError:
        raise
    if len(content) > limit:
        raise CLIError(
            f"Input archive exceeds the {limit}-byte upload limit",
            status="quota_exceeded",
            exit_code=EXIT_USAGE,
        )
    return content


def _save_download(
    result: dict[str, Any],
    output: str | None,
    force: bool,
) -> dict[str, Any]:
    try:
        content = base64.b64decode(result["content_base64"], validate=True)
        filename = str(result["filename"])
        destination = Path(output).expanduser() if output else Path(filename).name
        if destination.exists() and not force:
            raise CLIError(
                f"Destination already exists: {destination}; use --force to replace it",
                status="file_exists",
                exit_code=EXIT_FILE,
            )
        if force:
            destination.write_bytes(content)
        else:
            with destination.open("xb") as target:
                target.write(content)
    except CLIError:
        raise
    except (KeyError, ValueError, TypeError) as error:
        raise CLIError(
            "Application returned an invalid artifact download",
            status="invalid_response",
            exit_code=EXIT_APPLICATION,
        ) from error
    return {
        "success": True,
        "filename": filename,
        "size": len(content),
        "saved_to": str(destination.resolve()),
    }


def _parse_json_object(value: str, option: str) -> dict[str, Any]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as error:
        raise CLIError(
            f"{option} must contain valid JSON",
            status="invalid_arguments",
            exit_code=EXIT_USAGE,
        ) from error
    if not isinstance(parsed, dict):
        raise CLIError(
            f"{option} must be a JSON object",
            status="invalid_arguments",
            exit_code=EXIT_USAGE,
        )
    return parsed


def _parse_budgets(value: str) -> dict[str, int]:
    parsed = _parse_json_object(value, "--budgets")
    if any(not isinstance(key, str) or type(item) is not int for key, item in parsed.items()):
        raise CLIError(
            "--budgets values must be integers",
            status="invalid_arguments",
            exit_code=EXIT_USAGE,
        )
    return parsed


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive number") from error
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def _add_json_flag(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit one JSON result to stdout.",
    )


def _is_failed_result(result: dict[str, Any]) -> bool:
    return (
        result.get("success") is False
        or result.get("status") in {"failed", "analysis_error", "scope_blocked"}
    )


def _emit_result(
    result: dict[str, Any],
    json_output: bool,
    stdout: TextIO,
    stderr: TextIO,
    *,
    error: bool = False,
) -> None:
    if json_output:
        print(json.dumps(result, ensure_ascii=False, indent=2), file=stdout)
        return
    stream = stderr if error else stdout
    if not isinstance(result, dict):
        print(result, file=stream)
        return
    for key, value in result.items():
        label = key.replace("_", " ").capitalize()
        if isinstance(value, (dict, list)):
            print(f"{label}:", file=stream)
            print(json.dumps(value, ensure_ascii=False, indent=2), file=stream)
        elif value is not None:
            print(f"{label}: {value}", file=stream)


if __name__ == "__main__":
    raise SystemExit(main())
