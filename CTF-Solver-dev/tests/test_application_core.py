import base64
import hashlib
import io
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ctf_solver.application import CtfSolverApplication
from ctf_solver.contracts import (
    AppError,
    ArtifactDeleteRequest,
    ArtifactDownloadRequest,
    ArtifactListRequest,
    ArtifactUploadRequest,
    CandidateVerificationRequest,
    ChallengeIntakeRequest,
    ChallengeInspectionRequest,
    CreateSessionRequest,
    DeleteSessionRequest,
    GetSessionRequest,
    InvestigationStatusRequest,
    StartInvestigationRequest,
    AnalysisRequest,
    ErrorKind,
    VerificationStatus,
)
from ctf_solver.sessions import SessionStore


class ContractTests(unittest.TestCase):
    def test_contract_round_trip_and_version(self):
        request = CreateSessionRequest(owner="local")
        restored = CreateSessionRequest.from_dict(request.to_dict())
        self.assertEqual("local", restored.owner)
        self.assertEqual("1.0", request.to_dict()["contract_version"])

    def test_contract_rejects_unknown_version_and_fields(self):
        with self.assertRaises(AppError) as error:
            CreateSessionRequest.from_dict({
                "contract_version": "2.0",
                "owner": "local",
            })
        self.assertEqual(ErrorKind.INVALID_ARGUMENTS, error.exception.kind)

        with self.assertRaises(AppError) as error:
            CreateSessionRequest.from_dict({
                "owner": "local",
                "unexpected": True,
            })
        self.assertEqual(ErrorKind.INVALID_ARGUMENTS, error.exception.kind)

    def test_contract_rejects_required_empty_identifier(self):
        with self.assertRaises(AppError):
            AnalysisRequest(session_id="", operation="crypto.text")

    def test_nested_contract_deserialization(self):
        from ctf_solver.contracts import ArtifactMetadata, ArtifactUploadResult
        result = ArtifactUploadResult.from_dict({
            "contract_version": "1.0",
            "success": True,
            "artifact": {"filename": "fixture.txt", "size": 12},
        })
        self.assertIsInstance(result.artifact, ArtifactMetadata)

    def test_candidate_verification_contract_serializes_enum(self):
        from ctf_solver.contracts import CandidateVerificationResult
        result = CandidateVerificationResult(
            candidate="CTF{test}",
            sha256="0" * 64,
            status=VerificationStatus.UNVERIFIED,
            verified=False,
        )
        value = result.to_dict()
        self.assertEqual("unverified", value["status"])


class ApplicationCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SessionStore(root=self.temp.name, quota_bytes=4096)
        self.app = CtfSolverApplication(session_store=self.store)

    def tearDown(self):
        self.temp.cleanup()

    def test_application_imports_without_mcp_or_http_modules(self):
        import ctf_solver.application as application
        self.assertIsNotNone(application.CtfSolverApplication)

    def test_challenge_intake_creates_persistent_context(self):
        session = self.app.create_session(CreateSessionRequest())
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
            output.writestr("fixture.txt", "CTF{application_intake}")
        intake = self.app.intake_challenge(ChallengeIntakeRequest(
            session_id=session.session_id,
            filename="challenge.zip",
            content_base64=base64.b64encode(archive.getvalue()).decode("ascii"),
        ))
        self.assertEqual("challenge_recon.json", intake.report_artifact)
        self.assertEqual(1, intake.report["file_count"])

        view = self.app.get_session(GetSessionRequest(session_id=session.session_id))
        self.assertTrue(view.challenge_context)
        self.assertEqual(["fixture.txt"], view.challenge_context["extracted_files"])

    def test_session_artifact_and_report_lifecycle(self):
        session = self.app.create_session(CreateSessionRequest(owner="local"))
        self.assertTrue(session.session_id)

        uploaded = self.app.upload_artifact(ArtifactUploadRequest(
            session_id=session.session_id,
            filename="fixtures/clue.txt",
            content_base64=base64.b64encode(b"CTF{core_fixture}").decode("ascii"),
        ))
        self.assertEqual("fixtures/clue.txt", uploaded.artifact.filename)

        listing = self.app.list_artifacts(ArtifactListRequest(session_id=session.session_id))
        self.assertEqual(["fixtures/clue.txt"], [item.filename for item in listing.artifacts])

        downloaded = self.app.download_artifact(ArtifactDownloadRequest(
            session_id=session.session_id,
            filename="fixtures/clue.txt",
        ))
        self.assertEqual(base64.b64encode(b"CTF{core_fixture}").decode("ascii"),
                         downloaded.content_base64)

        deleted = self.app.delete_artifact(ArtifactDeleteRequest(
            session_id=session.session_id,
            filename="fixtures/clue.txt",
        ))
        self.assertTrue(deleted.deleted)

        with self.assertRaises(AppError) as error:
            self.app.download_artifact(ArtifactDownloadRequest(
                session_id=session.session_id,
                filename="fixtures/clue.txt",
            ))
        self.assertEqual(ErrorKind.MISSING_ARTIFACT, error.exception.kind)

        removed = self.app.delete_session(DeleteSessionRequest(session_id=session.session_id))
        self.assertTrue(removed.deleted)

    def test_invalid_session_and_owner_are_authorization_or_missing_session_errors(self):
        with self.assertRaises(AppError) as error:
            self.app.get_session({"session_id": "00000000-0000-0000-0000-000000000001"})
        self.assertEqual(ErrorKind.MISSING_SESSION, error.exception.kind)

        with self.assertRaises(AppError) as error:
            self.app.create_session(CreateSessionRequest(owner="different-owner"))
        self.assertEqual(ErrorKind.AUTHORIZATION_FAILED, error.exception.kind)

    def test_analysis_dispatch_and_challenge_inspection(self):
        session = self.app.create_session(CreateSessionRequest())
        result = self.app.run_analysis(AnalysisRequest(
            session_id=session.session_id,
            operation="crypto.text",
            parameters={"text": "SGVsbG8gQ1RG", "source_file": "fixture.txt"},
        ))
        self.assertTrue(result.success)
        self.assertEqual("analyzed", result.status)

        self.app.upload_artifact(ArtifactUploadRequest(
            session_id=session.session_id,
            filename="fixture.txt",
            content_base64=base64.b64encode(b"ordinary fixture").decode("ascii"),
        ))
        inspection = self.app.inspect_challenge(ChallengeInspectionRequest(
            session_id=session.session_id,
            engines=["misc"],
        ))
        self.assertTrue(inspection.success)

    def test_candidate_verification_is_exact_sha256(self):
        candidate = "CTF{application_core}"
        digest = hashlib.sha256(candidate.encode("ascii")).hexdigest()
        result = self.app.verify_candidate(CandidateVerificationRequest(
            candidate=candidate,
            sha256=digest,
        ))
        self.assertTrue(result.verified)
        self.assertEqual(VerificationStatus.CHALLENGE_VERIFIED, result.status)

        rejected = self.app.verify_candidate(CandidateVerificationRequest(
            candidate="wrong",
            sha256=digest,
        ))
        self.assertFalse(rejected.verified)
        self.assertEqual(VerificationStatus.UNVERIFIED, rejected.status)

    def test_capabilities_are_transport_independent(self):
        capabilities = self.app.list_capabilities()
        self.assertIn("analysis_operations", capabilities.to_dict())
        self.assertIn("tools", capabilities.to_dict())
        self.assertIn("supervisor", capabilities.to_dict())

    def test_investigation_status_and_cancellation_with_mocked_result(self):
        session = self.app.create_session(CreateSessionRequest())
        entered = threading.Event()
        release = threading.Event()

        def mock_run_analysis(operation, parameters, workspace, web_runtime=None):
            entered.set()
            release.wait(timeout=5)
            return {
                "success": True,
                "status": "completed",
                "findings": [],
                "candidate_flags": [],
                "stopping_reason": "operation_queue_exhausted",
                "investigation_id": parameters["investigation_id"],
            }

        result_box = []

        def start():
            result = self.app.start_investigation(StartInvestigationRequest(
                session_id=session.session_id,
                engines=["misc"],
            ))
            result_box.append(result)

        with patch("ctf_solver.application.run_analysis", side_effect=mock_run_analysis):
            worker = threading.Thread(target=start)
            worker.start()
            self.assertTrue(entered.wait(timeout=5))

            investigation_id = next(
                key[1] for key in self.app._investigation_events
                if key[0] == session.session_id
            )
            status = self.app.get_investigation_status(InvestigationStatusRequest(
                session_id=session.session_id,
                investigation_id=investigation_id,
            ))
            self.assertEqual("running", status.status.value)

            cancellation = self.app.cancel_investigation({
                "session_id": session.session_id,
                "investigation_id": investigation_id,
            })
            self.assertTrue(cancellation.success)
            release.set()
            worker.join(timeout=5)

        self.assertFalse(worker.is_alive())
        self.assertEqual("cancelled", result_box[0].status.value)

    def test_investigation_status_unknown_is_not_a_fake_running_state(self):
        session = self.app.create_session(CreateSessionRequest())
        status = self.app.get_investigation_status(InvestigationStatusRequest(
            session_id=session.session_id,
            investigation_id="00000000-0000-0000-0000-000000000001",
        ))
        self.assertEqual("unknown", status.status.value)

    def test_report_retrieval_uses_session_artifact_authorization(self):
        session = self.app.create_session(CreateSessionRequest())
        content = b"{\"synthetic\": true}"
        self.app.upload_artifact(ArtifactUploadRequest(
            session_id=session.session_id,
            filename="Reports/fixture.json",
            content_base64=base64.b64encode(content).decode("ascii"),
        ))
        report = self.app.get_report(session.session_id, "Reports/fixture.json")
        self.assertEqual(base64.b64encode(content).decode("ascii"), report.content_base64)

    def test_error_does_not_expose_sensitive_values(self):
        with self.assertRaises(AppError) as error:
            self.app.get_session(GetSessionRequest(session_id="../sensitive"))
        self.assertNotIn("C:\\", error.exception.to_dict()["error"])
        self.assertEqual(ErrorKind.MISSING_SESSION, error.exception.kind)


if __name__ == "__main__":
    unittest.main()
