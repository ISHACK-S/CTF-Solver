import base64
import hashlib
import io
import json
import tempfile
import threading
import time
import unittest
import uuid
import zipfile
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import requests

from ctf_solver.analysis.registry import ANALYSIS_OPERATIONS
from ctf_solver.composition import ApplicationComposition
from ctf_solver.rest_api import RestAPIAdapter
from ctf_solver.service import ExecutionRequestHandler
from ctf_solver.sessions import SessionStore


class RestAPIAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SessionStore(
            root=self.temp.name,
            quota_bytes=2048,
            max_upload_bytes=1024,
        )
        self.composition = ApplicationComposition(session_store=self.store)
        self.api = self.composition.rest_api

    def tearDown(self):
        self.composition.shutdown()
        self.temp.cleanup()

    @staticmethod
    def json_body(response):
        return json.loads(response.body.decode("utf-8"))

    def create_session(self):
        response = self.api.handle("POST", "/api/v1/sessions", {})
        self.assertEqual(201, response.status_code)
        return self.json_body(response)["session_id"]

    def test_session_crud_and_fixed_owner_authorization(self):
        created = self.api.handle("POST", "/api/v1/sessions", {"owner": "local"})
        self.assertEqual(201, created.status_code)
        session_id = self.json_body(created)["session_id"]

        forbidden = self.api.handle("POST", "/api/v1/sessions", {"owner": "other"})
        self.assertEqual(403, forbidden.status_code)
        self.assertEqual("authorization_failed", self.json_body(forbidden)["status"])

        listed = self.api.handle("GET", "/api/v1/sessions")
        self.assertEqual([session_id], [
            item["session_id"] for item in self.json_body(listed)["sessions"]
        ])
        retrieved = self.api.handle("GET", f"/api/v1/sessions/{session_id}")
        self.assertEqual(session_id, self.json_body(retrieved)["session_id"])

        missing = self.api.handle("GET", f"/api/v1/sessions/{uuid.uuid4()}")
        self.assertEqual(404, missing.status_code)
        self.assertEqual("missing_session", self.json_body(missing)["status"])

        deleted = self.api.handle("DELETE", f"/api/v1/sessions/{session_id}")
        self.assertEqual(200, deleted.status_code)
        self.assertTrue(self.json_body(deleted)["deleted"])
        self.assertIsNone(self.store.get(session_id, "local"))

    def test_artifact_upload_listing_binary_download_delete_and_quota(self):
        session_id = self.create_session()
        content = b"nested artifact bytes"
        upload = self.api.handle("POST", f"/api/v1/sessions/{session_id}/artifacts", {
            "session_id": session_id,
            "filename": "reports/evidence.bin",
            "content_base64": base64.b64encode(content).decode("ascii"),
        })
        self.assertEqual(201, upload.status_code)

        listing = self.api.handle("GET", f"/api/v1/sessions/{session_id}/artifacts")
        self.assertEqual(
            "reports/evidence.bin",
            self.json_body(listing)["artifacts"][0]["filename"],
        )
        downloaded = self.api.handle(
            "GET",
            f"/api/v1/sessions/{session_id}/artifacts/reports/evidence.bin",
        )
        self.assertEqual(200, downloaded.status_code)
        self.assertEqual(content, downloaded.body)
        self.assertEqual("application/octet-stream", downloaded.content_type)
        self.assertIn("filename*=UTF-8''", downloaded.headers["Content-Disposition"])

        invalid_path = self.api.handle(
            "GET",
            f"/api/v1/sessions/{session_id}/artifacts/%2e%2e/outside",
        )
        self.assertEqual(400, invalid_path.status_code)

        first_quota_file = self.api.handle("POST", f"/api/v1/sessions/{session_id}/artifacts", {
            "session_id": session_id,
            "filename": "quota-first.bin",
            "content_base64": base64.b64encode(b"x" * 1024).decode("ascii"),
        })
        self.assertEqual(201, first_quota_file.status_code)
        over_quota = self.api.handle("POST", f"/api/v1/sessions/{session_id}/artifacts", {
            "session_id": session_id,
            "filename": "quota-second.bin",
            "content_base64": base64.b64encode(b"y" * 1024).decode("ascii"),
        })
        self.assertEqual(413, over_quota.status_code)
        self.assertEqual("quota_exceeded", self.json_body(over_quota)["status"])

        deleted = self.api.handle(
            "DELETE",
            f"/api/v1/sessions/{session_id}/artifacts/reports/evidence.bin",
        )
        self.assertEqual(200, deleted.status_code)
        self.assertTrue(self.json_body(deleted)["deleted"])

    def test_artifacts_are_session_isolated_and_body_session_must_match_url(self):
        first_session = self.create_session()
        second_session = self.create_session()
        upload = self.api.handle(
            "POST",
            f"/api/v1/sessions/{first_session}/artifacts",
            {
                "session_id": first_session,
                "filename": "private.bin",
                "content_base64": base64.b64encode(b"private").decode("ascii"),
            },
        )
        self.assertEqual(201, upload.status_code)

        crossed = self.api.handle(
            "GET",
            f"/api/v1/sessions/{second_session}/artifacts/private.bin",
        )
        self.assertEqual(404, crossed.status_code)
        self.assertEqual("missing_artifact", self.json_body(crossed)["status"])

        mismatched = self.api.handle(
            "POST",
            f"/api/v1/sessions/{second_session}/artifacts",
            {
                "session_id": first_session,
                "filename": "private.bin",
                "content_base64": base64.b64encode(b"private").decode("ascii"),
            },
        )
        self.assertEqual(400, mismatched.status_code)

    def test_challenge_intake_inspection_analysis_and_report_download(self):
        session_id = self.create_session()
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as challenge:
            challenge.writestr("README.txt", "synthetic challenge fixture")
        intake = self.api.handle("POST", f"/api/v1/sessions/{session_id}/intake", {
            "session_id": session_id,
            "filename": "challenge.zip",
            "content_base64": base64.b64encode(archive.getvalue()).decode("ascii"),
        })
        self.assertEqual(200, intake.status_code, self.json_body(intake))
        report_name = self.json_body(intake)["report_artifact"]
        report = self.api.handle(
            "GET",
            f"/api/v1/sessions/{session_id}/reports/{report_name}",
        )
        self.assertEqual(200, report.status_code)
        self.assertEqual("application/octet-stream", report.content_type)
        self.assertIn(b'"files"', report.body)

        inspection = self.api.handle(
            "POST",
            f"/api/v1/sessions/{session_id}/inspection",
            {"session_id": session_id},
        )
        self.assertEqual(200, inspection.status_code, self.json_body(inspection))
        self.assertIn("findings", self.json_body(inspection))

        analysis = self.api.handle(
            "POST",
            f"/api/v1/sessions/{session_id}/analysis",
            {
                "session_id": session_id,
                "operation": "crypto.text",
                "parameters": {"text": "synthetic cipher text"},
            },
        )
        self.assertEqual(200, analysis.status_code, self.json_body(analysis))
        self.assertIn("value", self.json_body(analysis))

        unsupported = self.api.handle(
            "POST",
            f"/api/v1/sessions/{session_id}/analysis",
            {
                "session_id": session_id,
                "operation": "not.registered",
                "parameters": {},
            },
        )
        self.assertEqual(501, unsupported.status_code)
        self.assertEqual("unsupported", self.json_body(unsupported)["status"])

    def test_candidate_verification_and_live_capability_discovery(self):
        candidate = "flag{synthetic}"
        digest = hashlib.sha256(candidate.encode()).hexdigest()
        verified = self.api.handle("POST", "/api/v1/candidates/verify", {
            "candidate": candidate,
            "sha256": digest,
        })
        self.assertTrue(self.json_body(verified)["verified"])

        invalid = self.api.handle("POST", "/api/v1/candidates/verify", {
            "candidate": candidate,
            "sha256": "not-a-digest",
        })
        self.assertEqual(400, invalid.status_code)

        capabilities = self.api.handle("GET", "/api/v1/capabilities")
        data = self.json_body(capabilities)
        self.assertEqual("1", data["api_version"])
        analysis_ids = {
            item["identifier"].removeprefix("analysis.")
            for item in data["analysis_operations"]
        }
        self.assertEqual(set(ANALYSIS_OPERATIONS), analysis_ids)
        operation_ids = {
            item["identifier"] for item in data["application_operations"]
        }
        self.assertIn("application.create_session", operation_ids)
        self.assertIn("application.get_report", operation_ids)

    def test_investigation_accept_poll_cancel_and_finish(self):
        session_id = self.create_session()
        investigation_id = str(uuid.uuid4())
        entered = threading.Event()
        release = threading.Event()

        def wait_for_cancel(operation, parameters, workspace, **_kwargs):
            entered.set()
            self.assertTrue(release.wait(5))
            return {"success": True, "status": "completed", "stopping_reason": "test"}

        with patch("ctf_solver.application.run_analysis", side_effect=wait_for_cancel):
            missing_session_id = str(uuid.uuid4())
            missing = self.api.handle(
                "POST",
                f"/api/v1/sessions/{missing_session_id}/investigations",
                {"session_id": missing_session_id},
            )
            self.assertEqual(404, missing.status_code)

            accepted = self.api.handle(
                "POST",
                f"/api/v1/sessions/{session_id}/investigations",
                {
                    "session_id": session_id,
                    "investigation_id": investigation_id,
                },
            )
            self.assertEqual(202, accepted.status_code)
            self.assertTrue(entered.wait(2))

            status = self.api.handle(
                "GET",
                f"/api/v1/sessions/{session_id}/investigations/{investigation_id}",
            )
            self.assertEqual("running", self.json_body(status)["status"])

            cancelled = self.api.handle(
                "POST",
                f"/api/v1/sessions/{session_id}/investigations/{investigation_id}/cancel",
            )
            self.assertTrue(self.json_body(cancelled)["success"])
            release.set()

            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                status = self.api.handle(
                    "GET",
                    f"/api/v1/sessions/{session_id}/investigations/{investigation_id}",
                )
                if self.json_body(status)["status"] == "cancelled":
                    break
                time.sleep(0.01)
            self.assertEqual("cancelled", self.json_body(status)["status"])

    def test_session_deletion_cancels_running_rest_investigation_before_teardown(self):
        session_id = self.create_session()
        entered = threading.Event()

        def wait_until_cancelled(_operation, parameters, _workspace, **_kwargs):
            entered.set()
            cancellation = parameters["_cancellation_event"]
            deadline = time.monotonic() + 3
            while not cancellation.is_set() and time.monotonic() < deadline:
                time.sleep(0.005)
            return {
                "success": cancellation.is_set(),
                "status": "cancelled",
                "stopping_reason": "cancelled",
            }

        with patch("ctf_solver.application.run_analysis", side_effect=wait_until_cancelled):
            accepted = self.api.handle(
                "POST",
                f"/api/v1/sessions/{session_id}/investigations",
                {"session_id": session_id},
            )
            self.assertEqual(202, accepted.status_code)
            self.assertTrue(entered.wait(2))
            deleted = self.api.handle("DELETE", f"/api/v1/sessions/{session_id}")
            self.assertEqual(200, deleted.status_code)
            self.assertIsNone(self.store.get(session_id, "local"))

    def test_http_adapter_requires_bearer_and_shares_composition_without_changing_legacy(self):
        handler = type("RestHTTPHandler", (ExecutionRequestHandler,), {})
        handler.token = "rest-integration-token"
        handler.configure_composition(self.composition)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        base = f"http://127.0.0.1:{server.server_port}"
        headers = {"Authorization": "Bearer rest-integration-token"}
        try:
            unauthenticated = requests.get(
                base + "/api/v1/capabilities",
                timeout=3,
            )
            self.assertEqual(401, unauthenticated.status_code)
            self.assertFalse(unauthenticated.json()["success"])
            self.assertIn("contract_version", unauthenticated.json())
            created = requests.post(
                base + "/api/v1/sessions",
                json={},
                headers=headers,
                timeout=3,
            )
            self.assertEqual(201, created.status_code)
            session_id = created.json()["session_id"]
            self.assertEqual(
                session_id,
                self.composition.application.get_session(
                    {"session_id": session_id}
                ).session_id,
            )
            self.assertIs(
                handler.get_composition().rest_api.application,
                self.composition.application,
            )

            legacy = requests.get(base + "/api/sessions", headers=headers, timeout=3)
            self.assertEqual(200, legacy.status_code)
            self.assertTrue(legacy.json()["success"])
            self.assertIn("sessions", legacy.json())

            not_running = requests.post(
                base + f"/api/v1/sessions/{session_id}/investigations/{uuid.uuid4()}/cancel",
                headers=headers,
                timeout=3,
            )
            self.assertEqual(409, not_running.status_code)
            self.assertEqual("not_running", not_running.json()["status"])

            malformed = requests.post(
                base + "/api/v1/sessions",
                data=b"[]",
                headers=headers,
                timeout=3,
            )
            self.assertEqual(400, malformed.status_code)
            self.assertIn("contract_version", malformed.json())
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_composition_reuses_injected_application_and_adapter_shutdown_is_repeatable(self):
        application = self.composition.application
        self.assertIs(self.api.application, application)
        self.assertIs(self.composition.sessions, application.sessions)
        self.api.shutdown()
        self.api.shutdown()


if __name__ == "__main__":
    unittest.main()
