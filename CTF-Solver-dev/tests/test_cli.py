import base64
from contextlib import redirect_stdout
import hashlib
import io
import json
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

from ctf_solver.cli import (
    EXIT_APPLICATION,
    EXIT_OK,
    EXIT_REMOTE,
    EXIT_USAGE,
    RemoteRESTClient,
    RemoteRESTTransport,
    main,
)
from ctf_solver.composition import ApplicationComposition
from ctf_solver.service import ExecutionRequestHandler
from ctf_solver.sessions import SessionStore


class CLIAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SessionStore(
            root=self.temp.name,
            quota_bytes=4 * 1024 * 1024,
            max_upload_bytes=1024 * 1024,
        )
        self.composition = ApplicationComposition(session_store=self.store)

    def tearDown(self):
        self.composition.shutdown()
        self.temp.cleanup()

    def invoke_local(self, arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        code = main(
            arguments,
            composition=self.composition,
            stdout=stdout,
            stderr=stderr,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_session_commands_use_injected_application_and_keep_json_pure(self):
        code, output, diagnostics = self.invoke_local(["sessions", "create", "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual("", diagnostics)
        created = json.loads(output)
        session_id = created["session_id"]
        self.assertIsNotNone(self.store.get(session_id, "local"))

        code, output, diagnostics = self.invoke_local(["--json", "sessions", "list"])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual("", diagnostics)
        self.assertIn(session_id, {item["session_id"] for item in json.loads(output)["sessions"]})

        code, output, _ = self.invoke_local(["sessions", "get", session_id, "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual(session_id, json.loads(output)["session_id"])

        code, output, _ = self.invoke_local(["sessions", "delete", session_id, "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertTrue(json.loads(output)["deleted"])
        self.assertIsNone(self.store.get(session_id, "local"))

    def test_intake_inspection_analysis_capabilities_verification_and_reports(self):
        session = self.composition.application.create_session({})
        archive_path = Path(self.temp.name) / "fixture.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("clue.txt", "a synthetic CTF clue")

        code, output, diagnostics = self.invoke_local([
            "challenge", "intake", session.session_id, str(archive_path), "--json",
        ])
        self.assertEqual(EXIT_OK, code, diagnostics)
        self.assertEqual("", diagnostics)
        intake = json.loads(output)
        report_name = intake["report_artifact"]

        code, output, _ = self.invoke_local([
            "challenge", "inspect", session.session_id, "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertIn("findings", json.loads(output))

        code, output, _ = self.invoke_local([
            "artifacts", "list", session.session_id, "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        artifact_names = {item["filename"] for item in json.loads(output)["artifacts"]}
        self.assertIn(report_name, artifact_names)

        uploaded = self.composition.application.upload_artifact({
            "session_id": session.session_id,
            "filename": "sample.txt",
            "content_base64": base64.b64encode(b"safe synthetic text").decode("ascii"),
        })
        self.assertEqual("sample.txt", uploaded.artifact.filename)
        code, output, _ = self.invoke_local([
            "artifacts", "inspect", session.session_id, "sample.txt", "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertIn("findings", json.loads(output))

        download_path = Path(self.temp.name) / "downloaded.txt"
        code, output, _ = self.invoke_local([
            "artifacts", "download", session.session_id, "sample.txt",
            "--output", str(download_path), "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual(b"safe synthetic text", download_path.read_bytes())
        self.assertEqual(str(download_path.resolve()), json.loads(output)["saved_to"])

        code, output, _ = self.invoke_local(["analysis", "capabilities", "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertIn("analysis_operations", json.loads(output))

        code, output, _ = self.invoke_local([
            "analysis", "run", session.session_id, "crypto.text",
            "--parameters", '{"text":"synthetic clue"}', "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertIn("value", json.loads(output))

        candidate = "flag{synthetic}"
        digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        code, output, _ = self.invoke_local([
            "verify", "candidate", candidate, "--sha256", digest, "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertTrue(json.loads(output)["verified"])

        report_path = Path(self.temp.name) / "report.json"
        code, output, _ = self.invoke_local([
            "reports", "get", session.session_id, report_name,
            "--output", str(report_path), "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertTrue(report_path.read_bytes().startswith(b"{"))
        self.assertEqual(report_path.resolve().as_posix(), Path(json.loads(output)["saved_to"]).as_posix())

        code, output, _ = self.invoke_local([
            "artifacts", "delete", session.session_id, "sample.txt", "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertTrue(json.loads(output)["deleted"])

    def test_investigation_commands_and_invalid_input_exit_codes(self):
        session = self.composition.application.create_session({})
        self.composition.application.upload_artifact({
            "session_id": session.session_id,
            "filename": "readme.txt",
            "content_base64": base64.b64encode(b"synthetic challenge text").decode("ascii"),
        })
        code, output, diagnostics = self.invoke_local([
            "investigations", "start", session.session_id,
            "--engine", "crypto", "--json",
        ])
        self.assertEqual(EXIT_OK, code, diagnostics)
        started = json.loads(output)
        investigation_id = started["investigation_id"]

        code, output, _ = self.invoke_local([
            "investigations", "status", session.session_id, investigation_id, "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertIn(json.loads(output)["status"], {"completed", "failed"})

        code, output, _ = self.invoke_local([
            "investigations", "cancel", session.session_id, investigation_id, "--json",
        ])
        self.assertEqual(EXIT_APPLICATION, code)
        self.assertEqual("not_running", json.loads(output)["status"])

        code, output, diagnostics = self.invoke_local([
            "analysis", "run", session.session_id, "crypto.text",
            "--parameters", "[]", "--json",
        ])
        self.assertEqual(EXIT_USAGE, code)
        self.assertEqual("", diagnostics)
        self.assertEqual("invalid_arguments", json.loads(output)["status"])

        missing_id = "00000000-0000-0000-0000-000000000001"
        code, output, diagnostics = self.invoke_local([
            "sessions", "get", missing_id, "--json",
        ])
        self.assertEqual(EXIT_APPLICATION, code)
        self.assertEqual("", diagnostics)
        self.assertEqual("missing_session", json.loads(output)["status"])

    def test_download_refuses_overwrite_unless_explicitly_forced(self):
        session = self.composition.application.create_session({})
        self.composition.application.upload_artifact({
            "session_id": session.session_id,
            "filename": "same.txt",
            "content_base64": base64.b64encode(b"remote content").decode("ascii"),
        })
        destination = Path(self.temp.name) / "existing.txt"
        destination.write_text("keep this", encoding="utf-8")
        code, output, _ = self.invoke_local([
            "artifacts", "download", session.session_id, "same.txt",
            "--output", str(destination), "--json",
        ])
        self.assertEqual(5, code)
        self.assertEqual(b"keep this", destination.read_bytes())
        self.assertEqual("file_exists", json.loads(output)["status"])

        code, _, _ = self.invoke_local([
            "artifacts", "download", session.session_id, "same.txt",
            "--output", str(destination), "--force", "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual(b"remote content", destination.read_bytes())

    def test_local_cli_respects_application_session_ownership(self):
        foreign_session = self.store.create("different-owner")["session_id"]
        code, output, diagnostics = self.invoke_local([
            "sessions", "get", foreign_session, "--json",
        ])
        self.assertEqual(EXIT_APPLICATION, code)
        self.assertEqual("", diagnostics)
        result = json.loads(output)
        self.assertEqual("missing_session", result["status"])
        self.assertNotIn(self.temp.name, result["error"])

    def test_help_is_available_for_nested_commands(self):
        from ctf_solver.cli import build_parser
        parser = build_parser()
        for arguments in (
            ["--help"],
            ["sessions", "--help"],
            ["challenge", "intake", "--help"],
            ["investigations", "status", "--help"],
        ):
            with self.subTest(arguments=arguments), redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    parser.parse_args(arguments)
            self.assertEqual(0, caught.exception.code)


class CLIRemoteRESTTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SessionStore(root=self.temp.name)
        self.composition = ApplicationComposition(session_store=self.store)
        self.handler = type("CLIRemoteHandler", (ExecutionRequestHandler,), {})
        self.handler.token = "cli-test-secret"
        self.handler.configure_composition(self.composition)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        api_url = f"http://127.0.0.1:{self.server.server_port}/api/v1"
        self.transport = RemoteRESTTransport(RemoteRESTClient(api_url, self.handler.token))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=2)
        self.composition.shutdown()
        self.temp.cleanup()

    def invoke_remote(self, arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        code = main(
            ["--mode", "remote", *arguments],
            remote_transport=self.transport,
            stdout=stdout,
            stderr=stderr,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_remote_mode_uses_existing_rest_api_and_never_prints_token(self):
        code, output, diagnostics = self.invoke_remote(["sessions", "create", "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual("", diagnostics)
        created = json.loads(output)
        session_id = created["session_id"]
        self.assertNotIn(self.handler.token, output + diagnostics)
        self.assertIsNotNone(self.store.get(session_id, "local"))

        archive_path = Path(self.temp.name) / "remote.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("data.txt", "remote synthetic artifact")
        code, output, diagnostics = self.invoke_remote([
            "challenge", "intake", session_id, str(archive_path), "--json",
        ])
        self.assertEqual(EXIT_OK, code, diagnostics)
        self.assertEqual("", diagnostics)
        report_name = json.loads(output)["report_artifact"]

        code, output, _ = self.invoke_remote(["artifacts", "list", session_id, "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertIn(report_name, {
            artifact["filename"] for artifact in json.loads(output)["artifacts"]
        })

        local_download = Path(self.temp.name) / "remote-report.json"
        code, output, _ = self.invoke_remote([
            "reports", "get", session_id, report_name,
            "--output", str(local_download), "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertTrue(local_download.read_bytes().startswith(b"{"))
        self.assertNotIn(self.handler.token, output)

        code, output, _ = self.invoke_remote([
            "analysis", "run", session_id, "crypto.text",
            "--parameters", '{"text":"remote test"}', "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertIn("value", json.loads(output))

        code, output, diagnostics = self.invoke_remote([
            "investigations", "start", session_id, "--engine", "crypto", "--json",
        ])
        self.assertEqual(EXIT_OK, code)
        self.assertEqual("", diagnostics)
        accepted = json.loads(output)
        self.assertEqual("accepted", accepted["status"])
        investigation_id = accepted["investigation_id"]

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            code, output, _ = self.invoke_remote([
                "investigations", "status", session_id, investigation_id, "--json",
            ])
            self.assertIn(code, {EXIT_OK, EXIT_APPLICATION})
            state = json.loads(output)["status"]
            if state != "running":
                break
            time.sleep(0.02)
        self.assertIn(state, {"completed", "failed"})

        code, output, _ = self.invoke_remote([
            "investigations", "cancel", session_id, investigation_id, "--json",
        ])
        self.assertEqual(EXIT_APPLICATION, code)
        self.assertEqual("not_running", json.loads(output)["status"])

        code, output, _ = self.invoke_remote(["sessions", "delete", session_id, "--json"])
        self.assertEqual(EXIT_OK, code)
        self.assertTrue(json.loads(output)["deleted"])

    def test_remote_errors_and_connection_failures_have_machine_exit_codes(self):
        missing_id = "00000000-0000-0000-0000-000000000001"
        code, output, diagnostics = self.invoke_remote([
            "sessions", "get", missing_id, "--json",
        ])
        self.assertEqual(EXIT_APPLICATION, code)
        self.assertEqual("", diagnostics)
        self.assertEqual("missing_session", json.loads(output)["status"])

        broken_transport = RemoteRESTTransport(
            RemoteRESTClient("http://127.0.0.1:1/api/v1", "do-not-print")
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        code = main(
            ["--mode", "remote", "sessions", "list", "--json"],
            remote_transport=broken_transport,
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual(EXIT_REMOTE, code)
        self.assertEqual("", stderr.getvalue())
        self.assertEqual("remote_unavailable", json.loads(stdout.getvalue())["status"])
        self.assertNotIn("do-not-print", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
