import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import requests

from my_server.mcp_server import (
    KaliToolsClient,
    _configure_logging,
    main,
    parse_args,
)


class StdioLoggingTests(unittest.TestCase):
    def test_root_logging_is_configured_for_stderr(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            _configure_logging()
            import logging
            logging.getLogger("ctf-solver-test").error("observable startup error")
        self.assertEqual("", stdout.getvalue())
        self.assertIn("observable startup error", stderr.getvalue())

    def test_argument_help_is_not_written_to_stdout(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch.object(sys, "argv", ["mcp_server", "--help"]):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                with self.assertRaises(SystemExit) as exit_error:
                    parse_args()
        self.assertEqual(0, exit_error.exception.code)
        self.assertEqual("", stdout.getvalue())
        self.assertIn("usage:", stderr.getvalue())

    def test_startup_health_error_is_stderr_only(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        fake_mcp = type("FakeMcp", (), {"run": lambda self, **_kwargs: None})()
        argv = ["mcp_server", "--transport", "stdio", "--timeout", "1",
                "--server", "http://127.0.0.1:1"]
        with patch.object(sys, "argv", argv):
            with patch("my_server.mcp_server.KaliToolsClient.check_health",
                       return_value={"error": "connection refused"}):
                with patch("my_server.mcp_server.setup_mcp_server", return_value=fake_mcp):
                    with redirect_stdout(stdout), redirect_stderr(stderr):
                        main()
        self.assertEqual("", stdout.getvalue())
        self.assertIn("Unable to connect", stderr.getvalue())
        self.assertIn("Starting Kali MCP server", stderr.getvalue())

    def test_request_exception_is_logged_to_stderr_not_stdout(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        client = KaliToolsClient("http://127.0.0.1:1", timeout=1)
        with redirect_stdout(stdout), redirect_stderr(stderr):
            _configure_logging()
            with patch("my_server.mcp_server.requests.get",
                       side_effect=requests.exceptions.ConnectionError("connection refused")):
                result = client.safe_get("health")
        self.assertFalse(result["success"])
        self.assertEqual("service_error", result["status"])
        self.assertEqual("", stdout.getvalue())
        self.assertIn("Execution service GET failed", stderr.getvalue())

    def test_subprocess_launch_error_does_not_emit_diagnostic_stdout(self):
        from ctf_solver.execution import ExecutionEngine, Operation, ToolCapability

        class UnusableSupervisor:
            capabilities = {
                "job_objects": True, "hard_timeout": True, "process_tree_termination": True,
                "memory_limit": True, "process_count_limit": True,
                "network_isolation": False, "filesystem_sandbox": False,
            }
            temp_root = Path(__import__("tempfile").gettempdir())

            def run(self, *_args, **_kwargs):
                return {"success": False, "status": "launch_error", "error": "launch denied"}

        operation = Operation("synthetic", "python", lambda _params: [])
        engine = ExecutionEngine(
            {"python": ToolCapability("python", sys.executable, True, ("synthetic",))},
            {"synthetic": operation},
            UnusableSupervisor(),
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            result = engine.run("synthetic", {})
        self.assertFalse(result["success"])
        self.assertEqual("", stdout.getvalue())
        self.assertEqual("launch_error", result["status"])
        self.assertIn("launch denied", result["error"])

    def test_stdio_transport_keeps_protocol_json_out_of_stderr(self):
        project_root = Path(__file__).resolve().parents[1]
        python = project_root / ".venv" / "Scripts" / "python.exe"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(project_root / "src")
        process = subprocess.Popen(
            [str(python), "-u", "-m", "my_server.mcp_server",
             "--transport", "stdio", "--timeout", "1",
             "--server", "http://127.0.0.1:1"],
            cwd=str(project_root),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        try:
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "stdio-logging-test", "version": "1"},
                },
            }
            assert process.stdin is not None
            assert process.stdout is not None
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            response_line = process.stdout.readline()
            self.assertTrue(response_line, "stdio server produced no protocol response")
            response = json.loads(response_line)
            self.assertEqual(1, response["id"])
            self.assertIn("result", response)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            stderr = process.stderr.read() if process.stderr is not None else ""
            if process.stdin is not None:
                process.stdin.close()
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()
        self.assertIn("Unable to connect", stderr)


if __name__ == "__main__":
    unittest.main()
