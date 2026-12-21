import json
import socket
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from pathlib import Path
from urllib.request import Request, urlopen
from unittest.mock import patch

from ctf_solver.analysis.active_web import ScopeError, TargetScope
from ctf_solver.execution import ExecutionEngine, Operation, ToolCapability
from ctf_solver.registry import _nmap_arguments, _validate_nmap
from ctf_solver.service import ExecutionRequestHandler
from ctf_solver.sessions import SessionStore


class MockNmapSupervisor:
    capabilities = {
        "job_objects": True, "hard_timeout": True, "process_tree_termination": True,
        "memory_limit": True, "process_count_limit": True, "network_isolation": False,
        "filesystem_sandbox": False,
    }

    def __init__(self, temp_root):
        self.temp_root = Path(temp_root)
        self.temp_root.mkdir(parents=True, exist_ok=True)
        self.calls = []

    def run(self, argv, **_kwargs):
        self.calls.append(list(argv))
        return {"success": True, "status": "completed", "stdout": "mock nmap"}


class NmapScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.supervisor = MockNmapSupervisor(Path(self.temp.name) / "operations")
        operation = Operation("nmap.scan", "nmap", _nmap_arguments,
            validate=_validate_nmap, network_requirement="target-scoped")
        capability = ToolCapability("nmap", sys.executable, True, ("nmap.scan",))
        self.engine = ExecutionEngine({"nmap": capability}, {"nmap.scan": operation}, self.supervisor)

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def scope(hosts, ports=(80, 443), allow_local=False, protocols=("tcp",)):
        return TargetScope.parse({
            "hosts": list(hosts), "ports": list(ports), "protocols": list(protocols),
            "allow_local_targets": allow_local,
        })

    def run_scan(self, scope, target, ports="80", scan_type="-sV"):
        return self.engine.run("nmap.scan", {"target": target, "ports": ports, "scan_type": scan_type},
            authorization_scope=scope)

    def test_explicit_ipv4_and_authorized_port_reach_mock_supervisor(self):
        scope = self.scope(["8.8.8.8"], ports=(80, 443)).with_nmap_bindings()
        result = self.run_scan(scope, "8.8.8.8", "80,443")
        self.assertTrue(result["success"], result)
        self.assertEqual(1, len(self.supervisor.calls))
        self.assertEqual(["-Pn", "-n", "-sV", "-p", "80,443", "8.8.8.8"], self.supervisor.calls[0][1:])

    def test_authorized_port_range_is_expanded_to_its_explicit_members(self):
        scope = self.scope(["8.8.8.8"], ports=(80, 81)).with_nmap_bindings()
        result = self.run_scan(scope, "8.8.8.8", "80-81")
        self.assertTrue(result["success"], result)
        self.assertEqual(["-Pn", "-n", "-sV", "-p", "80,81", "8.8.8.8"], self.supervisor.calls[0][1:])

    def test_explicit_ipv6_uses_nmap_ipv6_mode(self):
        address = "2001:4860:4860::8888"
        scope = self.scope([address], ports=(443,)).with_nmap_bindings()
        result = self.run_scan(scope, address, "443")
        self.assertTrue(result["success"], result)
        self.assertEqual(["-6", "-Pn", "-n", "-sV", "-p", "443", address], self.supervisor.calls[0][1:])

    def test_udp_scans_require_explicit_udp_protocol_authorization(self):
        scope = self.scope(["8.8.8.8"], ports=(53,)).with_nmap_bindings()
        denied = self.run_scan(scope, "8.8.8.8", "53", "-sU")
        self.assertEqual("scope_blocked", denied["status"])
        self.assertEqual([], self.supervisor.calls)

        udp_scope = self.scope(["8.8.8.8"], ports=(53,), protocols=("udp",)).with_nmap_bindings()
        allowed = self.run_scan(udp_scope, "8.8.8.8", "53", "-sU")
        self.assertTrue(allowed["success"], allowed)
        self.assertEqual(["-Pn", "-n", "-sU", "-p", "53", "8.8.8.8"], self.supervisor.calls[0][1:])

    def test_authorized_hostname_is_pinned_to_all_current_a_records(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.4.4", 0)),
        ]
        with patch("ctf_solver.analysis.active_web.socket.getaddrinfo", return_value=records):
            scope = self.scope(["example.test"], ports=(443,)).with_nmap_bindings()
            result = self.run_scan(scope, "EXAMPLE.TEST.", "443")
        self.assertTrue(result["success"], result)
        self.assertEqual({"8.8.4.4", "8.8.8.8"}, set(self.supervisor.calls[0][-2:]))

    def test_dns_answer_change_is_rejected_before_process_supervisor(self):
        original = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]
        changed = original + [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.4.4", 0))]
        with patch("ctf_solver.analysis.active_web.socket.getaddrinfo", side_effect=[original, changed]):
            scope = self.scope(["example.test"], ports=(443,)).with_nmap_bindings()
            result = self.run_scan(scope, "example.test", "443")
        self.assertEqual("scope_blocked", result["status"])
        self.assertEqual([], self.supervisor.calls)

    def test_scope_authorization_rejects_dns_answers_outside_address_policy(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with patch("ctf_solver.analysis.active_web.socket.getaddrinfo", return_value=records):
            with self.assertRaises(ScopeError):
                self.scope(["example.test"]).with_nmap_bindings()
        self.assertEqual([], self.supervisor.calls)

    def test_dual_stack_dns_is_rejected_as_ambiguous(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:4860:4860::8888", 0, 0, 0)),
        ]
        with patch("ctf_solver.analysis.active_web.socket.getaddrinfo", return_value=records):
            scope = self.scope(["example.test"]).with_nmap_bindings()
            result = self.run_scan(scope, "example.test")
        self.assertEqual("scope_blocked", result["status"])
        self.assertEqual([], self.supervisor.calls)

    def test_out_of_scope_ip_hostname_and_ports_are_rejected(self):
        scope = self.scope(["8.8.8.8"], ports=(80,)).with_nmap_bindings()
        for target, ports in (("1.1.1.1", "80"), ("example.test", "80"), ("8.8.8.8", "443"),
                              ("8.8.8.8", "80-81"), ("8.8.8.8", "80,,80"), ("8.8.8.8", "0")):
            with self.subTest(target=target, ports=ports):
                result = self.run_scan(scope, target, ports)
                self.assertEqual("scope_blocked", result["status"])
        self.assertEqual([], self.supervisor.calls)

    def test_ipv4_mapped_ipv6_cannot_bypass_address_scope(self):
        scope = self.scope(["8.8.8.8"], ports=(80,)).with_nmap_bindings()
        result = self.run_scan(scope, "::ffff:1.1.1.1", "80")
        self.assertEqual("scope_blocked", result["status"])
        mapped_authorized_address = self.run_scan(scope, "::ffff:8.8.8.8", "80")
        self.assertTrue(mapped_authorized_address["success"], mapped_authorized_address)
        self.assertEqual("8.8.8.8", self.supervisor.calls[0][-1])

    def test_localhost_and_malformed_targets_are_rejected(self):
        scope = self.scope(["8.8.8.8"], ports=(80,)).with_nmap_bindings()
        for target in ("localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1",
                       "127.1", "8.8.8.0-255", "bad..host", "host/name", "-nmap", "[8.8.8.8]",
                       "[[::1]]", "[2001:4860::8888"):
            with self.subTest(target=target):
                result = self.run_scan(scope, target, "80")
                self.assertEqual("scope_blocked", result["status"])
        self.assertEqual([], self.supervisor.calls)

    def test_missing_scope_or_direct_engine_call_cannot_start_nmap(self):
        result = self.engine.run("nmap.scan", {"target": "8.8.8.8", "ports": "80"})
        self.assertEqual("scope_blocked", result["status"])
        self.assertEqual([], self.supervisor.calls)

    def test_explicit_local_target_scope_allows_only_the_pinned_loopback(self):
        scope = self.scope(["127.0.0.1"], ports=(80,), allow_local=True).with_nmap_bindings()
        result = self.run_scan(scope, "127.0.0.1", "80")
        self.assertTrue(result["success"], result)
        denied = self.run_scan(scope, "::1", "80")
        self.assertEqual("scope_blocked", denied["status"])
        self.assertEqual(1, len(self.supervisor.calls))
        with self.assertRaises(ScopeError):
            self.scope(["192.0.2.1"], allow_local=True).with_nmap_bindings()

    def test_cidr_is_not_accepted_by_the_existing_scope_model(self):
        with self.assertRaises(ValueError):
            self.scope(["8.8.8.0/24"])


class NmapHttpEnforcementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Handler(ExecutionRequestHandler):
            pass

        cls.handler = Handler
        cls.temp = tempfile.TemporaryDirectory()
        cls.supervisor = MockNmapSupervisor(Path(cls.temp.name) / "operations")
        operation = Operation("nmap.scan", "nmap", _nmap_arguments,
            validate=_validate_nmap, network_requirement="target-scoped")
        capability = ToolCapability("nmap", sys.executable, True, ("nmap.scan",))
        cls.handler.engine = ExecutionEngine({"nmap": capability}, {"nmap.scan": operation}, cls.supervisor)
        cls.handler.sessions = SessionStore(root=Path(cls.temp.name) / "sessions")
        cls.handler.token = "nmap-test-token"
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(2)
        cls.temp.cleanup()

    def setUp(self):
        self.supervisor.calls.clear()
        self.session_id = self.handler.sessions.create("local")["session_id"]

    def tearDown(self):
        self.handler.sessions.delete(self.session_id, "local")

    def auth(self):
        return {"Authorization": "Bearer nmap-test-token"}

    def authorize(self):
        status, body = self.request("/api/web/scope", {
            "session_id": self.session_id,
            "scope": {"hosts": ["8.8.8.8"], "ports": [80], "protocols": ["tcp"]},
        })
        self.assertEqual(200, status, body)

    def request(self, path, payload, token="nmap-test-token", method="POST"):
        request = Request(self.base + path, data=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method=method)
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except HTTPError as error:
            try:
                return error.code, json.loads(error.read())
            finally:
                error.close()

    def test_generic_and_legacy_routes_share_server_side_enforcement(self):
        self.authorize()
        allowed_status, allowed = self.request("/api/operations/run", {
            "operation": "nmap.scan", "session_id": self.session_id,
            "parameters": {"target": "8.8.8.8", "ports": "80"},
        })
        self.assertEqual(200, allowed_status, allowed)
        self.assertTrue(allowed["success"])
        self.assertEqual(1, len(self.supervisor.calls))
        legacy_allowed_status, legacy_allowed = self.request("/api/tools/nmap", {
            "session_id": self.session_id, "target": "8.8.8.8", "ports": "80",
        })
        self.assertEqual(200, legacy_allowed_status, legacy_allowed)
        self.assertTrue(legacy_allowed["success"])
        self.assertEqual(2, len(self.supervisor.calls))

        for method, url, payload in (
            ("POST", "/api/tools/nmap", {"session_id": self.session_id, "target": "1.1.1.1", "ports": "80"}),
            ("GET", "/api/tools/nmap", {"session_id": self.session_id, "target": "1.1.1.1", "ports": "80"}),
            ("POST", "/api/operations/run", {"operation": "nmap.scan", "session_id": self.session_id,
                "parameters": {"target": "1.1.1.1", "ports": "80"}}),
        ):
            with self.subTest(method=method, url=url):
                status, body = self.request(url, payload, method=method)
                self.assertEqual(403, status, body)
                self.assertEqual("scope_blocked", body["status"])
        self.assertEqual(2, len(self.supervisor.calls))

    def test_missing_scope_session_and_invalid_token_never_reach_supervisor(self):
        request = {"operation": "nmap.scan", "session_id": self.session_id,
            "parameters": {"target": "8.8.8.8", "ports": "80"}}
        context_write_status, _ = self.request("/api/sessions/context", {
            "session_id": self.session_id, "key": "target_scope",
            "value": {"hosts": ["8.8.8.8"], "ports": [80], "protocols": ["tcp"]},
        })
        self.assertEqual(400, context_write_status)
        no_scope_status, no_scope = self.request("/api/operations/run", request)
        self.assertEqual(403, no_scope_status)
        self.assertEqual("scope_blocked", no_scope["status"])

        no_session_status, no_session = self.request("/api/operations/run", {
            "operation": "nmap.scan", "parameters": {"target": "8.8.8.8", "ports": "80"},
        })
        self.assertEqual(400, no_session_status)
        expired_session = self.handler.sessions.create("local")["session_id"]
        record = self.handler.sessions._sessions[expired_session]
        record["created"] -= self.handler.sessions.expiry_seconds + 1
        expired_status, expired = self.request("/api/operations/run", {
            **request, "session_id": expired_session,
        })
        self.assertEqual(404, expired_status)
        self.assertEqual("missing_session", expired["status"])

        invalid_auth_status, _ = self.request("/api/operations/run", request, token="wrong")
        self.assertEqual(401, invalid_auth_status)
        self.assertEqual([], self.supervisor.calls)
        self.handler.sessions.delete(expired_session, "local")


if __name__ == "__main__":
    unittest.main()
