import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ctf_solver.analysis.active_web import (
    BrowserManager, ScopeError, SessionRateLimiter, TargetScope, TcpSessionManager,
    bounded_http_request,
)


class _HttpHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302); self.send_header("Location", "/page"); self.end_headers(); return
        if self.path == "/redirect-out":
            self.send_response(302); self.send_header("Location", "http://127.0.0.1:1/"); self.end_headers(); return
        script=b"<script>document.cookie='isolation=one; path=/';localStorage.setItem('isolation','one')</script>" if self.path=="/?seed=1" else b""
        body = b"<html><body><h1>synthetic authorized fixture</h1>"+script+b"</body></html>"
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *_args): pass


class ActiveNetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = ThreadingHTTPServer(("127.0.0.1", 0), _HttpHandler)
        cls.http_thread = threading.Thread(target=cls.http.serve_forever, daemon=True); cls.http_thread.start()
        cls.tcp = socket.socket(); cls.tcp.bind(("127.0.0.1", 0)); cls.tcp.listen()
        cls.tcp_port = cls.tcp.getsockname()[1]
        cls.stop = threading.Event()
        def serve():
            while not cls.stop.is_set():
                try: conn, _ = cls.tcp.accept()
                except OSError: break
                with conn:
                    conn.sendall(b"synthetic banner> ")
                    conn.settimeout(2)
                    try: payload = conn.recv(2048)
                    except OSError: payload = b""
                    if payload: conn.sendall(b"received:" + payload)
        cls.tcp_thread = threading.Thread(target=serve, daemon=True); cls.tcp_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown(); cls.http.server_close(); cls.http_thread.join(2)
        cls.stop.set(); cls.tcp.close(); cls.tcp_thread.join(2)

    def scope(self, ports=None):
        return TargetScope.parse({"hosts": ["127.0.0.1"], "ports": ports or [self.http.server_port, self.tcp_port],
            "protocols": ["http", "tcp", "tls"], "browser": True, "http": True, "tcp": True,
            "active_testing": False, "allow_local_targets": True})

    def test_http_redirects_are_scope_checked_and_body_bounded(self):
        scope = self.scope()
        result = bounded_http_request(scope, "GET", f"http://127.0.0.1:{self.http.server_port}/redirect")
        self.assertEqual(200, result["status_code"])
        self.assertEqual(1, len(result["redirects"]))
        self.assertIn("synthetic authorized fixture", result["body_preview"])
        with self.assertRaises(ScopeError):
            bounded_http_request(scope, "GET", "http://127.0.0.1:1/")

    def test_redirect_to_unapproved_host_is_blocked(self):
        scope = self.scope()
        with self.assertRaises(ScopeError):
            bounded_http_request(scope, "GET", f"http://127.0.0.1:{self.http.server_port}/redirect-out")

    def test_private_target_requires_explicit_local_authorization(self):
        scope = TargetScope.parse({"hosts": ["127.0.0.1"], "ports": [80], "protocols": ["http"], "http": True})
        with self.assertRaisesRegex(ScopeError, "local"):
            scope.validate_url("http://127.0.0.1/", "http")

    def test_tcp_connect_send_receive_and_session_isolation(self):
        manager = TcpSessionManager(); scope = self.scope()
        opened = manager.connect("session-a", scope, "127.0.0.1", self.tcp_port, timeout=2)
        self.assertIn("synthetic banner", opened["initial_data"])
        tcp_id = opened["tcp_session_id"]
        with self.assertRaises(KeyError): manager.status("session-b", tcp_id)
        manager.send("session-a", tcp_id, text="HELP\n")
        received = manager.receive("session-a", tcp_id, timeout=1)
        self.assertIn("received:HELP", received["data"])
        manager.close("session-a", tcp_id)
        with self.assertRaises(KeyError): manager.status("session-a", tcp_id)

    def test_tcp_limits_and_rate_limit(self):
        manager = TcpSessionManager(); scope = self.scope()
        with self.assertRaises(ValueError): manager.connect("s", scope, "127.0.0.1", self.tcp_port, timeout=99)
        limiter = SessionRateLimiter(max_requests=1)
        limiter.check("a")
        with self.assertRaises(ScopeError): limiter.check("a")

    def test_browser_context_isolation_and_failure_cleanup(self):
        manager=BrowserManager()
        scope=self.scope()
        try:
            first=manager.call("start","browser-a",scope=scope.public_dict(),workspace=str(__import__("tempfile").gettempdir()),headless=True)
            self.assertTrue(first["success"],first)
            manager.call("navigate","browser-a",first["browser_session_id"],url=f"http://127.0.0.1:{self.http.server_port}/?seed=1")
            second=manager.call("start","browser-b",scope=scope.public_dict(),workspace=str(__import__("tempfile").gettempdir()),headless=True)
            self.assertTrue(second["success"],second)
            manager.call("navigate","browser-b",second["browser_session_id"],url=f"http://127.0.0.1:{self.http.server_port}/")
            cookies=manager.call("cookies","browser-b",second["browser_session_id"])
            self.assertFalse(any(item["name"]=="isolation" for item in cookies["cookies"]))
            with self.assertRaises(Exception):
                manager.call("wait_for","browser-b",second["browser_session_id"],selector="#never",state="visible",timeout_ms=100)
            with self.assertRaises(KeyError):
                manager.call("page_info","browser-b",second["browser_session_id"])
            self.assertEqual("closed",manager.call("close","browser-a",first["browser_session_id"])["status"])
        finally:
            manager.close_all()


if __name__ == "__main__": unittest.main()
