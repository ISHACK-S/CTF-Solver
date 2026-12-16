import json
import threading
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ctf_solver.analysis.investigation import DEFAULT_BUDGETS
from ctf_solver.analysis.live_web import investigate_web


class FakeBrowser:
    def __init__(self):
        self.calls = []

    def call(self, operation, session_id, browser_id=None, **params):
        self.calls.append((operation, params))
        return {
            "start": {"success": True, "status": "started", "browser_session_id": "browser-1", "browser": "edge"},
            "navigate": {"success": True, "status": "navigated"},
            "snapshot": {"success": True, "title": "fixture", "text": "Home", "dom_html": '<script>fetch("/api/record/1")</script><a href="/archive.json">Archive</a><form action="/check"><input name="answer"></form>'},
            "links": {"success": True, "links": [{"href": "http://127.0.0.1:8181/archive.json", "text": "Archive"}, {"href": "https://outside.invalid/private", "text": "external"}]},
            "forms": {"success": True, "forms": [{"action": "http://127.0.0.1:8181/check", "method": "get", "fields": [{"name": "answer"}]}]},
            "network": {"success": True, "entries": [{"kind": "request", "request_id": "r1", "method": "GET", "url": "http://127.0.0.1:8181/api/record/1"}, {"kind": "response", "request_id": "r1", "url": "http://127.0.0.1:8181/api/record/1", "status": 200}]},
            "cookies": {"success": True, "cookies": [{"name": "session", "value": "sensitive-cookie-value", "secure": False, "httpOnly": False, "sameSite": "Lax"}]},
            "storage": {"success": True, "storage": {"localStorage": {"token": "sensitive-storage-value"}, "sessionStorage": {}}},
            "close": {"success": True, "status": "closed"},
        }[operation]

    def close_session(self, _session_id):
        pass


class LiveWebPlannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.manager = FakeBrowser()
        self.requested = []
        self.runtime = {"scope": {"hosts": ["127.0.0.1"], "ports": [8181], "protocols": ["http"],
                                   "browser": True, "http": True, "active_testing": True,
                                   "tcp": False, "allow_local_targets": True},
                        "session_id": "session-1", "workspace": self.root,
                        "storage_quota_bytes": 100000, "browser_manager": self.manager,
                        "network_limiter": type("Limiter", (), {"check": lambda self, _sid: None})(),
                        "http_request": self.http}

    def tearDown(self):
        self.temp.cleanup()

    def http(self, scope, method, url, **kwargs):
        scope.validate_url(url, "http")
        self.requested.append(url)
        if "/api/record/1" in url:
            body = json.dumps({"id": 1, "owner": "other", "secret": "flag{unit_fixture}"})
        elif "/check?" in url:
            body = json.dumps({"accepted": parse_qs(urlsplit(url).query).get("answer") == ["flag{unit_fixture}"]})
        else:
            body = "{}"
        return {"success": True, "status": "completed", "status_code": 200,
                "headers": {"content-type": "application/json"}, "body_text": body,
                "body_preview": body[:100], "body_bytes": len(body), "truncated": False,
                "redirects": [], "url": url}

    def test_evidence_selects_same_origin_endpoint_and_verifier(self):
        budgets = dict(DEFAULT_BUDGETS)
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, budgets)
        self.assertEqual("independently_verified", result["verification"]["status"])
        self.assertEqual("flag{unit_fixture}", result["candidate_flags"][0]["candidate"])
        self.assertEqual(2, len(self.requested))
        self.assertTrue(all("outside.invalid" not in url for url in self.requested))
        self.assertIn("/api/record/1", self.requested[0])
        self.assertTrue(any("challenge_verifier_reproduction" == item["analysis_method"] for item in result["findings"]))

    def test_cancellation_prevents_browser_start(self):
        cancelled = threading.Event(); cancelled.set()
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, dict(DEFAULT_BUDGETS), cancelled)
        self.assertEqual("cancelled", result["status"])
        self.assertEqual([], self.manager.calls)

    def test_browser_action_budget_stops_and_closes_session(self):
        budgets = dict(DEFAULT_BUDGETS); budgets["max_browser_actions"] = 1
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, budgets)
        self.assertEqual("budget_exhausted", result["status"])
        self.assertEqual("close", self.manager.calls[-1][0])
        self.assertEqual([], self.requested)

    def test_scope_error_rejects_out_of_scope_target_before_browser_start(self):
        with self.assertRaises(ValueError):
            investigate_web("http://example.invalid/", self.runtime, dict(DEFAULT_BUDGETS))
        self.assertEqual([], self.manager.calls)

    def test_checker_submission_requires_active_testing_scope(self):
        self.runtime["scope"]["active_testing"] = False
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, dict(DEFAULT_BUDGETS))
        self.assertEqual("active_testing_not_authorized", result["verification"]["status"])
        self.assertFalse(any("/check?" in url for url in self.requested))

    def test_http_request_budget_is_enforced(self):
        budgets = dict(DEFAULT_BUDGETS); budgets["max_http_requests"] = 2
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, budgets)
        self.assertLessEqual(len(self.requested), 1)
        self.assertEqual("http_request_budget_exhausted", result["verification"]["status"])

    def test_authentication_review_redacts_cookie_and_storage_values(self):
        original = self.manager.call
        def auth_page(operation, session_id, browser_id=None, **params):
            if operation == "snapshot":
                self.manager.calls.append((operation, params))
                return {"success": True, "title": "Login", "text": "Sign in", "dom_html": '<form><input name="password" type="password"></form>'}
            return original(operation, session_id, browser_id, **params)
        self.manager.call = auth_page
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, dict(DEFAULT_BUDGETS))
        serialized = json.dumps(result)
        self.assertNotIn("sensitive-cookie-value", serialized)
        self.assertNotIn("sensitive-storage-value", serialized)
        self.assertTrue(result["browser_evidence"]["authentication_session_observations"]["cookies"])
        self.assertTrue(any(f["analysis_method"] == "browser_cookie_attribute_review" for f in result["findings"]))

    def test_jwt_structure_inspection_does_not_return_claim_values(self):
        import base64
        from ctf_solver.analysis.live_web import _jwt_observation
        encode = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
        token = encode({"alg": "none"}) + "." + encode({"sub": "private-user", "role": "admin"}) + ".sig"
        finding = _jwt_observation(token)
        self.assertEqual("none", finding["algorithm"])
        self.assertFalse(finding["expiry_claim_present"])
        self.assertNotIn("private-user", json.dumps(finding))

    def test_file_upload_controls_are_reported_without_uploading_files(self):
        original = self.manager.call
        def upload_page(operation, session_id, browser_id=None, **params):
            if operation == "snapshot":
                self.manager.calls.append((operation, params))
                return {"success": True, "title": "Upload", "text": "Upload", "dom_html": '<form><input type="file" name="attachment"></form>'}
            if operation == "forms":
                self.manager.calls.append((operation, params))
                return {"success": True, "forms": [{"action": "http://127.0.0.1:8181/upload", "method": "post", "fields": [{"name": "attachment", "type": "file"}]}]}
            return original(operation, session_id, browser_id, **params)
        self.manager.call = upload_page
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, dict(DEFAULT_BUDGETS))
        self.assertEqual("attachment", result["browser_evidence"]["file_upload_controls"][0]["file_fields"][0])
        self.assertFalse(any("upload" in operation.lower() for operation, _ in self.manager.calls))

    def test_reflection_marker_requires_active_testing_and_is_bounded(self):
        original_call = self.manager.call
        def query_page(operation, session_id, browser_id=None, **params):
            if operation == "links":
                self.manager.calls.append((operation, params))
                return {"success": True, "links": [{"href": "http://127.0.0.1:8181/search?q=old", "text": "Search"}]}
            return original_call(operation, session_id, browser_id, **params)
        self.manager.call = query_page
        original_http = self.runtime["http_request"]
        def echo_http(scope, method, url, **kwargs):
            if "/search?" in url:
                self.requested.append(url)
                body = f'<p>{parse_qs(urlsplit(url).query).get("q", [""])[0]}</p>'
                return {"success": True, "status": "completed", "status_code": 200,
                    "headers": {"content-type": "text/html"}, "body_text": body,
                    "body_preview": body, "body_bytes": len(body), "truncated": False, "redirects": [], "url": url}
            return original_http(scope, method, url, **kwargs)
        self.runtime["http_request"] = echo_http
        result = investigate_web("http://127.0.0.1:8181/", self.runtime, dict(DEFAULT_BUDGETS))
        reflection = next(item for item in result["hypotheses"] if item["hypothesis_id"] == "reflected_input")
        self.assertEqual("under_investigation", reflection["status"])
        self.assertTrue(any(item["analysis_method"] == "bounded_reflection_marker" for item in result["findings"]))
        self.assertEqual(1, sum("/search?" in url for url in self.requested))

    def test_secret_redaction_in_report_text(self):
        from ctf_solver.analysis.live_web import _sanitize
        clean = _sanitize('Authorization: Bearer test-secret-value; cookie=session-cookie; output')
        self.assertNotIn("test-secret-value", clean)

    def test_browser_operation_cancellation_signal_unwinds_worker(self):
        from ctf_solver.analysis.active_web import BrowserManager
        manager = BrowserManager()
        worker_cancel = threading.Event()
        manager._sessions["session-cancel"] = {"cancel_event": worker_cancel}
        manager._call = lambda *_args: (worker_cancel.wait(2) and {"success": True})
        manager._close_local = lambda _sid: None
        caller_cancel = threading.Event()
        timer = threading.Timer(.15, caller_cancel.set)
        timer.start()
        try:
            with self.assertRaises(InterruptedError):
                manager.call("navigate", "session-cancel", cancellation_event=caller_cancel)
            self.assertTrue(worker_cancel.is_set())
        finally:
            timer.cancel()
            manager._executor.shutdown(wait=True, cancel_futures=True)


if __name__ == "__main__":
    unittest.main()
