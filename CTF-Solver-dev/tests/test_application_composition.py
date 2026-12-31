import base64
import json
import asyncio
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from ctf_solver.application import CtfSolverApplication
from ctf_solver.composition import ApplicationComposition
from ctf_solver.contracts import AppError, CreateSessionRequest, DeleteSessionRequest, ErrorKind
from ctf_solver.service import ExecutionRequestHandler
from ctf_solver.sessions import SessionStore


def _tool_json(result):
    if result.structuredContent:
        value = result.structuredContent
        return value.get("result", value) if isinstance(value, dict) else value
    if result.content and getattr(result.content[0], "text", None):
        return json.loads(result.content[0].text)
    raise AssertionError(f"MCP tool returned no structured content: {result!r}")


class ApplicationCompositionTests(unittest.TestCase):
    class Browser:
        def __init__(self):
            self.cancelled = []
            self.closed = []
            self.orphans = []
            self.sessions = set()
            self.close_all_calls = 0
            self.failure = None

        def cancel_session(self, session_id):
            self.cancelled.append(session_id)

        def close_session(self, session_id):
            self.closed.append(session_id)
            self.sessions.discard(session_id)
            if self.failure:
                raise self.failure

        def close_orphans(self, live_sessions):
            self.orphans.append(set(live_sessions))

        def session_ids(self):
            return set(self.sessions)

        def close_all(self):
            self.close_all_calls += 1

    class Tcp:
        def __init__(self):
            self.closed = []
            self.orphans = []
            self.close_all_calls = 0
            self.failure = None
            self.protected_sessions = []

        def close_session(self, session_id):
            self.closed.append(session_id)
            if self.failure:
                raise self.failure

        def close_orphans(self, live_sessions):
            self.orphans.append(set(live_sessions))

        def expire_idle(self, protected_sessions=None):
            self.protected_sessions.append(set(protected_sessions or set()))
            return 0

        def session_ids(self):
            return set()

        def close_all(self):
            self.close_all_calls += 1

    class Limiter:
        def __init__(self):
            self.cleared = []
            self.orphans = []

        def clear(self, session_id):
            self.cleared.append(session_id)

        def clear_orphans(self, live_sessions):
            self.orphans.append(set(live_sessions))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SessionStore(root=self.temp.name, expiry_seconds=60)
        self.browser = self.Browser()
        self.tcp = self.Tcp()
        self.limiter = self.Limiter()
        self.composition = ApplicationComposition(
            session_store=self.store,
            browser_manager=self.browser,
            tcp_sessions=self.tcp,
            network_limiter=self.limiter,
        )

    def tearDown(self):
        self.composition.shutdown()
        self.temp.cleanup()

    def test_composition_owns_one_shared_store_engine_and_application(self):
        self.assertIs(self.store, self.composition.application.sessions)
        self.assertIs(self.store, self.composition.sessions)
        self.assertIs(self.composition.engine, self.composition.application.engine)

        with self.assertRaisesRegex(ValueError, "same SessionStore"):
            ApplicationComposition(
                application=self.composition.application,
                session_store=SessionStore(root=Path(self.temp.name) / "other"),
                browser_manager=self.Browser(),
                tcp_sessions=self.Tcp(),
                network_limiter=self.Limiter(),
            )
        with self.assertRaisesRegex(ValueError, "lifecycle owner"):
            ApplicationComposition(
                application=self.composition.application,
                browser_manager=self.Browser(),
                tcp_sessions=self.Tcp(),
                network_limiter=self.Limiter(),
            )

    def test_handler_and_http_routes_use_the_composed_application(self):
        handler = type("ComposedHandler", (ExecutionRequestHandler,), {})
        handler.token = "composition-test-token"
        handler.configure_composition(self.composition)
        handler.configure_composition(self.composition)
        self.assertIs(handler.application, self.composition.application)
        self.assertIs(handler.sessions, handler.application.sessions)
        self.assertIs(handler.active_investigations, handler.application._investigation_events)

        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        base = f"http://127.0.0.1:{server.server_port}"
        headers = {"Authorization": "Bearer composition-test-token"}
        try:
            response = requests.post(base + "/api/sessions", json={}, headers=headers)
            self.assertEqual(201, response.status_code)
            session_id = response.json()["session_id"]
            self.assertEqual(
                session_id,
                self.composition.application.get_session(
                    {"session_id": session_id}
                ).session_id,
            )
            uploaded = requests.post(
                base + "/api/artifacts/upload",
                json={
                    "session_id": session_id,
                    "filename": "shared.bin",
                    "content": base64.b64encode(b"shared HTTP core").decode("ascii"),
                },
                headers=headers,
            )
            self.assertEqual(201, uploaded.status_code)
            self.assertEqual("shared.bin", uploaded.json()["filename"])
            artifacts = requests.get(
                base + f"/api/sessions/{session_id}/artifacts",
                headers=headers,
            )
            self.assertEqual("shared.bin", artifacts.json()["artifacts"][0]["filename"])
            downloaded = requests.post(
                base + "/api/artifacts/download",
                json={"session_id": session_id, "filename": "shared.bin"},
                headers=headers,
            )
            self.assertEqual(
                base64.b64encode(b"shared HTTP core").decode("ascii"),
                downloaded.json()["content"],
            )
            removed_artifact = requests.post(
                base + "/api/artifacts/delete",
                json={"session_id": session_id, "filename": "shared.bin"},
                headers=headers,
            )
            self.assertEqual({"success": True, "status": "deleted"}, removed_artifact.json())

            deleted = requests.post(
                base + "/api/sessions/delete",
                json={"session_id": session_id},
                headers=headers,
            )
            self.assertEqual(200, deleted.status_code)
            self.assertEqual(
                {"success": True, "status": "deleted"},
                deleted.json(),
            )
            self.assertIsNone(self.store.get(session_id, "local"))
            self.assertEqual([session_id], self.browser.cancelled)
            self.assertEqual([session_id], self.browser.closed)
            self.assertEqual([session_id], self.tcp.closed)
            self.assertEqual([session_id], self.limiter.cleared)
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

    def test_handler_factory_reuses_class_runtime_dependencies(self):
        handler = type("FactoryHandler", (ExecutionRequestHandler,), {})
        handler.sessions = self.store
        handler.engine = self.composition.engine
        handler.browser_manager = self.browser
        handler.tcp_sessions = self.tcp
        handler.network_limiter = self.limiter

        composition = handler.get_composition()
        try:
            self.assertIs(handler.application, composition.application)
            self.assertIs(handler.sessions, composition.sessions)
            self.assertIs(handler.browser_manager, composition.browser_manager)
            self.assertIs(handler.tcp_sessions, composition.tcp_sessions)
        finally:
            composition.shutdown()

    def test_session_delete_cancels_then_closes_runtime_resources(self):
        session = self.composition.application.create_session(CreateSessionRequest())
        cancellation = threading.Event()
        key = (session.session_id, "investigation")
        self.composition.application._investigation_events[key] = cancellation

        self.composition.application.delete_session(
            DeleteSessionRequest(session_id=session.session_id)
        )

        self.assertTrue(cancellation.is_set())
        self.assertNotIn(key, self.composition.application._investigation_events)
        self.assertEqual([session.session_id], self.browser.cancelled)
        self.assertEqual([session.session_id], self.browser.closed)
        self.assertEqual([session.session_id], self.tcp.closed)

    def test_runtime_cleanup_attempts_remaining_resources_after_failure(self):
        session = self.composition.application.create_session({})
        self.browser.failure = OSError("browser cleanup failed")

        with self.assertRaises(AppError) as caught:
            self.composition.application.delete_session(
                DeleteSessionRequest(session_id=session.session_id)
            )

        self.assertEqual(ErrorKind.INTERNAL_ERROR, caught.exception.kind)
        self.assertIsNone(self.store.get(session.session_id, "local"))
        self.assertEqual([session.session_id], self.tcp.closed)
        self.assertEqual([session.session_id], self.limiter.cleared)

    def test_tcp_cleanup_failure_is_reported_after_other_cleanup_attempts(self):
        session = self.composition.application.create_session({})
        self.tcp.failure = OSError("socket cleanup failed")

        with self.assertRaises(AppError) as caught:
            self.composition.application.delete_session(
                DeleteSessionRequest(session_id=session.session_id)
            )

        self.assertEqual(ErrorKind.INTERNAL_ERROR, caught.exception.kind)
        self.assertIsNone(self.store.get(session.session_id, "local"))
        self.assertEqual([session.session_id], self.browser.closed)
        self.assertEqual([session.session_id], self.limiter.cleared)

    def test_expiry_cleanup_reconciles_orphaned_investigation_and_runtime_state(self):
        session = self.composition.application.create_session({})
        with self.store._lock:
            self.store._sessions[session.session_id]["created"] = time.time() - 120
        cancellation = threading.Event()
        self.composition.application._investigation_events[
            (session.session_id, "expired-investigation")
        ] = cancellation

        self.assertEqual(1, self.composition.cleanup_expired_sessions())

        self.assertTrue(cancellation.is_set())
        self.assertEqual([set()], self.browser.orphans)
        self.assertEqual([set()], self.tcp.orphans)
        self.assertEqual([set()], self.limiter.orphans)
        self.assertIsNone(self.store.get(session.session_id, "local"))

    def test_expiry_reconciliation_preserves_leased_active_session(self):
        session = self.composition.application.create_session({})
        cancellation = threading.Event()
        self.composition.application._investigation_events[
            (session.session_id, "leased-investigation")
        ] = cancellation

        with self.store.operation(session.session_id, "local"):
            with self.store._lock:
                self.store._sessions[session.session_id]["created"] = time.time() - 120
            self.assertEqual(0, self.composition.cleanup_expired_sessions())
            self.assertFalse(cancellation.is_set())
            self.assertEqual([{session.session_id}], self.browser.orphans)
            self.assertEqual(
                {session.session_id},
                self.tcp.protected_sessions[-1],
            )
            self.assertIsNotNone(self.store.get(session.session_id, "local"))

        self.assertIsNone(self.store.get(session.session_id, "local"))
        self.assertEqual(0, self.composition.cleanup_expired_sessions())
        self.assertTrue(cancellation.is_set())
        self.assertEqual([set()], self.browser.orphans[-1:])

    def test_cleanup_thread_and_shutdown_are_repeatable(self):
        called = threading.Event()
        self.composition.cleanup_expired_sessions = lambda: called.set() or 0
        self.composition.start_cleanup(interval_seconds=0.01)
        worker = self.composition._cleanup_thread
        self.composition.start_cleanup(interval_seconds=0.01)
        self.assertIs(worker, self.composition._cleanup_thread)
        self.assertTrue(called.wait(timeout=2))
        cancellation = threading.Event()
        self.composition.application._investigation_events[
            ("active-session", "shutdown-investigation")
        ] = cancellation
        self.browser.sessions.add("browser-session")

        self.composition.shutdown()
        self.composition.shutdown()
        self.assertTrue(cancellation.is_set())
        self.assertEqual(
            {"active-session", "browser-session"},
            set(self.browser.cancelled),
        )
        self.assertEqual(1, self.browser.close_all_calls)
        self.assertEqual(1, self.tcp.close_all_calls)

    def test_mcp_standalone_factory_keeps_http_backed_default(self):
        from my_server import mcp_server

        client = Mock()
        client.check_health.return_value = {"status": "healthy"}
        client.safe_post.return_value = {
            "success": True,
            "session_id": "http-owned-session",
        }
        with patch.object(mcp_server, "KaliToolsClient", return_value=client):
            server = mcp_server.create_server({})

        async def call_session_create():
            from mcp.shared.memory import create_connected_server_and_client_session

            async with create_connected_server_and_client_session(server) as mcp_client:
                await mcp_client.initialize()
                return await mcp_client.call_tool("create_analysis_session", {})

        response = _tool_json(asyncio.run(call_session_create()))
        self.assertEqual("http-owned-session", response["session_id"])
        client.safe_post.assert_called_once_with(
            "api/session/create",
            {"user_id": "mcp_client"},
        )


if __name__ == "__main__":
    unittest.main()
