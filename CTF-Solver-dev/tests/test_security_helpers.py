import base64
import tempfile
import unittest
import threading
import requests
from http.server import ThreadingHTTPServer

from ctf_solver.sessions import SessionStore
from ctf_solver.service import ExecutionRequestHandler
from ctf_solver.credentials import load_or_create_token


class SessionStorageTests(unittest.TestCase):
    def test_session_isolation_and_owner_check(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            first = store.create("alice")
            second = store.create("alice")
            store.save(first["session_id"], "alice", "flag.txt", base64.b64encode(b"one").decode())
            self.assertNotEqual(store.get(first["session_id"], "bob"), store.get(first["session_id"], "alice"))
            self.assertFalse((__import__("pathlib").Path(root) / second["session_id"] / "flag.txt").exists())

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            session = store.create("alice")
            with self.assertRaises(ValueError):
                store.save(session["session_id"], "alice", "../outside", base64.b64encode(b"x").decode())

    def test_quota_enforced(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root, quota_bytes=2)
            session = store.create("alice")
            with self.assertRaises(ValueError):
                store.save(session["session_id"], "alice", "too-big", base64.b64encode(b"abc").decode())

    def test_round_trip_file(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            session = store.create("alice")
            value = base64.b64encode(b"sample").decode()
            store.save(session["session_id"], "alice", "nested/file.bin", value)
            self.assertEqual(value, store.load(session["session_id"], "alice", "nested/file.bin")["content"])

    def test_windows_paths_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            session = store.create("alice")
            for path in (r"..\secret", r"C:\\secret", r"\\server\share\file"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    store.save(session["session_id"], "alice", path, base64.b64encode(b"x").decode())

    def test_upload_limit(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root, max_upload_bytes=2)
            session = store.create("alice")
            with self.assertRaises(OverflowError):
                store.save(session["session_id"], "alice", "large", base64.b64encode(b"abc").decode())

    def test_expiry(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root, expiry_seconds=-1)
            session = store.create("alice")
            self.assertIsNone(store.get(session["session_id"], "alice"))

    def test_restart_recovery_and_orphan_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            first = SessionStore(root=root)
            created = first.create("alice")
            orphan = __import__("pathlib").Path(root) / "1f16958c-6162-4ec3-bbcf-5986c01b9018"
            orphan.mkdir()
            recovered = SessionStore(root=root)
            self.assertIsNotNone(recovered.get(created["session_id"], "alice"))
            self.assertFalse(orphan.exists())

    @unittest.skipUnless(__import__("os").name == "nt", "Windows DPAPI test")
    def test_token_is_dpapi_protected_and_recoverable(self):
        with tempfile.TemporaryDirectory() as root:
            token_path = __import__("pathlib").Path(root) / "service.token"
            token = load_or_create_token(token_path)
            blob = token_path.read_bytes()
            self.assertTrue(blob.startswith(b"DPAPI1"))
            self.assertNotIn(token.encode("ascii"), blob)
            self.assertEqual(token, load_or_create_token(token_path))


class SessionHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ExecutionRequestHandler)
        cls.server.RequestHandlerClass.sessions = SessionStore(root=cls.temp.name, max_upload_bytes=1024)
        cls.server.RequestHandlerClass.token = "test-token"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def auth(self):
        return {"Authorization": "Bearer test-token"}

    def test_authentication_and_session_artifact_flow(self):
        denied = requests.post(self.base + "/api/sessions", json={})
        self.assertEqual(401, denied.status_code)
        created = requests.post(self.base + "/api/sessions", json={}, headers=self.auth())
        self.assertEqual(201, created.status_code)
        session_id = created.json()["session_id"]
        saved = requests.post(self.base + "/api/artifacts/upload", json={"session_id": session_id, "filename": "nested/a.bin", "content": base64.b64encode(b"abc").decode()}, headers=self.auth())
        self.assertEqual(201, saved.status_code)
        loaded = requests.post(self.base + "/api/artifacts/download", json={"session_id": session_id, "filename": "nested/a.bin"}, headers=self.auth())
        self.assertEqual("YWJj", loaded.json()["content"])
        listed = requests.get(self.base + f"/api/sessions/{session_id}/artifacts", headers=self.auth())
        self.assertEqual("nested/a.bin", listed.json()["artifacts"][0]["filename"])
        deleted = requests.post(self.base + "/api/sessions/delete", json={"session_id": session_id}, headers=self.auth())
        self.assertTrue(deleted.json()["success"])

    def test_wrong_token_cannot_access_artifacts(self):
        response = requests.get(self.base + "/api/sessions", headers={"Authorization": "Bearer wrong"})
        self.assertEqual(401, response.status_code)


if __name__ == "__main__":
    unittest.main()
