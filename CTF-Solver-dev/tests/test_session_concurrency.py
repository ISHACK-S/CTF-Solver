import base64
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ctf_solver.sessions import SessionStore


class SessionConcurrencyTests(unittest.TestCase):
    def test_concurrent_saves_cannot_exceed_session_byte_quota(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root, quota_bytes=2048)
            session_id = store.create("alice")["session_id"]
            workspace = store.workspace_for(session_id, "alice")
            remaining = store.quota_bytes - store._directory_size(workspace)
            content = b"x" * (remaining // 2 + 1)
            encoded = base64.b64encode(content).decode("ascii")
            start = threading.Barrier(3)
            results = []
            errors = []

            def save(filename):
                start.wait()
                try:
                    store.save(session_id, "alice", filename, encoded)
                    results.append("saved")
                except ValueError as error:
                    errors.append(error)

            threads = [threading.Thread(target=save, args=(f"artifact-{index}.bin",))
                       for index in range(2)]
            for thread in threads:
                thread.start()
            start.wait()
            for thread in threads:
                thread.join(timeout=5)

            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual(["saved"], results)
            self.assertEqual(1, len(errors))
            self.assertLessEqual(store._directory_size(workspace), store.quota_bytes)

    def test_simultaneous_create_and_delete_leave_no_orphan_sessions(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            count = 12
            start = threading.Barrier(count + 1)
            created = threading.Barrier(count)
            outcomes = []
            errors = []

            def create_then_delete():
                try:
                    start.wait()
                    session_id = store.create("alice")["session_id"]
                    created.wait()
                    outcomes.append(store.delete(session_id, "alice"))
                except BaseException as error:
                    errors.append(error)

            threads = [threading.Thread(target=create_then_delete) for _ in range(count)]
            for thread in threads:
                thread.start()
            start.wait()
            for thread in threads:
                thread.join(timeout=5)

            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual([], errors)
            self.assertEqual([True] * count, sorted(outcomes))
            self.assertEqual([], store.list_for_owner("alice"))
            self.assertEqual([], list(Path(root).iterdir()))

    def test_expiry_cleanup_waits_for_an_active_save(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root, expiry_seconds=60)
            session_id = store.create("alice")["session_id"]
            with store._lock:
                created_at = float(store._sessions[session_id]["created"])
                store._sessions[session_id]["created"] = created_at

            save_entered_quota_check = threading.Event()
            allow_save = threading.Event()
            cleanup_checked_expiry = threading.Event()
            outcomes = {}
            original_size = store._directory_size
            original_time = time.time

            def controlled_time():
                name = threading.current_thread().name
                if name == "active-session-save":
                    return created_at + 30
                if name == "expiry-cleanup":
                    cleanup_checked_expiry.set()
                    return created_at + 61
                return original_time()

            def controlled_size(directory):
                if threading.current_thread().name == "active-session-save":
                    save_entered_quota_check.set()
                    if not allow_save.wait(timeout=5):
                        raise TimeoutError("test did not release active save")
                return original_size(directory)

            def save():
                try:
                    outcomes["save"] = store.save(
                        session_id, "alice", "during-save.bin",
                        base64.b64encode(b"active operation").decode("ascii"),
                    )
                except BaseException as error:
                    outcomes["save_error"] = error

            def cleanup():
                outcomes["cleanup"] = store.cleanup_expired()

            saver = threading.Thread(target=save, name="active-session-save")
            cleaner = threading.Thread(target=cleanup, name="expiry-cleanup")
            with patch.object(store, "_directory_size", side_effect=controlled_size):
                with patch("ctf_solver.sessions.time.time", side_effect=controlled_time):
                    saver.start()
                    self.assertTrue(save_entered_quota_check.wait(timeout=5))
                    cleaner.start()
                    self.assertTrue(cleanup_checked_expiry.wait(timeout=5))
                    allow_save.set()
                    saver.join(timeout=5)
                    cleaner.join(timeout=5)

            self.assertFalse(saver.is_alive())
            self.assertFalse(cleaner.is_alive())
            self.assertNotIn("save_error", outcomes)
            self.assertEqual(1, outcomes["cleanup"])
            self.assertEqual("during-save.bin", outcomes["save"]["filename"])
            self.assertIsNone(store.get(session_id, "alice"))
            self.assertEqual([], list(Path(root).iterdir()))

    def test_expiry_cleanup_defers_expiration_until_leased_operation_finishes(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root, expiry_seconds=10)
            session_id = store.create("alice")["session_id"]
            created_at = float(store.get(session_id, "alice")["created"])
            entered = threading.Event()
            release = threading.Event()
            errors = []

            def controlled_time():
                if threading.current_thread().name == "leased-session-operation":
                    return created_at + (5 if not release.is_set() else 11)
                return created_at + 11

            def active_operation():
                try:
                    with store.operation(session_id, "alice") as session:
                        entered.set()
                        if not release.wait(timeout=5):
                            raise TimeoutError("test did not release leased operation")
                        (Path(session["workspace"]) / "completed.txt").write_text("complete", encoding="utf-8")
                except BaseException as error:
                    errors.append(error)

            worker = threading.Thread(target=active_operation, name="leased-session-operation")
            with patch("ctf_solver.sessions.time.time", side_effect=controlled_time):
                worker.start()
                self.assertTrue(entered.wait(timeout=5))
                self.assertEqual(0, store.cleanup_expired())
                self.assertTrue((Path(root) / session_id).is_dir())
                release.set()
                worker.join(timeout=5)

            self.assertFalse(worker.is_alive())
            self.assertEqual([], errors)
            self.assertIsNone(store.get(session_id, "alice"))
            self.assertEqual([], list(Path(root).iterdir()))

    def test_delete_waits_for_leased_operation_and_rejects_new_leases(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            session_id = store.create("alice")["session_id"]
            entered = threading.Event()
            release = threading.Event()
            results = {}

            def active_operation():
                with store.operation(session_id, "alice") as session:
                    entered.set()
                    self.assertTrue(release.wait(timeout=5))
                    (Path(session["workspace"]) / "completed.txt").write_text("complete", encoding="utf-8")

            def delete_session():
                results["deleted"] = store.delete(session_id, "alice")

            worker = threading.Thread(target=active_operation)
            worker.start()
            self.assertTrue(entered.wait(timeout=5))
            deleter = threading.Thread(target=delete_session)
            deleter.start()
            with store._condition:
                self.assertTrue(store._condition.wait_for(
                    lambda: session_id in store._deleting, timeout=5))
            self.assertIsNone(store.get(session_id, "alice"))
            with self.assertRaises(KeyError):
                with store.operation(session_id, "alice"):
                    pass
            release.set()
            worker.join(timeout=5)
            deleter.join(timeout=5)

            self.assertFalse(worker.is_alive())
            self.assertFalse(deleter.is_alive())
            self.assertTrue(results["deleted"])
            self.assertEqual([], list(Path(root).iterdir()))

    def test_failed_initialization_removes_record_and_workspace(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            with patch.object(store, "_persist_locked", side_effect=OSError("metadata write failed")):
                with self.assertRaisesRegex(OSError, "metadata write failed"):
                    store.create("alice")

            self.assertEqual([], store.list_for_owner("alice"))
            self.assertEqual([], list(Path(root).iterdir()))

    def test_context_snapshot_and_failed_persist_do_not_mutate_live_state(self):
        with tempfile.TemporaryDirectory() as root:
            store = SessionStore(root=root)
            session_id = store.create("alice")["session_id"]
            self.assertTrue(store.update_context(session_id, "alice", "value", {"nested": [1]}))
            snapshot = store.get(session_id, "alice")
            snapshot["context"]["value"]["nested"].append(2)
            self.assertEqual([1], store.get(session_id, "alice")["context"]["value"]["nested"])

            with patch.object(store, "_persist_locked", side_effect=OSError("metadata write failed")):
                with self.assertRaisesRegex(OSError, "metadata write failed"):
                    store.update_context(session_id, "alice", "value", {"nested": [3]})
            self.assertEqual([1], store.get(session_id, "alice")["context"]["value"]["nested"])


if __name__ == "__main__":
    unittest.main()
