import ctypes
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ctf_solver.execution import ExecutionEngine, Operation, ToolCapability
from ctf_solver.service import ExecutionRequestHandler, MAX_REQUEST_BYTES, main
from ctf_solver.supervisor import ProcessSupervisor


@unittest.skipUnless(os.name == "nt", "Windows Job Object enforcement tests require Windows")
class WindowsSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.supervisor = ProcessSupervisor(self.root / "supervised")
        self.capability = ToolCapability("python", sys.executable, True, ("synthetic",))

    def tearDown(self):
        self.temp.cleanup()

    def engine(self, operation):
        return ExecutionEngine({"python": self.capability}, {operation.name: operation}, self.supervisor)

    def test_runs_explicit_argument_array_without_shell(self):
        op = Operation("synthetic", "python", lambda _p: ["-c", "print('controlled argv')"], output_limit_bytes=4096)
        engine = self.engine(op)
        with patch("ctf_solver.supervisor.subprocess.Popen", wraps=subprocess.Popen) as popen:
            result = engine.run("synthetic", {})
        self.assertTrue(result["success"], result)
        self.assertIn("controlled argv", result["stdout"])
        self.assertFalse(popen.call_args.kwargs["shell"])
        self.assertTrue(result["resource_limits_enforced"])
        self.assertTrue(result["enforcement"]["job_objects"])

    def test_timeout_terminates_the_process(self):
        op = Operation("synthetic", "python", lambda _p: ["-c", "import time; time.sleep(10)"], timeout_seconds=0.4)
        started = time.monotonic()
        result = self.engine(op).run("synthetic", {})
        self.assertEqual("timeout", result["status"], result)
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(result["descendants_terminated"])

    def test_cancellation_terminates_the_process(self):
        op = Operation("synthetic", "python", lambda _p: ["-c", "import time; time.sleep(10)"])
        cancel = threading.Event()
        threading.Timer(.35, cancel.set).start()
        result = self.engine(op).run("synthetic", {}, cancellation_event=cancel)
        self.assertEqual("cancelled", result["status"], result)

    def test_output_is_bounded_before_buffering_grows(self):
        op = Operation("synthetic", "python", lambda _p: ["-c", "import sys;sys.stdout.write('x'*2000000)"], output_limit_bytes=2048)
        result = self.engine(op).run("synthetic", {})
        self.assertEqual("output_limit_exceeded", result["status"], result)
        self.assertLessEqual(len(result["stdout"].encode()), 2048)
        self.assertTrue(result["output_truncated"])

    def test_child_process_is_killed_with_parent_job(self):
        child = "import time;time.sleep(60)"
        code = "import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c',sys.argv[1]]);print(p.pid,flush=True);time.sleep(60)"
        op = Operation("synthetic", "python", lambda _p: ["-c", code, child], timeout_seconds=3)
        result = self.engine(op).run("synthetic", {})
        self.assertEqual("timeout", result["status"], result)
        output = result["stdout"].strip()
        self.assertTrue(output, f"parent did not report child PID before timeout: {result!r}")
        child_pid = int(output.splitlines()[0])
        self.assertTrue(_process_is_signaled(child_pid), f"child process {child_pid} remained alive")

    def test_process_count_limit_is_enforced(self):
        code = "import subprocess,sys;\ntry: subprocess.Popen([sys.executable,'-c','pass']);print('spawned')\nexcept OSError: print('blocked')"
        op = Operation("synthetic", "python", lambda _p: ["-c", code], process_limit=1)
        result = self.engine(op).run("synthetic", {})
        self.assertFalse(result["success"], result)
        self.assertIn(result["status"], {"failed", "resource_limit_exceeded"})
        self.assertTrue(any(text in result["stderr"].lower() for text in ("quota", "create process", "resource")), result)
        self.assertTrue(result["resource_limits_enforced"])

    def test_memory_limit_terminates_large_allocation(self):
        code = "x=bytearray(256*1024*1024);\nfor i in range(0,len(x),4096): x[i]=1"
        op = Operation("synthetic", "python", lambda _p: ["-c", code], memory_limit_bytes=128 * 1024 * 1024)
        result = self.engine(op).run("synthetic", {})
        self.assertFalse(result["success"], result)
        self.assertNotEqual("completed", result["status"])
        self.assertTrue(result["enforcement"]["memory_limit"] if "enforcement" in result else result["resource_limits_enforced"])

    def test_workspace_limits_and_cleanup(self):
        code = "import os,pathlib;pathlib.Path(os.environ['CTF_OUTPUT_DIR'],'one').write_text('x')"
        op = Operation("synthetic", "python", lambda _p: ["-c", code], output_file_limit=0, output_disk_limit_bytes=0)
        result = self.engine(op).run("synthetic", {})
        self.assertFalse(result["success"])
        self.assertEqual("output_workspace_limit_exceeded", result["status"])
        self.assertEqual([], list((self.root / "supervised").iterdir()))

    def test_artifact_is_staged_read_only_and_original_is_unchanged(self):
        session = self.root / "session"; session.mkdir()
        source = session / "sample.txt"; source.write_text("preserve-me", encoding="utf-8")
        original_hash = hashlib.sha256(source.read_bytes()).hexdigest()
        op = Operation("synthetic", "python", lambda p: ["-c", "import sys;print(open(sys.argv[1]).read())", str(p["path"])], input_parameter="path")
        result = self.engine(op).run("synthetic", {"path": "sample.txt"}, workspace_root=session)
        self.assertTrue(result["success"], result)
        self.assertIn("preserve-me", result["stdout"])
        self.assertEqual(original_hash, hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual([], list((self.root / "supervised").iterdir()))

    def test_artifact_paths_must_be_inside_session_workspace(self):
        session = self.root / "session"; session.mkdir()
        outside = self.root / "outside.txt"; outside.write_text("outside")
        op = Operation("synthetic", "python", lambda p: ["-c", "pass", str(p["path"])], input_parameter="path")
        result = self.engine(op).run("synthetic", {"path": str(outside)}, workspace_root=session)
        self.assertEqual("workspace_error", result["status"])

    def test_environment_filters_sensitive_user_variables(self):
        old = os.environ.get("CTF_SUPERVISOR_TEST_SECRET")
        os.environ["CTF_SUPERVISOR_TEST_SECRET"] = "do-not-inherit"
        try:
            op = Operation("synthetic", "python", lambda _p: ["-c", "import os;print(os.getenv('CTF_SUPERVISOR_TEST_SECRET','filtered'))"])
            result = self.engine(op).run("synthetic", {})
        finally:
            if old is None: os.environ.pop("CTF_SUPERVISOR_TEST_SECRET", None)
            else: os.environ["CTF_SUPERVISOR_TEST_SECRET"] = old
        self.assertTrue(result["success"], result)
        self.assertEqual("filtered", result["stdout"].strip())

    def test_invalid_operation_declarations_are_rejected(self):
        with self.assertRaises(ValueError): Operation("bad", "python", lambda _p: [], classification="arbitrary")
        with self.assertRaises(ValueError): Operation("untrusted", "python", lambda _p: [], classification="untrusted")
        with self.assertRaises(ValueError): Operation("bad-network", "python", lambda _p: [], network_requirement="unrestricted")

    def test_missing_executable_does_not_launch(self):
        op = Operation("synthetic", "missing", lambda _p: [])
        engine = ExecutionEngine({"missing": ToolCapability("missing", str(self.root / "missing.exe"), True, ())}, {"synthetic": op}, self.supervisor)
        result = engine.run("synthetic", {})
        self.assertEqual("invalid_request", result["status"])


class RegistryAndServiceTests(unittest.TestCase):
    def test_unsupported_os_isolation_is_not_silently_downgraded(self):
        class NoJobSupervisor:
            capabilities = {"job_objects": False, "hard_timeout": False, "process_tree_termination": False,
                "memory_limit": False, "process_count_limit": False, "network_isolation": False, "filesystem_sandbox": False}
        op = Operation("synthetic", "tool", lambda _p: [])
        engine = ExecutionEngine({"tool": ToolCapability("tool", sys.executable, True, ())}, {"synthetic": op}, NoJobSupervisor())
        result = engine.run("synthetic", {})
        self.assertEqual("isolation_unsupported", result["status"])

    def test_request_limit_is_bounded(self):
        self.assertLessEqual(MAX_REQUEST_BYTES, 48 * 1024 * 1024)

    def test_non_loopback_bind_is_rejected(self):
        from unittest.mock import patch
        with patch("sys.argv", ["service", "--host", "0.0.0.0"]):
            with self.assertRaises(SystemExit): main()


def _process_is_signaled(pid: int) -> bool:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel.WaitForSingleObject.restype = ctypes.c_ulong
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x00100000 | 0x00100000, False, pid)
    if not handle: return True
    try: return kernel.WaitForSingleObject(handle, 0) == 0
    finally: kernel.CloseHandle(handle)


if __name__ == "__main__": unittest.main()
