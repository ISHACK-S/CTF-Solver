import base64
import hashlib
import tempfile
import threading
import unittest
from pathlib import Path

from ctf_solver.analysis.investigation import DEFAULT_BUDGETS, normalize_budgets
from ctf_solver.analysis.registry import run_analysis


class InvestigationEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def run_engine(self, **parameters):
        return run_analysis("analysis.investigate", parameters, self.root)

    def test_planner_selects_registered_web_operation_by_content_and_type(self):
        (self.root / "page.html").write_text('<html><form action="/login"></form></html>', encoding="utf-8")
        result = self.run_engine(engines=["web"])
        self.assertTrue(result["success"], result)
        self.assertEqual(["web.file"], [step["operation"] for step in result["operations_performed"]])
        self.assertEqual("html", result["inventory"][0]["format"])
        self.assertTrue(result["report_reference"].startswith("Reports/Investigation-"))
        self.assertTrue((self.root / result["report_reference"]).is_file())

    def test_web_evidence_handoff_runs_crypto_once_and_preserves_provenance(self):
        encoded = base64.b64encode(b"harmless synthetic clue").decode()
        (self.root / "page.html").write_text(f'<html><a href="{encoded}">clue</a></html>', encoding="utf-8")
        result = self.run_engine(engines=["web", "crypto"])
        operations = [step["operation"] for step in result["operations_performed"]]
        self.assertIn("web.file", operations)
        self.assertIn("crypto.text", operations)
        self.assertEqual(1, operations.count("crypto.text"))
        handoff = next(step for step in result["operations_performed"] if step.get("handoff_from"))
        self.assertEqual("web", handoff["handoff_from"])
        self.assertTrue(handoff["input_sha256"])
        self.assertTrue(all(finding["artifact_sha256"] for finding in result["findings"]))
        self.assertTrue(all(item["status"] in {"supported", "under_investigation", "rejected"} for item in result["hypothesis_updates"]))
        self.assertEqual("unverified", result["verification_status"])

    def test_candidate_lifecycle_never_claims_checker_verification(self):
        encoded = base64.b64encode(b"CTF{synthetic_phase13_only}").decode()
        (self.root / "page.html").write_text(f'<html><a href="{encoded}">data</a></html>', encoding="utf-8")
        result = self.run_engine(engines=["web", "crypto"])
        candidate = next(item for item in result["candidate_flags"] if item["value"] == "CTF{synthetic_phase13_only}")
        self.assertTrue(candidate["candidate_extracted"])
        self.assertEqual("valid", candidate["flag_format_status"])
        self.assertFalse(candidate["challenge_checker_verified"])
        self.assertEqual("unverified", candidate["verification_status"])
        self.assertEqual(["discovered", "decoded", "structurally_validated"], candidate["lifecycle"])

    def test_independent_candidate_reproduction_requires_distinct_engines(self):
        encoded = base64.b64encode(b"CTF{synthetic_reproduced_only}").decode()
        (self.root / "page.html").write_text(f'<html><a href="{encoded}">data</a></html>', encoding="utf-8")
        from ctf_solver.analysis.investigation import run_investigation
        def mock(operation, _parameters):
            evidence = {"encoded_value": encoded} if operation == "web.file" else {}
            return {"success": True, "status": "analyzed", "findings": [{"description": "synthetic evidence", "analysis_method": "test_fixture", "source_file": "page.html", "confidence": 0.5, "evidence": evidence}],
                    "candidate_flags": [{"value": "CTF{synthetic_reproduced_only}", "confidence": 0.5}]}
        result = run_investigation(self.root, {"engines": ["web", "crypto"]}, mock)
        candidate = result["candidate_flags"][0]
        self.assertTrue(candidate["independently_reproduced"])
        self.assertEqual("independently_reproduced", candidate["status"])
        self.assertFalse(candidate["challenge_checker_verified"])

    def test_nested_processing_depth_is_enforced(self):
        nested = self.root / "bundle_extracted" / "inner_extracted"
        nested.mkdir(parents=True)
        (nested / "note.txt").write_text("synthetic nested clue", encoding="utf-8")
        (self.root / "overview.txt").write_text("top-level synthetic note", encoding="utf-8")
        result = self.run_engine(engines=["crypto"], budgets={"max_nested_processing_depth": 0})
        self.assertEqual(["overview.txt"], [item["path"] for item in result["inventory"]])
        self.assertEqual("bundle_extracted/inner_extracted/note.txt", result["skipped_artifacts"][0]["filename"])

    def test_operation_results_are_bounded(self):
        from ctf_solver.analysis.investigation import run_investigation
        (self.root / "page.html").write_text("<html></html>", encoding="utf-8")
        def noisy(_operation, _parameters):
            return {"success": True, "status": "analyzed", "findings": [{"description": "x" * 20000, "analysis_method": "synthetic", "source_file": "page.html", "evidence": {"sample": "y" * 20000}}]}
        result = run_investigation(self.root, {"engines": ["web"], "budgets": {"max_subprocess_output_bytes": 1024}}, noisy)
        self.assertTrue(result["operations_performed"][0]["output_truncated"])
        self.assertLess(len(str(result["findings"])), 2048)

    def test_cancelled_before_first_step_marks_queued_work_cancelled(self):
        (self.root / "page.html").write_text("<html><form></form></html>", encoding="utf-8")
        cancel = threading.Event(); cancel.set(); calls = []
        from ctf_solver.analysis.investigation import run_investigation
        result = run_investigation(self.root, {"engines": ["web"], "_cancellation_event": cancel},
                                   lambda operation, args: calls.append((operation, args)))
        self.assertEqual("cancelled", result["status"])
        self.assertEqual("cancelled", result["stopping_reason"])
        self.assertEqual([], calls)
        self.assertEqual("cancelled", result["operation_states"][0]["state"])

    def test_checker_is_only_discovered_and_never_run(self):
        (self.root / "check_flag.py").write_text("print('not executed')", encoding="utf-8")
        result = self.run_engine(engines=["misc"])
        checker = result["checker_lifecycle"]["candidates"][0]
        self.assertEqual("discovered", checker["status"])
        self.assertFalse(checker["approved_for_execution"])
        self.assertFalse(checker["executed_in_approved_isolation"])
        self.assertFalse(checker["result_verified"])

    def test_iteration_budget_stops_without_claiming_success(self):
        (self.root / "page.html").write_text("<html><form action='/x'></form></html>", encoding="utf-8")
        (self.root / "other.html").write_text("<html><form action='/y'></form></html>", encoding="utf-8")
        result = self.run_engine(engines=["web"], budgets={"max_iterations": 1})
        self.assertEqual(1, len(result["operations_performed"]))
        self.assertEqual("iteration_budget_exhausted", result["stopping_reason"])
        self.assertEqual([], result["candidate_flags"])
        self.assertEqual("unverified", result["verification_status"])

    def test_failed_parent_operation_blocks_dependent_handoff(self):
        encoded = base64.b64encode(b"synthetic handoff dependency").decode()
        (self.root / "page.html").write_text(f'<html><a href="{encoded}">data</a></html>', encoding="utf-8")
        from ctf_solver.analysis.investigation import run_investigation
        def failed_parent(operation, _parameters):
            if operation == "web.file":
                return {"success": False, "status": "analysis_error", "findings": [{"description": "candidate clue", "analysis_method": "synthetic", "source_file": "page.html", "evidence": {"encoded": encoded}}]}
            self.fail("Crypto must not run when its parent Web operation failed")
        result = run_investigation(self.root, {"engines": ["web", "crypto"]}, failed_parent)
        self.assertEqual("web.file", result["operations_performed"][0]["operation"])
        self.assertTrue(any(item.get("status") == "not_run" and "required parent" in item.get("reason", "") for item in result["operations_performed"]))

    def test_time_budget_stops_following_over_budget_operation(self):
        import time
        (self.root / "page.html").write_text("<html></html>", encoding="utf-8")
        from ctf_solver.analysis.investigation import run_investigation
        def slow_but_bounded(_operation, _parameters):
            time.sleep(1.05)
            return {"success": True, "status": "analyzed", "findings": []}
        result = run_investigation(self.root, {"engines": ["web"], "budgets": {"max_execution_seconds": 1}}, slow_but_bounded)
        self.assertEqual("execution_time_budget_exhausted", result["stopping_reason"])
        self.assertEqual("unverified", result["verification_status"])

    def test_no_candidates_is_a_normal_stopping_condition(self):
        (self.root / "page.html").write_text("<html><p>ordinary synthetic page</p></html>", encoding="utf-8")
        result = self.run_engine(engines=["web"])
        self.assertEqual("operation_queue_exhausted", result["stopping_reason"])
        self.assertEqual([], result["candidate_flags"])
        self.assertFalse(any(item.get("challenge_checker_verified") for item in result["candidate_flags"]))

    def test_duplicate_evidence_does_not_repeat_handoff(self):
        encoded = base64.b64encode(b"same clue repeated").decode()
        (self.root / "page.html").write_text(f'<html><a href="{encoded}"></a><a href="{encoded}"></a></html>', encoding="utf-8")
        result = self.run_engine(engines=["web", "crypto"])
        handoffs = [step for step in result["operations_performed"] if step.get("handoff_from")]
        self.assertLessEqual(len(handoffs), 1)

    def test_failed_operation_rejects_hypothesis_and_malformed_evidence_is_safe(self):
        (self.root / "page.html").write_text("<html></html>", encoding="utf-8")
        calls = []
        def mocked(operation, _parameters):
            calls.append(operation)
            return {"success": False, "status": "analysis_error", "findings": [None, {"evidence": [None, 42]}]}
        # Exercise the controller's malformed-result normalization with a direct
        # registry callback at the public iterative boundary.
        from ctf_solver.analysis.investigation import run_investigation
        result = run_investigation(self.root, {"engines": ["web"]}, mocked)
        self.assertEqual(["web.file"], calls)
        self.assertTrue(result["success"])
        self.assertEqual("rejected", result["hypothesis_updates"][0]["status"])

    def test_budget_validation_and_path_traversal(self):
        self.assertEqual(DEFAULT_BUDGETS["max_iterations"], normalize_budgets(None)["max_iterations"])
        with self.assertRaises(ValueError): normalize_budgets({"max_iterations": 999999})
        (self.root / "page.html").write_text("<html></html>", encoding="utf-8")
        self.assertEqual("invalid_arguments", self.run_engine(filenames=["../outside"])["status"])

    def test_crypto_planner_dispatches_evidence_supported_pipeline(self):
        encoded = base64.b64encode(b"CTF{planner_dispatch}").decode("ascii")
        (self.root / "message.txt").write_text(encoded, encoding="ascii")
        result = self.run_engine(engines=["crypto"])
        operations = [step["operation"] for step in result["operations_performed"]]
        self.assertIn("crypto.plan", operations)
        self.assertIn("crypto.pipeline", operations)
        self.assertTrue(any(step.get("handoff_from") == "crypto_planner" for step in result["operations_performed"]))
        self.assertTrue(any(item["value"] == "CTF{planner_dispatch}" for item in result["candidate_flags"]))

    def test_trusted_digest_verifier_marks_only_exact_candidate(self):
        expected = "CTF{trusted_digest_check}"
        encoded = base64.b64encode(expected.encode()).decode()
        (self.root / "message.txt").write_text(encoded, encoding="ascii")
        digest = hashlib.sha256(expected.encode()).hexdigest()
        result = self.run_engine(engines=["crypto"], candidate_verifier_sha256=digest)
        candidate = next(item for item in result["candidate_flags"] if item["value"] == expected)
        self.assertEqual("challenge-verified", result["verification_status"])
        self.assertFalse(candidate["challenge_checker_verified"])
        self.assertTrue(candidate["challenge_verifier_verified"])
        self.assertEqual("challenge-verified", candidate["lifecycle"][-1])

    def test_invalid_candidate_verifier_is_rejected(self):
        (self.root / "message.txt").write_text("ordinary", encoding="ascii")
        result = self.run_engine(engines=["crypto"], candidate_verifier_sha256="not-a-digest")
        self.assertEqual("invalid_arguments", result["status"])


if __name__ == "__main__":
    unittest.main()
