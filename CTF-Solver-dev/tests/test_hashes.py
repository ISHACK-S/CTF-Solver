import hashlib
import unittest

from ctf_solver.analysis.crypto.hashes import analyze_hash
from ctf_solver.analysis.registry import run_analysis
from pathlib import Path
import tempfile


class HashAnalysisTests(unittest.TestCase):
    def test_hash_family_is_ambiguous_but_candidate_digest_is_verified(self):
        text = "synthetic candidate for regression"
        digest = hashlib.sha256(text.encode()).hexdigest()
        result = analyze_hash(digest, text)
        self.assertEqual("analyzed", result["status"])
        self.assertIn("sha256", result["evidence"]["possible_families"])
        self.assertIn("sha256", {item["algorithm"] for item in result["evidence"]["algorithm_matches"]})
        self.assertEqual("unverified", result["verification_status"])
        wrong = analyze_hash(digest, "not the candidate")
        self.assertEqual([], wrong["evidence"]["algorithm_matches"])

    def test_hash_inputs_are_bounded_and_validated(self):
        self.assertEqual("invalid_arguments", analyze_hash("xyz")["status"])
        self.assertEqual("invalid_arguments", analyze_hash("a" * 300)["status"])
        self.assertEqual("invalid_arguments", analyze_hash("00", "x" * 65537)["status"])

    def test_hash_operation_is_registered(self):
        with tempfile.TemporaryDirectory() as temp:
            result = run_analysis("crypto.hash.identify_verify", {"digest": hashlib.md5(b"x").hexdigest(), "candidate": "x"}, Path(temp))
        self.assertTrue(result["success"])
        self.assertIn("md5", result["evidence"]["possible_families"])


if __name__ == "__main__":
    unittest.main()
