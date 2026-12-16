"""Synthetic and source-transcribed validations for modular cryptanalysis."""

from __future__ import annotations

import base64
import json
import string
import unittest
from pathlib import Path

from ctf_solver.analysis.crypto import analyze_classical, analyze_crypto_pipeline, analyze_rsa, analyze_repeating_key_xor
from ctf_solver.analysis.crypto.encoding import explore_transformations
from ctf_solver.analysis.crypto.transformations import apply_classical_step, search_reverse_add_xor
from ctf_solver.analysis.crypto.z3_adapter import capability_status, solve_xor_crib
from ctf_solver.analysis.registry import ANALYSIS_OPERATIONS, run_analysis


FIXTURES = Path(__file__).parent / "fixtures"
ALPHABET36 = string.ascii_lowercase + string.digits


class RepeatingXorTests(unittest.TestCase):
    def test_repeating_xor_estimates_and_recovers_with_partial_last_block(self):
        plaintext = ("The quick brown fox jumps over the lazy dog. "
                     "We discovered a hidden message in the archive. "
                     "Cryptography rewards careful measurement and independent verification. " * 10).encode()
        plaintext = plaintext[:-7]  # Deliberately leave an incomplete final key block.
        key = b"ICE"
        ciphertext = bytes(value ^ key[index % len(key)] for index, value in enumerate(plaintext))
        result = analyze_repeating_key_xor(ciphertext, max_key_length=16, candidate_key_lengths=12)
        self.assertTrue(result["success"])
        candidate = next(item for item in result["candidates"] if bytes.fromhex(item["plaintext_hex"]) == plaintext)
        self.assertEqual(key.hex(), candidate["key_hex"])
        self.assertIn(candidate["estimated_key_length"], {3, 6, 9, 12, 15})
        self.assertFalse(candidate["verified"])
        self.assertEqual("unverified", result["verification_status"])

    def test_binary_repeating_xor_uses_known_crib(self):
        plaintext = bytes([0, 255, 1, 4, 0, 128, 17, 34, 0, 255, 3, 7, 8, 9, 10, 11]) * 3
        key = bytes([0x2A, 0x00, 0xFE])
        ciphertext = bytes(value ^ key[index % len(key)] for index, value in enumerate(plaintext))
        missing_crib = analyze_repeating_key_xor(ciphertext, mode="binary")
        self.assertEqual("insufficient_evidence", missing_crib["status"])
        result = analyze_repeating_key_xor(ciphertext, mode="binary", key_length=3, known_plaintext=plaintext[:3])
        self.assertTrue(result["success"])
        self.assertEqual(plaintext.hex(), result["candidates"][0]["plaintext_hex"])

    def test_ambiguous_single_byte_candidates_are_ranked_not_verified(self):
        result = analyze_crypto_pipeline("a sufficiently ordinary sentence with several common letters", specific_cipher="single_byte_xor")
        candidates = [item for item in result["candidates"] if item["algorithm"] == "single_byte_xor"]
        self.assertTrue(candidates)
        self.assertTrue(all(item["verification_status"] == "unverified" for item in candidates))


class ClassicalCipherTests(unittest.TestCase):
    def test_caesar_and_affine_search(self):
        plaintext = "the quick brown fox jumps over the lazy dog and this cipher message should decode"
        caesar_cipher = "".join(chr((ord(char) - 97 + 7) % 26 + 97) if char.islower() else char for char in plaintext)
        caesar = analyze_classical(caesar_cipher, "caesar")
        self.assertEqual(plaintext, caesar["candidates"][0]["plaintext"])

        a, b = 5, 8
        affine_cipher = "".join(chr((a * (ord(char) - 97) + b) % 26 + 97) if char.islower() else char for char in plaintext)
        affine = analyze_classical(affine_cipher, "affine")
        self.assertEqual((a, b), (affine["candidates"][0]["a"], affine["candidates"][0]["b"]))
        self.assertEqual(plaintext, affine["candidates"][0]["plaintext"])

    def test_vigenere_key_recovery_with_varied_english_sample(self):
        plaintext = ("the quick brown fox jumps over the lazy dog. we discovered a hidden message in the old archive "
                     "and wrote down every clue. cryptography challenges reward careful measurement, reproducible tests, "
                     "and independent verification. the second paragraph changes lengths.")
        key = "lemon"
        ciphertext = []
        position = 0
        for char in plaintext:
            if char.isalpha():
                ciphertext.append(chr((ord(char.lower()) - 97 + ord(key[position % len(key)]) - 97) % 26 + 97))
                position += 1
            else:
                ciphertext.append(char)
        result = analyze_classical("".join(ciphertext), "vigenere", 12)
        self.assertEqual(key, result["candidates"][0]["key"])
        self.assertEqual(plaintext, result["candidates"][0]["plaintext"])

    def test_substitution_constraint_and_quadgram_ranking(self):
        plaintext = "the quick brown fox jumps over the lazy dog and this message explains a simple substitution cipher. " * 8
        plain_alphabet = string.ascii_lowercase
        cipher_alphabet = "phqgiumeaylnofdxjkrcvstzwb"
        ciphertext = plaintext.translate(str.maketrans(plain_alphabet, cipher_alphabet))
        result = analyze_classical(ciphertext, "substitution")
        self.assertEqual(plaintext, result["candidates"][0]["plaintext"])
        self.assertGreater(result["candidates"][0]["quadgram_score"], 0)
        self.assertEqual("unverified", result["verification_status"])

    def test_custom_alphabet_transformations_validate_vantage_components(self):
        fixture = json.loads((FIXTURES / "vantage_signal" / "voice_inputs.json").read_text(encoding="utf-8"))
        voices = fixture["voices"]
        steps = [
            {"operation": "polybius6x6", "alphabet": ALPHABET36, "ignore_invalid": True},
            {"operation": "vigenere", "alphabet": ALPHABET36, "key": "orbit"},
            {"operation": "atbash", "alphabet": ALPHABET36},
            {"operation": "xor_hex", "key": 0x2A},
            {"operation": "null_every_n", "stride": 4, "start": 3},
            {"operation": "affine", "alphabet": ALPHABET36, "a": 5, "b": 8},
        ]
        fragments = [apply_classical_step(voice["ciphertext"], step) for voice, step in zip(voices, steps)]
        self.assertEqual(["988e", "76d7b", "ib69cc74d", "6d9", "6ijica", "fecfd"], [item.lower() for item in fragments])
        joined = "".join(fragments).lower()
        self.assertEqual("544a32937e725883092952efe86ba8b9", apply_classical_step(joined, {"operation": "caesar", "alphabet": ALPHABET36, "shift": 4}))


class EncodingAndReferenceTests(unittest.TestCase):
    def test_layered_hex_base64_transformation(self):
        original = b"layered encoding synthetic fixture"
        encoded = base64.b64encode(original).hex()
        result = explore_transformations(encoded, max_depth=3, max_nodes=32)
        self.assertTrue(any(item["path"] == ["hex", "base64"] and item["preview"] == original.decode() for item in result))
        pipeline = analyze_crypto_pipeline(encoded, max_depth=3, max_nodes=32)
        self.assertTrue(any(item["path"] == ["hex", "base64"] for item in pipeline["transformations"]))

    def test_binary_url_rot13_and_atbash_transforms_are_detected(self):
        binary = explore_transformations("0100100001101001", max_depth=1, max_nodes=16)
        self.assertTrue(any(item["path"] == ["binary"] and item["preview"] == "Hi" for item in binary))
        url = explore_transformations("hello%20world", max_depth=1, max_nodes=16)
        self.assertTrue(any(item["path"] == ["url_decode"] and item["preview"] == "hello world" for item in url))
        rot13 = explore_transformations("uryybjbeyq", max_depth=1, max_nodes=16)
        self.assertTrue(any(item["path"] == ["rot13"] and item["preview"] == "helloworld" for item in rot13))
        atbash = explore_transformations("svooldliow", max_depth=1, max_nodes=16)
        self.assertTrue(any(item["path"] == ["atbash"] and item["preview"] == "helloworld" for item in atbash))

    def test_snake_charmer_source_transcribed_inverse_chain(self):
        values = [int(item) for item in (FIXTURES / "snake_charmer" / "secret_values.txt").read_text().split(",")]
        result = search_reverse_add_xor(values, max_offset=32)
        self.assertTrue(result["success"])
        top = result["candidates"][0]
        self.assertTrue(top["flag_syntax_candidate"])
        self.assertEqual({"xor_key": 33, "subtract_amount": 3, "operation_order": ["xor", "subtract", "reverse"]}, top["parameters"])
        self.assertEqual("L3m0n{2242060639c0e971ff0ffe2ad1917ff5}", top["candidate_plaintext"])
        self.assertEqual("unverified", result["verification_status"])


class RsaAndOptionalZ3Tests(unittest.TestCase):
    def test_shared_prime_attack_decrypts_and_reencrypts(self):
        p, q1, q2, exponent, message = 101, 113, 127, 17, 42
        records = [{"n": p * q1, "e": exponent, "c": pow(message, exponent, p * q1)},
                   {"n": p * q2, "e": exponent, "c": pow(message, exponent, p * q2)}]
        result = analyze_rsa({"records": records})
        candidate = next(item for item in result["candidates"] if item["attack"] == "shared_prime")
        self.assertTrue(candidate["verified"])
        self.assertEqual(message, int(candidate["message_integer"]))
        self.assertTrue(all(pow(message, record["e"], record["n"]) == record["c"] for record in records))

    def test_rsa_exact_recoveries_are_reencryption_verified(self):
        message, exponent = 42, 3
        moduli = [307 * 311, 313 * 317, 331 * 337]
        records = [{"n": n, "e": exponent, "c": pow(message, exponent, n)} for n in moduli]
        broadcast = analyze_rsa({"records": records})
        recovered = next(item for item in broadcast["candidates"] if item["attack"] == "hastad_broadcast")
        self.assertTrue(recovered["verified"])
        self.assertEqual(message, int(recovered["message_integer"]))
        self.assertTrue(all(pow(message, exponent, n) == item["c"] for n, item in zip(moduli, records)))

        p, q, private = 1009, 1013, 5
        n = p * q
        phi = (p - 1) * (q - 1)
        public = pow(private, -1, phi)
        encrypted = pow(message, public, n)
        wiener = analyze_rsa({"n": n, "e": public, "c": encrypted})
        recovered = next(item for item in wiener["candidates"] if item["attack"] == "wiener")
        self.assertTrue(recovered["verified"])
        self.assertEqual(message, int(recovered["message_integer"]))
        self.assertEqual(encrypted, pow(int(recovered["message_integer"]), public, n))

    def test_low_public_exponent_exact_root_and_false_positive_rejection(self):
        n, exponent, message = 1009 * 1013, 3, 12
        ciphertext = message ** exponent
        self.assertLess(ciphertext, n)
        result = analyze_rsa({"n": n, "e": exponent, "c": ciphertext})
        candidate = next(item for item in result["candidates"] if item["attack"] == "low_exponent_exact_root")
        self.assertTrue(candidate["verified"])
        self.assertEqual(message, int(candidate["message_integer"]))
        self.assertEqual(ciphertext, pow(message, exponent, n))

        not_recovered = analyze_rsa({"n": n, "e": exponent, "c": ciphertext + 1})
        self.assertFalse(any(item["attack"] == "low_exponent_exact_root" for item in not_recovered["candidates"]))
        self.assertTrue(any("Small e is not by itself" in str(item["evidence"]) for item in not_recovered["findings"]))

    def test_z3_adapter_is_optional_and_structured(self):
        status = capability_status()
        self.assertIn(status["status"], {"available", "unsupported"})
        result = solve_xor_crib("0011", "41", offset=0)
        if not status["available"]:
            self.assertEqual("unsupported", result["status"])
        else:
            self.assertTrue(result["verified"])
            self.assertEqual(0x41, result["key"])


class RegistryTests(unittest.TestCase):
    def test_registered_crypto_operations_dispatch_to_implemented_engines(self):
        workspace = Path(__file__).parent
        required = {"crypto.pipeline", "crypto.classical", "crypto.classical.apply", "crypto.xor.repeating",
                    "crypto.transform_chain", "crypto.transform_search.reverse_add_xor", "crypto.rsa",
                    "crypto.z3.status", "crypto.z3.solve_xor_crib"}
        self.assertTrue(required <= ANALYSIS_OPERATIONS.keys())
        results = [
            run_analysis("crypto.pipeline", {"text": "48656c6c6f"}, workspace),
            run_analysis("crypto.classical", {"text": "wklv phvvdjh", "cipher": "caesar"}, workspace),
            run_analysis("crypto.classical.apply", {"text": "ABC", "cipher": "caesar", "options": {"shift": 1}}, workspace),
            run_analysis("crypto.xor.repeating", {"ciphertext_hex": (b"A longer synthetic ciphertext block." * 2).hex()}, workspace),
            run_analysis("crypto.transform_chain", {"text": "wklv", "steps": [{"operation": "caesar", "shift": 3}]}, workspace),
            run_analysis("crypto.transform_search.reverse_add_xor", {"values": [1, 2, 3]}, workspace),
            run_analysis("crypto.rsa", {"n": 91, "e": 7}, workspace),
            run_analysis("crypto.z3.status", {}, workspace),
            run_analysis("crypto.z3.solve_xor_crib", {"ciphertext_hex": "0011", "known_plaintext_hex": "41"}, workspace),
        ]
        self.assertEqual("analyzed", results[0]["status"])
        self.assertEqual("analyzed", results[1]["status"])
        self.assertEqual("ZAB", results[2]["candidates"][0]["candidate_plaintext"])
        self.assertEqual("analyzed", results[3]["status"])
        self.assertEqual("this", results[4]["candidates"][0]["candidate_plaintext"])
        self.assertEqual("invalid_arguments", results[5]["status"])
        self.assertEqual("analyzed", results[6]["status"])
        self.assertIn("crypto.pipeline", results[7]["operations"])
        self.assertIn(results[8]["status"], {"unsupported", "analyzed"})


if __name__ == "__main__":
    unittest.main()
