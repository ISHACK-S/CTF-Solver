import base64
import hashlib
import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ctf_solver.analysis.investigation import run_investigation
from ctf_solver.analysis.investigation import _bound_result
from ctf_solver.analysis.registry import run_analysis
from ctf_solver.analysis.reverse_engineering import (
    analyze_binary,
    analyze_disassembly_output,
    discover_artifacts,
)
from ctf_solver.intake import inspect_challenge_archive
from ctf_solver.registry import discover_engine


def _minimal_elf(extra=b""):
    data = bytearray(0x200 + len(extra))
    data[:16] = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    struct.pack_into(
        "<HHIQQQIHHHHHH", data, 16,
        2, 62, 1, 0x400000, 0, 0x100, 0, 64, 56, 0, 64, 2, 1,
    )
    section_names = b"\0.shstrtab\0"
    data[0x80:0x80 + len(section_names)] = section_names
    struct.pack_into("<IIQQQQIIQQ", data, 0x140, 1, 3, 0, 0, 0x80, len(section_names), 0, 0, 1, 0)
    data[0x200:] = extra
    return bytes(data)


def _minimal_pe(managed=False, dll=False):
    data = bytearray(0x400)
    pe_offset = 0x80
    optional = pe_offset + 24
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset:pe_offset + 4] = b"PE\0\0"
    characteristics = 0x0102 | (0x2000 if dll else 0)
    struct.pack_into("<HHIIIHH", data, pe_offset + 4, 0x14C, 1, 0, 0, 0, 0xE0, characteristics)
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<I", data, optional + 92, 16)
    if managed:
        struct.pack_into("<II", data, optional + 96 + 14 * 8, 0x1100, 72)
    section = optional + 0xE0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x100, 0x1000, 0x100, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    return bytes(data)


def _minimal_dex():
    data = bytearray(0x70)
    data[:8] = b"dex\n035\0"
    struct.pack_into("<III", data, 32, len(data), 0x70, 0x12345678)
    return bytes(data)


def _zip_bytes(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries:
            archive.writestr(name, payload)
    return output.getvalue()


class ReverseEngineeringDiscoveryTests(unittest.TestCase):
    def test_inventory_classifies_native_managed_mobile_and_container_formats(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "challenge.exe").write_bytes(_minimal_pe())
            (root / "challenge.pdb").write_bytes(b"synthetic symbols")
            (root / "managed.dll").write_bytes(_minimal_pe(managed=True, dll=True))
            (root / "native.elf").write_bytes(_minimal_elf(b"Correct password"))
            (root / "classes.dex").write_bytes(_minimal_dex())
            (root / "global-metadata.dat").write_bytes(bytes.fromhex("af1bb1fa6b000000") + b"metadata")
            (root / "app.apk").write_bytes(_zip_bytes([
                ("AndroidManifest.xml", b"\x03\x00\x08\x00"),
                ("classes.dex", _minimal_dex()),
                ("lib/arm64-v8a/libchallenge.so", _minimal_elf()),
                ("assets/settings.json", b'{"mode":"challenge"}'),
            ]))
            (root / "challenge.jar").write_bytes(_zip_bytes([
                ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
                ("sample/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34"),
            ]))

            result = discover_artifacts(root)

        self.assertTrue(result["success"], result)
        formats = {item["path"]: item["format"] for item in result["inventory"]}
        self.assertEqual("PE", formats["challenge.exe"])
        self.assertEqual("DOTNET", formats["managed.dll"])
        self.assertEqual("ELF", formats["native.elf"])
        self.assertEqual("DEX", formats["classes.dex"])
        self.assertEqual("APK", formats["app.apk"])
        self.assertEqual("JAR", formats["challenge.jar"])
        self.assertEqual("Unity IL2CPP global-metadata candidate", formats["global-metadata.dat"])
        self.assertTrue(any(row["relationship"] == "shared_basename" for row in result["relationships"]))
        apk = next(item for item in result["inventory"] if item["path"] == "app.apk")
        self.assertIn("lib/arm64-v8a/libchallenge.so",
                      [entry["path"] for entry in apk["container_entries"]])
        self.assertEqual("executable_or_bytecode", next(
            entry["kind"] for entry in apk["container_entries"]
            if entry["path"] == "lib/arm64-v8a/libchallenge.so"))

    def test_unknown_embedded_and_malformed_inputs_are_reported_without_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            embedded_offset = len(b"container-prefix")
            (root / "embedded.dat").write_bytes(b"container-prefix" + _minimal_pe() + b"trailer")
            (root / "broken.apk").write_bytes(b"PK\x03\x04not-a-zip")
            (root / "broken.dex").write_bytes(b"dex\n999\0" + bytes(120))
            result = discover_artifacts(root)
            embedded = next(item for item in result["inventory"] if item["path"] == "embedded.dat")
            malformed = next(item for item in result["inventory"] if item["path"] == "broken.apk")
            dex = analyze_binary(root / "broken.dex")

        self.assertTrue(result["success"], result)
        self.assertEqual(embedded_offset, embedded["embedded_artifacts"][0]["offset"])
        self.assertEqual("malformed_archive_candidate", malformed["format"])
        self.assertEqual("malformed_dex_candidate", dex["format"])
        self.assertFalse(any(finding["analysis_method"] == "decompilation" for finding in dex["findings"]))

    def test_nested_archive_files_and_container_relationships_are_discovered(self):
        nested = _zip_bytes([("nested/marker.elf", _minimal_elf())])
        outer = _zip_bytes([("payload.zip", nested), ("readme.txt", b"synthetic challenge")])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "outer.zip"
            archive.write_bytes(outer)
            extracted = root / "extracted"
            inspect_challenge_archive(archive, extracted)
            result = discover_artifacts(extracted)

        nested_path = "payload.zip.contents/nested/marker.elf"
        self.assertIn(nested_path, [item["path"] for item in result["inventory"]])
        self.assertTrue(any(item["relationship"] == "nested_container_path"
                            and item.get("target") == nested_path
                            for item in result["relationships"]))


class ReverseEngineeringInvestigationTests(unittest.TestCase):
    def _investigate_and_verify(self, root, filename, expected):
        digest = hashlib.sha256(expected.encode("ascii")).hexdigest()
        return run_analysis("analysis.investigate", {
            "engines": ["reverse_engineering"],
            "candidate_verifier_sha256": digest,
        }, root)

    def test_single_byte_xor_candidate_is_recovered_and_sha256_verified(self):
        flag = "CTF{single_byte_xor_recovered}"
        key = 0x37
        encrypted = bytes(value ^ key for value in flag.encode("ascii"))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "encoded.bin").write_bytes(b"\x91\x08" + encrypted + b"\x02\xff")
            result = self._investigate_and_verify(root, "encoded.bin", flag)

        candidate = next(item for item in result["candidate_flags"] if item["value"] == flag)
        self.assertEqual("challenge-verified", candidate["verification_status"])
        self.assertEqual("single_byte_xor", candidate["candidate_transformations"][0]["transformation"])
        self.assertTrue(any(item["status"] == "supported"
                            and item["statement"].startswith("single_byte_xor")
                            for item in result["hypothesis_updates"]))
        self.assertEqual("challenge-verified", result["verification_status"])
        self.assertTrue(any(step["operation"] == "reverse_engineering.file"
                            for step in result["operations_performed"]))

    def test_arithmetic_then_xor_chain_is_recovered_without_running_the_file(self):
        flag = "CTF{arithmetic_chain_recovered}"
        xor_key, add_key = 0x37, 0x12
        encrypted = bytes(((value ^ xor_key) + add_key) & 0xFF for value in flag.encode("ascii"))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "arithmetic_crackme.bin").write_bytes(encrypted)
            result = self._investigate_and_verify(root, "arithmetic_crackme.bin", flag)

        candidate = next(item for item in result["candidate_flags"] if item["value"] == flag)
        self.assertEqual("challenge-verified", candidate["verification_status"])
        self.assertTrue(any(item["transformation"] == "byte_addition_then_single_byte_xor"
                            for item in candidate["candidate_transformations"]))
        self.assertTrue(any(item["status"] == "supported"
                            and "byte_addition_then_single_byte_xor" in item["statement"]
                            for item in result["hypothesis_updates"]))

    def test_output_budget_preserves_candidate_matching_the_challenge_verifier(self):
        expected = "flag{late_candidate}"
        candidates = [{"value": f"flag{{candidate_{index}}}"} for index in range(40)]
        candidates.append({"value": expected})
        result = _bound_result({
            "success": True,
            "status": "analyzed",
            "candidate_flags": candidates,
            "findings": [],
            "diagnostic": "x" * 4096,
        }, 2048, hashlib.sha256(expected.encode("ascii")).hexdigest())

        self.assertTrue(any(item["value"] == expected for item in result["candidate_flags"]))

    def test_planner_adapts_to_validation_strings_before_disassembly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            filename = "sample.elf"
            (root / filename).write_bytes(_minimal_elf(b"Correct password. Incorrect password."))
            calls = []

            def execute(operation, parameters):
                calls.append(operation)
                if operation == "reverse_engineering.file":
                    return analyze_binary(root / filename, filename)
                if operation == "reverse_engineering.disassemble":
                    return {"success": True, "status": "analyzed", "findings": [{
                        "description": "static disassembly fixture",
                        "analysis_method": "synthetic_disassembly",
                        "source_file": filename, "evidence": {"mnemonics": ["cmp", "xor"]},
                    }]}
                self.fail(f"unexpected operation: {operation}")

            result = run_investigation(
                root, {"engines": ["reverse_engineering"]}, execute,
                available=lambda operation: operation == "reverse_engineering.disassemble",
            )

        self.assertEqual(["reverse_engineering.file", "reverse_engineering.disassemble"], calls)
        self.assertEqual("reverse_engineering", result["operations_performed"][1]["handoff_from"])
        self.assertTrue(result["operations_performed"][1]["requires_operation_id"])

    def test_disassembly_interpretation_reports_heuristics_not_decompilation(self):
        text = (
            "00000000 <check_password>:\n"
            "   0: 83 f0 55              xor    $0x55,%eax\n"
            "   3: 83 c0 12              add    $0x12,%eax\n"
            "   6: 83 f8 41              cmp    $0x41,%eax\n"
            "   9: e8 00 00 00 00        call   0 <check_password>\n"
        )
        result = analyze_disassembly_output(text, "fixture.elf")
        evidence = result["findings"][0]["evidence"]
        self.assertEqual(["check_password"], evidence["validation_function_candidates"])
        self.assertIn("xor", evidence["recognized_transformation_families"])
        self.assertIn("add", evidence["recognized_transformation_families"])
        self.assertFalse(evidence["complete_call_graph"])
        self.assertTrue(result["capabilities"]["function_discovery"])

    def test_reverse_engineering_evidence_hands_encoded_data_to_crypto(self):
        encoded = base64.b64encode(b"synthetic reverse engineering to crypto evidence").decode("ascii")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "packed.bin").write_text(encoded, encoding="ascii")
            crypto_inputs = []

            def execute(operation, parameters):
                if operation == "crypto.plan":
                    return {"success": True, "status": "analyzed", "recommendations": [], "findings": []}
                if operation == "reverse_engineering.file":
                    return analyze_binary(root / "packed.bin", "packed.bin")
                if operation == "crypto.text":
                    crypto_inputs.append(parameters["text"])
                    return {"success": True, "status": "analyzed", "findings": []}
                self.fail(f"unexpected operation: {operation}")

            result = run_investigation(
                root, {"engines": ["crypto", "reverse_engineering"]}, execute,
                available=lambda operation: operation != "reverse_engineering.disassemble",
            )

        self.assertIn(encoded, crypto_inputs)
        self.assertTrue(any(item["handoff_from"] == "reverse_engineering"
                            for item in result["cross_engine_handoffs"]))

    def test_missing_native_tools_are_reported_as_unsupported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sample.elf").write_bytes(_minimal_elf())
            engine = discover_engine()
            for name in ("readelf", "strings"):
                capability = engine.capabilities[name]
                engine.capabilities[name] = type(capability)(
                    capability.name, None, False, capability.operations, "synthetic missing tool")
            with patch("ctf_solver.registry.discover_engine", return_value=engine):
                result = run_analysis("reverse_engineering.native_tools",
                                      {"filename": "sample.elf"}, root)

        self.assertFalse(result["success"])
        self.assertEqual("unsupported", result["status"])
        self.assertEqual(["unsupported", "unsupported"],
                         [item["status"] for item in result["operations_attempted"]])

    @unittest.skipUnless(__import__("os").name == "nt", "Bash static workflow requires Windows Job Objects")
    def test_fixed_bash_static_workflow_uses_discovered_tools_and_supervisor(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            filename = "fixture.elf"
            marker = "SYNTHETIC_BASH_STATIC_RECON_MARKER"
            path = root / filename
            path.write_bytes(_minimal_elf(marker.encode("ascii")))
            engine = discover_engine()
            if not engine.capabilities["bash"].supported:
                self.skipTest("Git Bash/MSYS2 Bash is unavailable")
            if not all(engine.capabilities[name].supported for name in ("readelf", "strings")):
                self.skipTest("GNU readelf or strings is unavailable")
            result = engine.run("bash.static_recon", {"path": str(path)}, workspace_root=root)

        self.assertTrue(result["success"], result)
        self.assertIn("[readelf]", result["stdout"])
        self.assertIn("[strings]", result["stdout"])
        self.assertIn(marker, result["stdout"])
        self.assertTrue(result["resource_limits_enforced"])


if __name__ == "__main__":
    unittest.main()
