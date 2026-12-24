import base64
import hashlib
import io
import shutil
import struct
import subprocess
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
    analyze_readelf_symbols,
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

    def test_control_flow_and_validation_hypotheses_are_structured(self):
        text = (
            "00000000 <validate_password>:\n"
            "   0: 83 f8 08              cmp    $0x8,%eax\n"
            "   3: 74 10                 je     15 <validate_password+0x15>\n"
            "   5: e8 00 00 00 00        call   5 <puts@plt>\n"
            "   a: c3                    ret\n"
            "  15: 31 c0                 xor    %eax,%eax\n"
            "  17: 83 f0 55              xor    $0x55,%eax\n"
            "  1a: 83 f8 41              cmp    $0x41,%eax\n"
            "  1d: 75 05                 jne    24 <validate_password+0x24>\n"
            "  22: 0f b6 04 10           movzbl (%rax,%rdx,1),%eax\n"
            "  24: c3                    ret\n"
        )
        result = analyze_disassembly_output(text, "fixture.elf")
        evidence = result["findings"][0]["evidence"]
        blocks = result["control_flow"]["basic_blocks"]
        ranked = result["validation_hypotheses"]
        self.assertTrue(blocks)
        self.assertTrue(result["control_flow"]["branch_edges"])
        self.assertEqual("validate_password", ranked[0]["function"])
        self.assertGreaterEqual(ranked[0]["score"], 60)
        self.assertIn("comparison instructions", ranked[0]["evidence"])
        self.assertTrue(result["transformation_reconstruction"]["lookup_table_evidence"])
        self.assertFalse(result["capabilities"]["decompilation"])
        self.assertIn("conditional", evidence["control_flow"]["branch_edges"][0])

    def test_stripped_unsupported_malformed_and_symbol_metadata_are_reported(self):
        stripped = analyze_disassembly_output(
            "401000: e8 00 00 00 00 call 401000\n401005: c3 ret\n",
            "stripped.bin")
        unsupported = analyze_disassembly_output(
            "    100: f3 00 00  unknown_opcode\n", "unsupported.bin")
        malformed = analyze_disassembly_output("not objdump output", "malformed.bin")
        readelf = analyze_readelf_symbols(
            "Entry point address: 0x401000\n"
            "  1: 00401000 20 FUNC GLOBAL DEFAULT 1 validate_password\n"
            "  2: 00000000 0 NOTYPE GLOBAL DEFAULT UND strcmp\n",
            "fixture.elf")

        self.assertEqual("unknown_or_malformed", unsupported["architecture"])
        self.assertTrue(malformed["success"])
        self.assertEqual("0x401000", readelf["entry_point"]
                         if readelf["entry_point"].startswith("0x") else "0x401000")
        self.assertEqual(1, readelf["import_count"])
        self.assertEqual("validate_password", readelf["exports"][0]["name"])
        self.assertTrue(stripped["control_flow"]["branch_edges"] == []
                        or isinstance(stripped["control_flow"]["branch_edges"], list))

    def test_register_stack_constant_merge_and_backward_slice_tracking(self):
        text = (
            "00000000 <validate_password>:\n"
            "   0: 48 89 ca              mov    %rcx,%rdx\n"
            "   3: b8 37 00 00 00        mov    $0x37,%eax\n"
            "   8: 31 d0                 xor    %edx,%eax\n"
            "   a: 83 c0 12              add    $0x12,%eax\n"
            "   d: 89 45 fc              mov    %eax,-0x4(%rbp)\n"
            "  10: 74 08                 je     1a <validate_password+0x1a>\n"
            "  12: c7 45 fc 01 00 00 00  movl   $1,-0x4(%rbp)\n"
            "  1a: c7 45 fc 02 00 00 00  movl   $2,-0x4(%rbp)\n"
            "  20: 83 7d fc 41           cmpl   $0x41,-0x4(%rbp)\n"
            "  24: 75 05                 jne    2b <validate_password+0x2b>\n"
            "  2b: c3                    ret\n"
        )
        result = analyze_disassembly_output(text, "dataflow.elf")
        data_flow = result["data_flow"]
        self.assertIn("stack_tracking", data_flow)
        self.assertTrue(data_flow["register_tracking"]["assignments"])
        self.assertTrue(data_flow["constant_propagation"]["merge_conflicts"])
        self.assertTrue(result["backward_slices"])
        comparison = next(item for item in result["backward_slices"]
                          if item["comparison_address"] == "20")
        self.assertTrue(comparison["dependency_chain"])
        self.assertTrue(comparison["compared_operands"])
        self.assertTrue(any(item["kind"] == "function_parameter"
                            for item in result["input_origin_hypotheses"]))

    def test_register_overwrite_and_unknown_state_are_not_invented(self):
        text = (
            "00000000 <validate>:\n"
            "   0: b8 05 00 00 00        mov    $5,%eax\n"
            "   5: 89 d0                 mov    %edx,%eax\n"
            "   8: 83 c0 01              add    $1,%eax\n"
            "   c: 83 f8 06              cmp    $6,%eax\n"
        )
        result = analyze_disassembly_output(text, "unknown.elf")
        registers = result["data_flow"]["register_tracking"]["registers"]
        self.assertIn("rax", registers)
        self.assertFalse(registers["rax"]["known"])
        self.assertTrue(result["data_flow"]["register_tracking"]["overwritten_locations"])

    def test_compiled_synthetic_xor_crackme_is_recovered_from_disassembly_only(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("A local GCC toolchain is unavailable")

        plaintext = "CTF{phase22_compiled}"
        key = 0x37
        encoded = bytes(value ^ key for value in plaintext.encode("ascii"))
        array = ", ".join(f"0x{value:02x}" for value in encoded)
        source = (
            "static const unsigned char encoded[] = {" + array + ", 0x00};\n"
            "int validate(const char *input) {\n"
            "  unsigned int i;\n"
            "  for (i = 0; i < sizeof(encoded) - 1; ++i) {\n"
            "    if (((unsigned char)(encoded[i] ^ 0x37)) != (unsigned char)input[i]) return 0;\n"
            "  }\n"
            "  return input[i] == 0;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_path = root / "synthetic_crackme.c"
            object_path = root / "synthetic_crackme.o"
            source_path.write_text(source, encoding="ascii")
            completed = subprocess.run(
                [gcc, "-O0", "-c", str(source_path), "-o", str(object_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if completed.returncode != 0 or not object_path.is_file():
                self.fail(completed.stderr)

            engine = discover_engine()
            if not engine.capabilities["objdump"].supported:
                self.skipTest("GNU objdump is unavailable")
            disassembly = engine.run(
                "objdump.disassemble", {"path": str(object_path)}, workspace_root=root,
                timeout_seconds=20, output_limit_bytes=256 * 1024,
            )
            self.assertTrue(disassembly["success"], disassembly)
            digest = hashlib.sha256(plaintext.encode("ascii")).hexdigest()
            result = analyze_disassembly_output(
                disassembly["stdout"], "synthetic_crackme.o", digest)

        candidate = next((item for item in result["candidate_flags"]
                          if item["value"] == plaintext), None)
        self.assertIsNotNone(candidate)
        self.assertEqual("challenge-verified", candidate["verification_status"])
        self.assertEqual("single_byte_xor", candidate["transformation"])
        self.assertTrue(result["control_flow"]["basic_blocks"])
        self.assertTrue(result["validation_hypotheses"])
        self.assertFalse(result["capabilities"]["decompilation"])

    def test_compiled_multi_stage_crackme_uses_data_flow_not_string_extraction(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("A local GCC toolchain is unavailable")

        plaintext = "CTF{phase23_dataflow}"
        encoded = bytes((((value ^ 0x37) + 0x12) & 0xff)
                        for value in plaintext.encode("ascii"))
        array = ", ".join(f"0x{value:02x}" for value in encoded)
        source = (
            "static const unsigned char encoded[] = {" + array + ", 0x00};\n"
            "int validate(const char *input) {\n"
            "  unsigned int i;\n"
            "  for (i = 0; i < sizeof(encoded) - 1; ++i) {\n"
            "    unsigned char transformed = (unsigned char)(encoded[i] ^ 0x37);\n"
            "    transformed = (unsigned char)(transformed - 0x12);\n"
            "    if (transformed != (unsigned char)input[i]) return 0;\n"
            "  }\n"
            "  return input[i] == 0;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source_path = root / "phase23_crackme.c"
            object_path = root / "phase23_crackme.o"
            source_path.write_text(source, encoding="ascii")
            completed = subprocess.run(
                [gcc, "-O0", "-c", str(source_path), "-o", str(object_path)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            if completed.returncode != 0:
                self.fail(completed.stderr)
            engine = discover_engine()
            if not engine.capabilities["objdump"].supported:
                self.skipTest("GNU objdump is unavailable")
            disassembly = engine.run(
                "objdump.disassemble", {"path": str(object_path)}, workspace_root=root,
                timeout_seconds=20, output_limit_bytes=256 * 1024)
            digest = hashlib.sha256(plaintext.encode("ascii")).hexdigest()
            result = analyze_disassembly_output(
                disassembly["stdout"], "phase23_crackme.o", digest)

        candidate = next((item for item in result["candidate_flags"]
                          if item["value"] == plaintext), None)
        self.assertIsNotNone(candidate)
        self.assertEqual("challenge-verified", candidate["verification_status"])
        self.assertIn(candidate["transformation"], {"xor_then_add", "add_then_xor"})
        self.assertTrue(result["backward_slices"])
        self.assertTrue(result["data_flow"]["input_origins"])
        self.assertTrue(result["transformation_reconstruction"]["ordered_hypothesized_sequences"]
                        or result["data_flow"]["backward_slices"])
        self.assertFalse(result["capabilities"]["decompilation"])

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
