import asyncio
import base64
import io
import json
import hashlib
import os
import tempfile
import threading
import unittest
import zipfile
import struct
import zlib
from pathlib import Path
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from mcp.shared.memory import create_connected_server_and_client_session

from ctf_solver.sessions import SessionStore
from ctf_solver.service import ExecutionRequestHandler
from my_server.mcp_server import KaliToolsClient, setup_mcp_server


class McpRuntimeIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_localappdata = os.environ.get("LOCALAPPDATA")
        os.environ["LOCALAPPDATA"] = self.temp.name
        ExecutionRequestHandler.sessions = SessionStore(root=os.path.join(self.temp.name, "sessions"))
        from ctf_solver.credentials import load_or_create_token
        ExecutionRequestHandler.token = load_or_create_token(os.path.join(self.temp.name, "CTF-Solver", "service.token"))
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), ExecutionRequestHandler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.mcp_server = setup_mcp_server(KaliToolsClient(f"http://127.0.0.1:{self.http.server_port}"))

    async def asyncTearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=2)
        if self.old_localappdata is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = self.old_localappdata
        self.temp.cleanup()

    async def test_mcp_discovery_and_synthetic_archive_workflow(self):
        async with create_connected_server_and_client_session(self.mcp_server) as client:
            await client.initialize()
            tools = await client.list_tools()
            names = {item.name for item in tools.tools}
            self.assertIn("create_analysis_session", names)
            self.assertIn("intake_challenge_archive", names)
            self.assertIn("list_session_files", names)
            self.assertIn("delete_analysis_session", names)
            self.assertIn("analyze_crypto_challenge", names)
            self.assertIn("identify_and_verify_hash", names)
            self.assertIn("analyze_repeating_key_xor", names)
            self.assertIn("apply_crypto_transform_chain", names)
            self.assertIn("solve_crypto_xor_crib", names)
            self.assertIn("analyze_ctf_challenge", names)
            self.assertIn("run_ctf_investigation", names)
            self.assertIn("cancel_ctf_investigation", names)
            self.assertIn("analyze_reverse_engineering_artifact", names)
            self.assertIn("analyze_pwn_artifact", names)
            self.assertIn("analyze_web_artifact", names)
            self.assertIn("analyze_misc_artifact", names)
            self.assertIn("compare_usb_hid_captures", names)
            self.assertIn("disassemble_ctf_artifact", names)
            self.assertIn("analyze_binary_with_native_tools", names)

            created = await client.call_tool("create_analysis_session", {"user_id": "untrusted-label"})
            created_data = _tool_json(created)
            if "session_id" not in created_data:
                raise AssertionError(f"create tool returned {created_data!r}; client direct result is {KaliToolsClient(f'http://127.0.0.1:{self.http.server_port}').safe_post('api/session/create', {})!r}")
            self.assertIn("session_id", created_data, created_data)
            created_data["success"] = True
            session_id = created_data["session_id"]
            hash_digest = hashlib.sha256(b"synthetic MCP hash candidate").hexdigest()
            hash_result = _tool_json(await client.call_tool("identify_and_verify_hash", {
                "session_id": session_id, "digest": hash_digest, "candidate": "synthetic MCP hash candidate"
            }))
            self.assertIn("sha256", {row["algorithm"] for row in hash_result["evidence"]["algorithm_matches"]})
            listed_sessions = _tool_json(await client.call_tool("list_analysis_sessions", {}))
            self.assertIn(session_id, {item["session_id"] for item in listed_sessions["sessions"]})

            image = _png_with_metadata("Synthetic metadata fixture")
            nested_buffer = io.BytesIO()
            with zipfile.ZipFile(nested_buffer, "w") as nested:
                nested.writestr("nested.txt", "nested fixture")
            archive_buffer = io.BytesIO()
            with zipfile.ZipFile(archive_buffer, "w") as archive:
                archive.writestr("message.txt", "Encoded message: SGVsbG8gQ1RG\nCrypto puzzle")
                archive.writestr("sample.png", image)
                archive.writestr("nested.zip", nested_buffer.getvalue())
                archive.writestr("sample.bin", b"\x7fELF" + b"\x00" * 32)
                archive.writestr("player.pcapng", _pcapng_with_hid(0x53))
                archive.writestr("reference.pcapng", _pcapng_with_hid(0x07))
                archive.writestr("sample.exe", _synthetic_pe())
                encoded_clue = base64.b64encode(b"harmless synthetic encoded clue").decode("ascii")
                archive.writestr("index.html", f'<html><a href="{encoded_clue}">offline clue</a></html>')

            intake = await client.call_tool("intake_challenge_archive", {
                "session_id": session_id,
                "filename": "synthetic_ctf.zip",
                "content_base64": base64.b64encode(archive_buffer.getvalue()).decode("ascii"),
            })
            intake_data = _tool_json(intake)
            self.assertTrue(intake_data["success"], intake_data)
            report = intake_data["report"]
            self.assertEqual(9, report["file_count"])
            self.assertIn("Crypto", report["classification"])
            self.assertTrue(any(item["type"] == "PNG image" for item in report["files"]))
            self.assertTrue(all(len(item["sha256"]) == 64 for item in report["files"]))

            native_result = _tool_json(await client.call_tool("analyze_binary_with_native_tools", {
                "session_id": session_id, "filename": "synthetic_ctf_extracted/sample.exe"
            }))
            self.assertIn(native_result["status"], {"analyzed", "unsupported"}, native_result)
            if native_result["status"] == "analyzed":
                self.assertTrue(native_result["operations_attempted"])

            listing = await client.call_tool("list_session_files", {"session_id": session_id})
            listing_data = _tool_json(listing)
            self.assertTrue(listing_data["success"])
            filenames = {item["filename"] for item in listing_data["artifacts"]}
            self.assertIn("synthetic_ctf.zip", filenames)
            self.assertIn("synthetic_ctf_recon.json", filenames)

            fetched = await client.call_tool("download_session_artifact", {"session_id": session_id, "filename": "synthetic_ctf_recon.json"})
            fetched_data = _tool_json(fetched)
            stored_report = json.loads(base64.b64decode(fetched_data["content"]))
            self.assertEqual(report["archive_sha256"], stored_report["archive_sha256"])

            investigation = _tool_json(await client.call_tool("run_ctf_investigation", {
                "session_id": session_id,
                "engines": ["web", "crypto"],
                "investigation_id": "b43f3b28-3817-4d3d-9f85-2b9b4a4454c7",
                "budgets": {"max_iterations": 8, "max_execution_seconds": 30},
            }))
            self.assertTrue(investigation["success"], investigation)
            self.assertTrue(investigation["investigation_id"])
            self.assertTrue(any(step["operation"] == "web.file" for step in investigation["operations_performed"]))
            self.assertTrue(any(step["operation"] == "crypto.text" and step.get("handoff_from") == "web" for step in investigation["operations_performed"]))
            self.assertEqual("unverified", investigation["verification_status"])
            self.assertTrue((ExecutionRequestHandler.sessions.workspace_for(session_id, "local") / investigation["report_reference"]).is_file())
            report_tool = _tool_json(await client.call_tool("download_session_artifact", {"session_id": session_id, "filename": investigation["report_reference"]}))
            self.assertTrue(report_tool["success"])
            persisted_investigation = _tool_json(await client.call_tool("get_challenge_context", {"session_id": session_id}))
            self.assertTrue(persisted_investigation["challenge_context"]["investigations"])
            cancel_late = _tool_json(await client.call_tool("cancel_ctf_investigation", {
                "session_id": session_id, "investigation_id": investigation["investigation_id"],
            }))
            self.assertEqual("not_running", cancel_late["status"])

            crypto = _tool_json(await client.call_tool("analyze_crypto_text", {"session_id": session_id, "text": "SGVsbG8gQ1RG", "source_file": "message.txt"}))
            self.assertTrue(crypto["success"])
            self.assertTrue(any(item["analysis_method"] == "base64_decode" for item in crypto["findings"]))
            automatic = _tool_json(await client.call_tool("analyze_crypto_challenge", {"session_id": session_id, "text": "48656c6c6f2043544621", "source_file": "encoded.txt", "max_depth": 3, "max_nodes": 32}))
            self.assertTrue(any(item["path"] == ["hex"] for item in automatic["transformations"]))
            xor_hero_input = (Path(__file__).parent / "fixtures" / "xor_hero" / "ciphertext.hex").read_text(encoding="ascii").strip()
            xor_hero = _tool_json(await client.call_tool("analyze_crypto_challenge", {"session_id": session_id, "text": xor_hero_input, "source_file": "xor_hero/ciphertext.hex", "max_depth": 3, "max_nodes": 32}))
            self.assertTrue(xor_hero["candidate_flags"])
            self.assertTrue(all(not item["verified"] for item in xor_hero["candidate_flags"]))
            classical = _tool_json(await client.call_tool("analyze_classical_cipher", {"session_id": session_id, "text": "wklv lv d vhfuhw phvvdjh", "cipher": "caesar"}))
            self.assertEqual("this is a secret message", classical["candidates"][0]["plaintext"])
            capabilities = _tool_json(await client.call_tool("get_crypto_capabilities", {"session_id": session_id}))
            self.assertIn(capabilities["status"], {"available", "unsupported"})
            forensic = _tool_json(await client.call_tool("analyze_forensic_artifact", {"session_id": session_id, "filename": "synthetic_ctf_extracted/sample.png"}))
            self.assertTrue(forensic["success"], forensic)
            self.assertTrue(any(row["operation"] == "exiftool.inspect" and row["status"] in {"unsupported", "completed"} for row in forensic["operations_attempted"]))
            pcap_forensic = _tool_json(await client.call_tool("analyze_forensic_artifact", {"session_id": session_id, "filename": "synthetic_ctf_extracted/player.pcapng"}))
            self.assertTrue(pcap_forensic["success"], pcap_forensic)
            self.assertTrue(any(row["operation"] == "tshark.capture.fields" and row["status"] in {"unsupported", "completed"} for row in pcap_forensic["operations_attempted"]))
            archive_forensic = _tool_json(await client.call_tool("analyze_forensic_artifact", {"session_id": session_id, "filename": "synthetic_ctf.zip", "verify_archive": True}))
            self.assertTrue(archive_forensic["success"], archive_forensic)
            self.assertTrue(any(row["operation"] == "7zip.list" and row["status"] in {"unsupported", "completed"} for row in archive_forensic["operations_attempted"]))
            hid_diff = _tool_json(await client.call_tool("compare_usb_hid_captures", {"session_id":session_id,"player_filename":"synthetic_ctf_extracted/player.pcapng","reference_filename":"synthetic_ctf_extracted/reference.pcapng"}))
            hid_finding = next(f for f in hid_diff["findings"] if f["analysis_method"]=="usb_hid_differential_comparison")
            self.assertEqual("L",hid_finding["evidence"]["candidate_text"])
            self.assertEqual("unverified",hid_diff["verification_status"])
            disassembly = _tool_json(await client.call_tool("disassemble_ctf_artifact", {"session_id":session_id,"filename":"synthetic_ctf_extracted/sample.exe"}))
            self.assertTrue(disassembly["success"],disassembly)
            context = _tool_json(await client.call_tool("get_challenge_context", {"session_id": session_id}))
            saved_context = context["challenge_context"]
            self.assertTrue(saved_context["findings"])
            self.assertEqual("unverified", saved_context["verification_status"])

            multi = _tool_json(await client.call_tool("analyze_ctf_challenge", {"session_id": session_id, "engines": ["forensics", "reverse_engineering", "misc"]}))
            self.assertTrue(multi["success"], multi)
            self.assertIn("forensics", multi["engine_results"])
            self.assertIn("reverse_engineering", multi["engine_results"])
            self.assertTrue(all("engine" in f for f in multi["findings"]))
            updated_context = _tool_json(await client.call_tool("get_challenge_context", {"session_id": session_id}))["challenge_context"]
            self.assertTrue(updated_context["analysis_history"])
            self.assertTrue(updated_context["hypotheses"])
            self.assertTrue(all(f["challenge_id"] == updated_context["challenge_id"] for f in multi["findings"]))

            missing = _tool_json(await client.call_tool("download_session_artifact", {"session_id": "00000000-0000-0000-0000-000000000001", "filename": "missing.bin"}))
            self.assertEqual("missing_session", missing["status"])

            removed = await client.call_tool("delete_analysis_session", {"session_id": session_id})
            self.assertTrue(_tool_json(removed)["success"])


def _tool_json(result):
    if result.structuredContent:
        value = result.structuredContent
        return value.get("result", value) if isinstance(value, dict) else value
    if result.content and getattr(result.content[0], "text", None):
        try:
            return json.loads(result.content[0].text)
        except json.JSONDecodeError as error:
            raise AssertionError(f"MCP tool returned non-JSON text: {result.content[0].text!r}") from error
    raise AssertionError(f"MCP tool returned no structured content: {result!r}")


def _png_with_metadata(text):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    header = struct.pack(">2I5B", 1, 1, 8, 2, 0, 0, 0)
    pixels = zlib.compress(b"\x00\x20\x40\x60")
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"tEXt", b"Comment\x00" + text.encode()) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


def _pcapng_with_hid(key):
    packet=bytearray(36);struct.pack_into("<H",packet,0,28);struct.pack_into("<H",packet,14,9);packet[16]=1;struct.pack_into("<H",packet,19,3);packet[21]=0x81;packet[30]=key
    def block(kind,body):
        length=12+len(body);padding=b"\0"*((-length)%4);length+=len(padding)
        return struct.pack("<II",kind,length)+body+padding+struct.pack("<I",length)
    return block(0x0A0D0D0A,bytes.fromhex("4d3c2b1a01000000ffffffffffffffff"))+block(1,struct.pack("<HHI",249,0,65535))+block(6,struct.pack("<IIIII",0,0,0,len(packet),len(packet))+packet)


def _synthetic_pe():
    data=bytearray(0x200);data[:2]=b"MZ";struct.pack_into("<I",data,0x3c,0x80);data[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",data,0x84,0x8664,0,0,0,0,0xe0,0x202);struct.pack_into("<H",data,0x98,0x20b)
    return bytes(data)


if __name__ == "__main__":
    unittest.main()
