import asyncio
import base64
import io
import json
import hashlib
import re
import os
import tempfile
import threading
import unittest
import zipfile
import struct
import zlib
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
            self.assertIn("discover_reverse_engineering_artifacts", names)
            self.assertIn("run_bash_static_recon", names)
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
                archive.writestr("sample.elf", _synthetic_elf(b"SYNTHETIC_MCP_BASH_RECON"))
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
            self.assertEqual(10, report["file_count"])
            self.assertIn("Crypto", report["classification"])
            self.assertTrue(any(item["type"] == "PNG image" for item in report["files"]))
            self.assertTrue(all(len(item["sha256"]) == 64 for item in report["files"]))

            native_result = _tool_json(await client.call_tool("analyze_binary_with_native_tools", {
                "session_id": session_id, "filename": "synthetic_ctf_extracted/sample.exe"
            }))
            self.assertIn(native_result["status"], {"analyzed", "unsupported"}, native_result)
            if native_result["status"] == "analyzed":
                self.assertTrue(native_result["operations_attempted"])

            inventory = _tool_json(await client.call_tool(
                "discover_reverse_engineering_artifacts", {"session_id": session_id}))
            self.assertTrue(inventory["success"], inventory)
            self.assertTrue(any(item["path"] == "synthetic_ctf_extracted/sample.elf"
                                and item["format"] == "ELF" for item in inventory["inventory"]))
            bash_result = _tool_json(await client.call_tool("run_bash_static_recon", {
                "session_id": session_id, "filename": "synthetic_ctf_extracted/sample.elf"
            }))
            self.assertIn(bash_result["status"], {"analyzed", "unsupported"}, bash_result)
            if bash_result["status"] == "analyzed":
                self.assertTrue(any("SYNTHETIC_MCP_BASH_RECON" in str(item.get("evidence", {}))
                                    for item in bash_result["findings"]))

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
            self.assertIn("function_inventory", disassembly)
            self.assertIn("control_flow", disassembly)
            self.assertIn("validation_hypotheses", disassembly)
            self.assertIn("transformation_reconstruction", disassembly)
            self.assertIn("data_flow", disassembly)
            self.assertIn("backward_slices", disassembly)
            self.assertIn("constant_propagation", disassembly)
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

    async def test_autonomous_web_investigation_solves_two_different_challenges(self):
        fixtures = [
            {"flag": "flag{planner_js_route_case}", "page": b'<html><title>Research portal</title><body><h1>Research portal</h1><script>fetch("/records/7").then(r=>r.json()).then(x=>document.body.dataset.loaded=x.secret)</script><form action="/evaluate" method="get"><label>Submit answer<input name="answer"></label><button>Check</button></form></body></html>',
             "record_path": "/records/7"},
            {"flag": "flag{planner_discovered_link_case}", "page": b'<html><title>Status board</title><body><h1>Status board</h1><a href="/public/diagnostic.json?view=guest">Public diagnostic report</a><form action="/judge" method="get"><label>Candidate token<input name="token"></label><button>Validate</button></form></body></html>',
             "record_path": "/public/diagnostic.json?view=guest"},
        ]
        for fixture in fixtures:
            class Challenge(BaseHTTPRequestHandler):
                def do_GET(self):
                    from urllib.parse import urlsplit, parse_qs
                    route = urlsplit(self.path)
                    if route.path == "/":
                        body = fixture["page"]
                        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                    elif route.path == urlsplit(fixture["record_path"]).path:
                        payload = ({"id": 7, "owner": "another-player", "secret": fixture["flag"]}
                                   if fixture["record_path"].startswith("/records/") else
                                   {"report": "public diagnostics", "value": fixture["flag"], "account": "guest"})
                        body = json.dumps(payload).encode()
                        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                    elif route.path in {"/evaluate", "/judge"}:
                        candidate = parse_qs(route.query).get("answer", parse_qs(route.query).get("token", [""]))[0]
                        body = json.dumps({"accepted": candidate == fixture["flag"]}).encode()
                        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                    else:
                        self.send_error(404)
                def log_message(self, *_args): pass

            target = ThreadingHTTPServer(("127.0.0.1", 0), Challenge)
            thread = threading.Thread(target=target.serve_forever, daemon=True); thread.start()
            try:
                async with create_connected_server_and_client_session(self.mcp_server) as client:
                    await client.initialize()
                    session_id = _tool_json(await client.call_tool("create_analysis_session", {}))["session_id"]
                    port = target.server_port
                    auth = _tool_json(await client.call_tool("authorize_ctf_target", {
                        "session_id": session_id, "hosts": ["127.0.0.1"], "ports": [port],
                        "protocols": ["http"], "browser": True, "http": True,
                        "active_testing": True, "allow_local_targets": True,
                    }))
                    self.assertTrue(auth["success"], auth)
                    result = _tool_json(await client.call_tool("run_ctf_investigation", {
                        "session_id": session_id, "target_url": f"http://127.0.0.1:{port}/",
                        "engines": ["web"],
                        "budgets": {"max_browser_actions": 12, "max_http_requests": 4,
                                    "max_response_body_bytes": 16384, "max_web_seconds": 30},
                    }))
                    self.assertTrue(result["success"], result)
                    self.assertEqual("independently_verified", result["verification_status"], result)
                    self.assertTrue(any(step["operation"] == "browser.navigate" for step in result["operations_performed"]))
                    web = result["web_investigation"]
                    self.assertEqual(fixture["flag"], web["candidate_flags"][0]["candidate"])
                    self.assertTrue(any(f["analysis_method"] == "challenge_verifier_reproduction" for f in result["findings"]))
                    self.assertTrue(any(fixture["record_path"].split("?")[0] in endpoint["url"] for endpoint in web["discovered_endpoints"]))
                    self.assertTrue(web["request_response_evidence"])
                    if fixture["record_path"].startswith("/records/"):
                        self.assertFalse(web["request_response_evidence"][0]["obtained_separately"])
                        self.assertTrue(web["browser_evidence"]["browser_response_body_evidence"])
                        captured_body = web["browser_evidence"]["browser_response_body_evidence"][0]
                        self.assertEqual("captured", captured_body["status"])
                        self.assertTrue(captured_body["artifact"].startswith("Reports/BrowserEvidence-"))
                    else:
                        self.assertTrue(web["request_response_evidence"][0]["obtained_separately"])
                    self.assertGreater(web["budgets_used"]["browser_actions"], 0)
                    self.assertLessEqual(web["budgets_used"]["http_requests"], 4)
                    report = _tool_json(await client.call_tool("download_session_artifact", {
                        "session_id": session_id, "filename": result["report_reference"]}))
                    persisted = json.loads(base64.b64decode(report["content"]))
                    self.assertEqual("independently_verified", persisted["verification_status"])
                    pending_cancel = threading.Event()
                    ExecutionRequestHandler.active_investigations[(session_id, "00000000-0000-4000-8000-000000000001")] = pending_cancel
                    await client.call_tool("delete_analysis_session", {"session_id": session_id})
                    self.assertTrue(pending_cancel.is_set())
                    self.assertNotIn((session_id, "00000000-0000-4000-8000-000000000001"),
                                     ExecutionRequestHandler.active_investigations)
            finally:
                target.shutdown(); target.server_close(); thread.join(timeout=2)

    async def test_synthetic_web_investigation_over_mcp(self):
        class Challenge(BaseHTTPRequestHandler):
            FLAG = "flag{synthetic_idor_regression}"
            def do_GET(self):
                from urllib.parse import urlsplit, parse_qs
                route = urlsplit(self.path)
                if route.path == "/":
                    body = b'<html><title>CTF Profile</title><body><h1>Profiles</h1><form action="/profile"><input name="id"><select name="role"><option value="guest">Guest</option><option value="player">Player</option></select><button>Open profile</button></form><a href="/download">Download</a><script>document.cookie="fixture=synthetic; path=/";localStorage.setItem("fixture","local");sessionStorage.setItem("fixture","session");console.error("synthetic page error");fetch("/api/profile?id=2").then(r=>r.json()).then(x=>document.body.dataset.owner=x.owner)</script></body></html>'
                    self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                elif route.path == "/api/profile":
                    body = json.dumps({"id": 2, "owner": "another-player", "flag": self.FLAG}).encode()
                    self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                elif route.path == "/verify":
                    valid = parse_qs(route.query).get("flag") == [self.FLAG]
                    body = json.dumps({"valid": valid}).encode(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                elif route.path == "/download":
                    body=b"synthetic challenge attachment"; self.send_response(200); self.send_header("Content-Disposition", "attachment; filename=clue.txt"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                elif route.path == "/profile":
                    body=b"<html><body>Profile opened</body></html>"; self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_error(404)
            def log_message(self, *_args): pass

        target = ThreadingHTTPServer(("127.0.0.1", 0), Challenge)
        thread = threading.Thread(target=target.serve_forever, daemon=True); thread.start()
        try:
            async with create_connected_server_and_client_session(self.mcp_server) as client:
                await client.initialize()
                tools = {item.name for item in (await client.list_tools()).tools}
                self.assertTrue({"browser_wait_for", "browser_get_network_log", "analyze_web_evidence", "web_http_request"} <= tools)
                session_id = _tool_json(await client.call_tool("create_analysis_session", {}))["session_id"]
                port = target.server_port
                authorization = _tool_json(await client.call_tool("authorize_ctf_target", {
                    "session_id": session_id, "hosts": ["127.0.0.1"], "ports": [port],
                    "protocols": ["http"], "browser": True, "http": True,
                    "tcp": False, "allow_local_targets": True,
                }))
                self.assertTrue(authorization["success"], authorization)
                started = _tool_json(await client.call_tool("browser_start", {"session_id": session_id, "headless": False}))
                self.assertTrue(started["success"], started)
                browser_id = started["browser_session_id"]
                await client.call_tool("browser_navigate", {"session_id": session_id, "browser_session_id": browser_id, "url": f"http://127.0.0.1:{port}/"})
                await client.call_tool("browser_wait_for", {"session_id": session_id, "browser_session_id": browser_id, "selector": "h1", "state": "visible"})
                page = _tool_json(await client.call_tool("browser_snapshot", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertIn("/api/profile?id=2", page["dom_html"])
                form = _tool_json(await client.call_tool("browser_get_forms", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertEqual("id", form["forms"][0]["fields"][0]["name"])
                await client.call_tool("browser_fill", {"session_id": session_id, "browser_session_id": browser_id, "selector": "input[name=id]", "value": "2"})
                await client.call_tool("browser_select", {"session_id": session_id, "browser_session_id": browser_id, "selector": "select[name=role]", "value": "player"})
                await client.call_tool("browser_press", {"session_id": session_id, "browser_session_id": browser_id, "selector": "input[name=id]", "key": "Enter"})
                self.assertIn("/profile?id=2", _tool_json(await client.call_tool("browser_get_page_info", {"session_id": session_id, "browser_session_id": browser_id}))["url"])
                await client.call_tool("browser_navigate", {"session_id": session_id, "browser_session_id": browser_id, "url": f"http://127.0.0.1:{port}/"})
                await client.call_tool("browser_wait", {"session_id": session_id, "browser_session_id": browser_id, "milliseconds": 150})
                cookies = _tool_json(await client.call_tool("browser_get_cookies", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertTrue(any(cookie["name"] == "fixture" for cookie in cookies["cookies"]))
                storage = _tool_json(await client.call_tool("browser_get_storage", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertEqual("local", storage["storage"]["localStorage"]["fixture"])
                self.assertEqual("session", storage["storage"]["sessionStorage"]["fixture"])
                console = _tool_json(await client.call_tool("browser_get_console", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertTrue(any("synthetic page error" in entry["text"] for entry in console["entries"]))
                await client.call_tool("browser_screenshot", {"session_id": session_id, "browser_session_id": browser_id})
                download_click = _tool_json(await client.call_tool("browser_click", {"session_id": session_id, "browser_session_id": browser_id, "text": "Download"}))
                self.assertTrue(download_click["success"], download_click)
                downloads = _tool_json(await client.call_tool("browser_download", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertIn("downloads", downloads, downloads)
                self.assertTrue(any(item.get("status") == "saved" for item in downloads["downloads"]), downloads)
                network = _tool_json(await client.call_tool("browser_get_network_log", {"session_id": session_id, "browser_session_id": browser_id}))
                self.assertTrue(any("/api/profile" in item.get("url", "") for item in network["entries"]))
                api_request=next(item for item in network["entries"] if item["kind"]=="request" and "/api/profile" in item["url"])
                self.assertTrue(any(item["kind"]=="response" and item.get("request_id")==api_request.get("request_id") for item in network["entries"]))
                js_routes = re.findall(r"/api/[A-Za-z0-9_/?=&-]+", page["dom_html"])
                self.assertTrue(js_routes)
                endpoint = js_routes[0]
                response = _tool_json(await client.call_tool("web_http_request", {"session_id": session_id, "method": "GET", "url": f"http://127.0.0.1:{port}{endpoint}"}))
                self.assertEqual(200, response["status_code"])
                analysis = _tool_json(await client.call_tool("analyze_web_evidence", {"session_id": session_id, "source_file": endpoint, "text": response["body_preview"]}))
                self.assertTrue(analysis["success"])
                flag = json.loads(response["body_preview"])["flag"]
                validation = _tool_json(await client.call_tool("web_http_request", {"session_id": session_id, "method": "GET", "url": f"http://127.0.0.1:{port}/verify?flag={flag}"}))
                self.assertTrue(json.loads(validation["body_preview"])["valid"])
                report = {"status": "completed", "hypothesis": "profile API does not enforce object ownership", "evidence": ["browser-discovered API request", "HTTP response exposed another player's profile", "challenge verifier accepted recovered candidate"], "candidate_flag": flag, "verification_status": "independently_verified_by_synthetic_checker"}
                saved = _tool_json(await client.call_tool("save_analysis_result", {"session_id": session_id, "key": "phase17_report", "value": json.dumps(report)}))
                self.assertTrue(saved["success"])
                await client.call_tool("browser_close", {"session_id": session_id, "browser_session_id": browser_id})
                self.assertTrue(_tool_json(await client.call_tool("delete_analysis_session", {"session_id": session_id}))["success"])
        finally:
            target.shutdown(); target.server_close(); thread.join(timeout=2)

    async def test_phase19_six_synthetic_crypto_investigations_over_mcp(self):
        """Exercise planner -> typed operations -> verifier over the actual MCP runtime."""
        def xor(data, key):
            return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))

        cases = []
        flag = "CTF{layered_xor}"
        cases.append(("layered-xor", {"encoded.txt": base64.b64encode(xor(flag.encode(), b"K")).decode()}, flag,
                      ["encoded.txt"]))

        flag = "CTF{repeat_crib}"
        plaintext = ("The known clue starts this longer synthetic note. " * 3 + flag +
                     " and the repeated key should reproduce every byte of this evidence.").encode()
        ciphertext = xor(plaintext, b"ICE!")
        cases.append(("repeat-crib", {"payload.cipher": ciphertext, "opening.crib": plaintext[:4]}, flag,
                      ["payload.cipher", "opening.crib"]))

        flag = "CTF{s}"
        message = int.from_bytes(flag.encode(), "big")
        p, q, r = 1000000007, 1000000009, 1000000033
        records = [{"n": p*q, "e": 65537, "c": pow(message, 65537, p*q)},
                   {"n": p*r, "e": 65537, "c": pow(message, 65537, p*r)}]
        cases.append(("shared-prime", {"rsa.json": json.dumps({"records": records})}, flag, ["rsa.json"]))

        flag = "CTF{x}"
        message = int.from_bytes(flag.encode(), "big")
        n = ((2**89 - 1) * (2**107 - 1))
        self.assertLess(message ** 3, n)
        cases.append(("low-exponent", {"rsa.json": json.dumps({"n": n, "e": 3, "c": message**3})}, flag, ["rsa.json"]))

        flag = "CTF{caesar_layered}"
        plain_text = "the secret clue is " + flag + " and the evidence is a synthetic report with enough ordinary words"
        shifted = "".join(chr((ord(ch)-97+7)%26+97) if ch.islower() else chr((ord(ch)-65+7)%26+65) if ch.isupper() else ch for ch in plain_text)
        cases.append(("layered-caesar", {"cipher.txt": base64.b64encode(shifted.encode()).decode()}, flag, ["cipher.txt"]))

        flag = "CTF{lcg_stream}"
        modulus, multiplier, increment, state = 256, 37, 19, 71
        states = []
        for _ in range(8):
            states.append(state); state = (multiplier * state + increment) % modulus
        stream = list(states)
        while len(stream) < len(flag):
            stream.append((multiplier * stream[-1] + increment) % modulus)
        encrypted = bytes(byte ^ (stream[index] & 0xff) for index, byte in enumerate(flag.encode()))
        cases.append(("lcg-pair", {"trace.json": json.dumps({"type":"lcg_trace", "modulus":modulus, "states":states}),
                                    "message.bin": encrypted}, flag, ["trace.json", "message.bin"]))

        async with create_connected_server_and_client_session(self.mcp_server) as client:
            await client.initialize()
            discovered = {tool.name for tool in (await client.list_tools()).tools}
            self.assertIn("run_ctf_investigation", discovered)
            session = _tool_json(await client.call_tool("create_analysis_session", {}))
            session_id = session["session_id"]
            for label, artifacts, expected_flag, selected_files in cases:
                for filename, content in artifacts.items():
                    raw = content if isinstance(content, bytes) else content.encode()
                    uploaded = _tool_json(await client.call_tool("upload_binary", {
                        "session_id": session_id, "filename": f"{label}/{filename}",
                        "content_base64": base64.b64encode(raw).decode(), "executable": False,
                    }))
                    self.assertTrue(uploaded["success"], uploaded)
                result = _tool_json(await client.call_tool("run_ctf_investigation", {
                    "session_id": session_id,
                    "filenames": [f"{label}/{name}" for name in selected_files],
                    "engines": ["crypto"],
                    "candidate_verifier_sha256": hashlib.sha256(expected_flag.encode()).hexdigest(),
                    "budgets": {"max_iterations": 8, "max_execution_seconds": 30},
                }))
                self.assertTrue(result["success"], (label, result))
                self.assertEqual("challenge-verified", result["verification_status"], (label, result))
                verified = [row for row in result["candidate_flags"]
                            if row["value"] == expected_flag and row["challenge_verifier_verified"]]
                self.assertTrue(verified, (label, result["candidate_flags"], result["operations_performed"]))
                self.assertTrue(result["operations_performed"], label)
                if label in {"repeat-crib", "lcg-pair"}:
                    self.assertTrue(any(len(step.get("strategy_evidence_files", [])) >= 2
                                        for step in result["operations_performed"]), (label, result["operations_performed"]))

    async def test_phase20_six_synthetic_forensics_investigations_over_mcp(self):
        def zip_bytes(rows):
            output = io.BytesIO()
            with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, value in rows: archive.writestr(name, value)
            return output.getvalue()

        def jpeg_with_comment(comment, trailer=b""):
            encoded = b"ASCII\x00\x00\x00" + comment.encode()
            tiff = bytearray(b"II*\x00\x08\x00\x00\x00")
            tiff += struct.pack("<H", 1) + struct.pack("<HHII", 0x9286, 7, len(encoded), 26) + b"\x00\x00\x00\x00" + encoded
            app = b"Exif\x00\x00" + bytes(tiff)
            segment = b"\xff\xe1" + struct.pack(">H", len(app) + 2) + app
            return b"\xff\xd8" + segment + b"\xff\xd9" + trailer

        def pcap_http(request):
            import ipaddress
            ethernet = bytes.fromhex("00112233445566778899aabb0800")
            tcp = struct.pack(">HHIIBBHHH", 12345, 80, 1, 0, 0x50, 0x18, 4096, 0, 0) + request
            ip = bytearray(20); ip[0] = 0x45
            struct.pack_into(">H", ip, 2, len(ip) + len(tcp)); ip[8], ip[9] = 64, 6
            ip[12:16] = ipaddress.ip_address("192.0.2.10").packed
            ip[16:20] = ipaddress.ip_address("192.0.2.20").packed
            packet = ethernet + bytes(ip) + tcp
            return bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000") + struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet

        def hid_capture(values):
            def block(kind, body):
                length = 12 + len(body); padding = b"\x00" * ((-length) % 4); length += len(padding)
                return struct.pack("<II", kind, length) + body + padding + struct.pack("<I", length)
            result = block(0x0A0D0D0A, bytes.fromhex("4d3c2b1a01000000ffffffffffffffff"))
            result += block(1, struct.pack("<HHI", 249, 0, 65535))
            for index, value in enumerate(values):
                packet = bytearray(36); struct.pack_into("<H", packet, 0, 28)
                struct.pack_into("<H", packet, 14, 9); packet[16] = 1
                struct.pack_into("<H", packet, 19, 3); packet[21] = 0x81; packet[30] = value
                result += block(6, struct.pack("<IIIII", 0, 0, index, len(packet), len(packet)) + packet)
            return result

        cases = []
        flag = "CTF{png_chunk_evidence}"
        png = bytearray(_png_with_metadata(flag)); png[-8] ^= 1
        cases.append(("png-chunks", {"odd.png": bytes(png)}, flag, ["odd.png"], ["forensics"]))

        flag = "CTF{jpeg_exif_trailer}"
        cases.append(("jpeg-trailer", {"photo.jpg": jpeg_with_comment(flag, b"PK\x03\x04synthetic-appended-bytes")}, flag,
                      ["photo.jpg"], ["forensics"]))

        flag = "CTF{nested_zip_fixture}"
        outer_zip = zip_bytes([("inner.zip", zip_bytes([("notes/message.txt", base64.b64encode(flag.encode()).decode())]))])
        cases.append(("nested-zip", {"archive.zip": outer_zip}, flag, ["__intake__"], ["crypto", "forensics"]))

        flag = "CTF{http_forensics_handoff}"
        token = base64.b64encode(flag.encode()).decode()
        request = f"POST /login HTTP/1.1\r\nHost: challenge.invalid\r\nAuthorization: Basic {token}\r\nContent-Length: 0\r\n\r\n".encode()
        cases.append(("http-pcap", {"traffic.pcap": pcap_http(request)}, flag, ["traffic.pcap"], ["forensics", "crypto"]))

        flag = "CTF{hid_differential_fixture}"
        cases.append(("hid-differential", {"player.pcapng": hid_capture(flag.encode()),
            "reference.pcapng": hid_capture(bytes(len(flag)))}, flag,
            ["player.pcapng", "reference.pcapng"], ["forensics"]))

        flag = "CTF{forensics_crypto_handoff}"
        xor_value = bytes(value ^ ord("Q") for value in flag.encode())
        encoded_payload = base64.b64encode(xor_value).decode()
        cases.append(("encrypted-image-metadata", {"carrier.png": _png_with_metadata(encoded_payload)}, flag,
            ["carrier.png"], ["forensics", "crypto"]))

        async with create_connected_server_and_client_session(self.mcp_server) as client:
            await client.initialize()
            session_id = _tool_json(await client.call_tool("create_analysis_session", {}))["session_id"]
            for label, artifacts, expected_flag, selected_files, engines in cases:
                if selected_files == ["__intake__"]:
                    intake = _tool_json(await client.call_tool("intake_challenge_archive", {
                        "session_id": session_id, "filename": f"{label}.zip",
                        "content_base64": base64.b64encode(artifacts["archive.zip"]).decode(),
                    }))
                    self.assertTrue(intake["success"], (label, intake))
                    extracted = [row["path"] for row in intake["report"]["files"] if row["path"].endswith("message.txt")]
                    self.assertTrue(extracted, intake["report"])
                    selected_files = [f"{label}_extracted/{extracted[0]}"]
                    self.assertTrue(any("inner.zip" in name for name in selected_files))
                else:
                    for filename, content in artifacts.items():
                        uploaded = _tool_json(await client.call_tool("upload_binary", {
                            "session_id": session_id, "filename": f"{label}/{filename}",
                            "content_base64": base64.b64encode(content).decode(), "executable": False,
                        }))
                        self.assertTrue(uploaded["success"], uploaded)
                    selected_files = [f"{label}/{name}" for name in selected_files]
                result = _tool_json(await client.call_tool("run_ctf_investigation", {
                    "session_id": session_id, "filenames": selected_files, "engines": engines,
                    "candidate_verifier_sha256": hashlib.sha256(expected_flag.encode()).hexdigest(),
                    "budgets": {"max_iterations": 12, "max_execution_seconds": 45},
                }))
                self.assertTrue(result["success"], (label, result))
                self.assertEqual("challenge-verified", result["verification_status"], (label, result))
                self.assertTrue(any(row["value"] == expected_flag and row.get("challenge_verifier_verified")
                                    for row in result["candidate_flags"]), (label, result["candidate_flags"], result["operations_performed"]))
                if label in {"http-pcap", "encrypted-image-metadata"}:
                    self.assertTrue(any(item.get("handoff_from") == "forensics" for item in result["operations_performed"]),
                                    (label, result["operations_performed"]))
                if label == "hid-differential":
                    self.assertTrue(any(item["operation"] == "forensics.hid.compare" for item in result["operations_performed"]))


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


def _synthetic_elf(extra=b""):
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


if __name__ == "__main__":
    unittest.main()
